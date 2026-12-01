# -*- coding: utf-8 -*-
"""
CyberStrikeAI 接口封装模块

通过 CyberStrikeAI 的 REST API 完成对指定网站的漏洞扫描：
  0. POST /api/conversations       先建一次扫描会话，便于按会话精确回拉本次结果
  1. POST /api/auth/login          登录获取 Bearer token（进程内缓存并自动续期）
  2. POST /api/eino-agent          调用 AI Agent 对目标网站执行授权漏洞扫描
  3. GET  /api/vulnerabilities     按 conversation_id 精确拉取本次扫描产生的漏洞

设计要点：
  * 结果按 conversation_id 隔离，不再用“同主机+端口”把历史漏洞重复导入；
  * 校验 Agent 的 finalized/status，未完成时抛 ScanIncompleteError，调用方不做“已修复”判定；
  * Agent 超时/异常时仍尝试回拉已记录的部分结果；
  * 导入前按 CS 漏洞状态过滤（fixed/false_positive/ignored 不导入）；
  * 证据入库前脱敏，扫描用的 VM 镜像地址还原成原目标地址；
  * 同步场景支持把本机镜像地址映射回 127.0.0.1 应用，避免创建“幽灵应用”。
"""
import ipaddress
import json
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

import models as m

# CyberStrikeAI 服务端地址（对应其 config.yaml 的 server.host/server.port，HTTPS + 自签名证书）
DEFAULT_BASE_URL = "https://127.0.0.1:8080"
REQUEST_TIMEOUT = 30          # 普通接口超时（秒）
AGENT_TIMEOUT = 60 * 30       # Agent 扫描最长等待（秒），扫描可能持续数分钟
TOKEN_TTL = 30 * 60           # token 进程内缓存时长（秒），鉴权失败会自动重新登录

# CyberStrike 漏洞状态：这些状态不应作为“本次发现”导入本系统
SKIP_STATUSES = {"fixed", "false_positive", "ignored", "closed"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

SEV_MAP = {
    "critical": "高", "high": "高",
    "medium": "中",
    "low": "低", "info": "低",
}


class ScanIncompleteError(RuntimeError):
    """扫描未达到可判定状态（超时、Agent 未 finalize、结果入库失败等）。

    imported 表示已经导入的部分结果数量；该异常会阻止调用方执行
    “本次未出现＝已修复”的基线判定。
    """

    def __init__(self, message, imported=0):
        super().__init__(message)
        self.imported = int(imported or 0)


# ---------------- 连接配置与 HTTP ----------------


def _get_cfg():
    """从系统设置读取 CyberStrikeAI 连接配置（密码优先取环境变量 CS_PASSWORD）"""
    return {
        "base_url": (m.get_setting("cs_base_url", "") or DEFAULT_BASE_URL).rstrip("/"),
        "username": (m.get_setting("cs_username", "") or "admin").strip(),
        "password": (os.environ.get("CS_PASSWORD", "") or m.get_setting("cs_password", "") or "").strip(),
        "ca_file": (m.get_setting("cs_ca_file", "") or "").strip(),
    }


def _ssl_context(ca_file=None):
    """有 CA 文件时校验证书链（防中间人），否则沿用自签名场景的兼容模式。"""
    if ca_file:
        if not os.path.isfile(ca_file):
            raise RuntimeError("CyberStrikeAI CA 文件不存在：" + ca_file)
        ctx = ssl.create_default_context(cafile=ca_file)
        # 允许 IP/自签名 SAN 与访问地址不一致，但仍校验证书链
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _http_json(url, method="GET", data=None, token=None, timeout=REQUEST_TIMEOUT,
               ca_file=None):
    """请求 CyberStrikeAI JSON 接口；配置了 cs_ca_file 时校验证书链。"""
    ctx = _ssl_context(ca_file)
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "AI-Security-Platform/1.0",
    }
    if token:
        headers["Authorization"] = "Bearer " + token
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = e.read().decode("utf-8", "replace")[:200]
        except Exception:
            pass
        raise RuntimeError("HTTP %s %s" % (e.code, detail or e.reason))
    except urllib.error.URLError as e:
        raise RuntimeError("连接失败 %s：%s" % (url, getattr(e, "reason", e)))
    except (TimeoutError, OSError) as e:
        raise RuntimeError("请求超时/网络异常 %s：%s" % (url, e))
    if not raw.strip():
        return {}
    try:
        return json.loads(raw)
    except ValueError:
        raise RuntimeError("返回内容不是 JSON（%s）：%s" % (url, raw[:200]))


def login(cfg, log_cb=None):
    """登录 CyberStrikeAI，返回 Bearer token"""
    log = log_cb or (lambda s: None)
    url = cfg["base_url"] + "/api/auth/login"
    log("登录 CyberStrikeAI：" + url)
    # CyberStrikeAI 的登录只校验 password；username 字段保留给未来多用户版本
    resp = _http_json(url, method="POST",
                      data={"username": cfg["username"], "password": cfg["password"]},
                      ca_file=cfg.get("ca_file"))
    token = resp.get("token")
    if not token and isinstance(resp.get("data"), dict):
        token = resp["data"].get("token")
    if not token:
        raise RuntimeError("登录成功但未返回 token，请检查 CyberStrikeAI 版本接口")
    user = resp.get("user")
    name = user.get("username") if isinstance(user, dict) else cfg["username"]
    log("登录成功（用户：" + str(name) + "）")
    return token


_TOKEN_CACHE = {}          # key -> (token, expire_ts)
_TOKEN_LOCK = threading.Lock()


def _token_key(cfg):
    return (cfg.get("base_url", ""), cfg.get("username", ""), cfg.get("password", ""))


def _get_token(cfg, log_cb=None, force=False):
    """取 token；优先使用进程内缓存，减少 CyberStrike auth_sessions 的无限增长。"""
    key = _token_key(cfg)
    now = time.time()
    if not force:
        with _TOKEN_LOCK:
            ent = _TOKEN_CACHE.get(key)
            if ent and ent[1] > now:
                return ent[0]
    token = login(cfg, log_cb)
    with _TOKEN_LOCK:
        _TOKEN_CACHE[key] = (token, now + TOKEN_TTL)
    return token


def _invalidate_token(cfg):
    with _TOKEN_LOCK:
        _TOKEN_CACHE.pop(_token_key(cfg), None)


def _authed_json(cfg, path, method="GET", data=None, timeout=REQUEST_TIMEOUT, log_cb=None):
    """带鉴权的 JSON 请求；遇到 401 自动清缓存并重新登录一次。"""
    url = cfg["base_url"] + path
    token = _get_token(cfg, log_cb)
    try:
        return _http_json(url, method=method, data=data, token=token, timeout=timeout,
                          ca_file=cfg.get("ca_file"))
    except RuntimeError as e:
        if "HTTP 401" not in str(e):
            raise
        _invalidate_token(cfg)
        token = _get_token(cfg, log_cb, force=True)
        return _http_json(url, method=method, data=data, token=token, timeout=timeout,
                          ca_file=cfg.get("ca_file"))


def test_connection():
    """测试连接：登录并查询一次漏洞列表，返回基本信息"""
    cfg = _get_cfg()
    if not cfg["password"]:
        raise RuntimeError("未配置 CyberStrikeAI 管理密码")
    resp = _authed_json(cfg, "/api/vulnerabilities?limit=1")
    return {
        "base_url": cfg["base_url"],
        "total_vulns": resp.get("total", 0),
    }


# ---------------- 目标地址处理 ----------------


def _host_of(url):
    try:
        p = urllib.parse.urlparse(url)
        return (p.hostname or "").lower()
    except Exception:
        return ""


def _endpoint_of(raw):
    """把 URL/主机解析为 (host, port)，用于精确匹配，避免跨应用误关联"""
    raw = (raw or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "//" + raw
    try:
        p = urllib.parse.urlparse(raw)
        h = (p.hostname or "").lower()
        if not h:
            return None
        port = p.port or (443 if p.scheme == "https" else 80)
        return (h, port)
    except Exception:
        return None


def _is_loopback_host(host):
    h = (host or "").lower()
    if h in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except Exception:
        return False


def _is_private_host(host):
    h = (host or "").lower()
    if h in LOOPBACK_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback or ip.is_private or ip.is_link_local
    except Exception:
        return False


def _rewrite_target(target, log_cb=None):
    """
    扫描在 CyberStrikeAI 虚拟机内执行，目标 URL 中的本机地址
    需改写为 Windows 主机在 VMnet 网段的地址（设置项 cs_local_target_ip）。
    只替换 hostname，避免误改域名/路径里出现的 "localhost" 字样。
    """
    log = log_cb or (lambda s: None)
    ip = (m.get_setting("cs_local_target_ip", "") or "").strip()
    if not ip:
        return target
    try:
        p = urllib.parse.urlparse(target)
    except Exception:
        return target
    host = (p.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        return target
    # 保留端口、路径、查询串，只换 host；IPv6 需要加方括号
    new_host = "[%s]" % ip if ":" in ip and not ip.startswith("[") else ip
    netloc = new_host + (":%d" % p.port if p.port else "")
    if p.username:
        auth = p.username + (":" + p.password if p.password else "") + "@"
        netloc = auth + netloc
    new_target = urllib.parse.urlunparse(p._replace(netloc=netloc))
    if new_target != target:
        log("目标地址改写：" + target + " -> " + new_target + "（本机地址在虚拟机内不可达）")
    return new_target


def _public_cs_private_target_warning(cfg, scan_target):
    """公网 CyberStrike 无法访问内网/本机目标时给出明确错误，避免空等到超时。

    例外：用户显式开启 cs_allow_private_target（例如已搭好 VPN/公网隧道）。
    """
    cs_host = _host_of(cfg.get("base_url") or "")
    if not cs_host or _is_private_host(cs_host):
        return ""
    target_host = _host_of(scan_target)
    if not target_host or not _is_private_host(target_host):
        return ""
    if (m.get_setting("cs_allow_private_target", "0") or "0") == "1":
        return ""
    return ("CyberStrikeAI 位于公网（%s），无法访问内网/本机目标 %s；"
            "请把 cs_local_target_ip 改为公网可达的隧道地址，"
            "或在系统设置中开启“允许公网 CyberStrike 扫描内网/本机目标”"
            % (cs_host, scan_target))


def _restore_text(text, src_host, dst_host):
    """把扫描时使用的 VM 镜像地址还原成原目标地址（用于报告展示）。"""
    text = str(text or "")
    if not src_host or not dst_host or src_host.lower() == dst_host.lower():
        return text
    try:
        return re.sub(re.escape(src_host), lambda _m: dst_host, text, flags=re.I)
    except Exception:
        return text


# ---------------- 漏洞拉取 ----------------


def _fetch_vulns(cfg, query="", limit_total=5000, log_cb=None):
    """按 offset/limit 拉全量漏洞，直到短页或达到 total/limit_total。"""
    log = log_cb or (lambda s: None)
    out = []
    offset = 0
    total = 0
    while offset < limit_total:
        qs = "limit=100&offset=%d" % offset
        if query:
            qs += "&" + query
        resp = _authed_json(cfg, "/api/vulnerabilities?" + qs, log_cb=log)
        page = resp.get("vulnerabilities") or resp.get("data") or []
        try:
            total = int(resp.get("total") or 0)
        except Exception:
            total = 0
        out.extend(page)
        if not page or len(page) < 100:
            break
        offset += 100
        if total and offset >= total:
            break
    if total > len(out):
        log("提示：CyberStrike 漏洞库共 %d 条，本次按上限拉取 %d 条" % (total, len(out)))
    return out


def _list_target_vulns(cfg, targets, log_cb=None):
    """兼容模式：按“同一主机+端口”匹配漏洞（仅在无法按会话拉取时使用）。"""
    log = log_cb or (lambda s: None)
    wanted = {e for e in (_endpoint_of(t) for t in targets) if e}
    vulns = _fetch_vulns(cfg, "", limit_total=5000, log_cb=log)
    if not wanted:
        return list(vulns)
    matched = []
    for v in vulns:
        if _endpoint_of(v.get("target")) in wanted:
            matched.append(v)
    labels = "/".join("%s:%d" % (h, p) for h, p in wanted)
    log("兼容模式：CyberStrike 漏洞库共 " + str(len(vulns)) + " 条，其中与目标 "
        + labels + " 匹配 " + str(len(matched)) + " 条（可能包含历史扫描结果）")
    return matched


def _list_scan_vulns(cfg, conversation_id, targets, log_cb=None):
    """优先按本次扫描会话精确拉取；旧版本无 conversationId 时退回主机匹配。"""
    log = log_cb or (lambda s: None)
    if conversation_id:
        q = "conversation_id=" + urllib.parse.quote(conversation_id)
        vulns = _fetch_vulns(cfg, q, limit_total=2000, log_cb=log)
        log("本次扫描会话 %s… 共产生 %d 条漏洞" % (conversation_id[:8], len(vulns)))
        return vulns
    return _list_target_vulns(cfg, targets, log_cb)


# ---------------- Prompt 与质量控制 ----------------


QUALITY_RULES = chr(10).join([
    "【证据要求】只有能用工具实际验证、并能给出请求/响应片段、Payload 或复现步骤的问题才记录；推测、疑似、仅有理论风险的不要记录。",
    "【优先目标】按危害排序，优先验证：RCE/命令注入、SQL 注入、未授权访问敏感数据（用户信息、订单、密钥、配置）、越权/IDOR、SSRF、文件上传/路径穿越、弱口令/默认口令、可读取真实敏感信息的接口、存储型 XSS、泄露 API Key/Token/数据库口令等凭据的问题。",
    "【不要记录】单纯缺少安全响应头（CSP/HSTS/X-Frame-Options）、TLS/证书配置、Server 版本号或 banner 泄露、无敏感内容的目录列举、点击劫持、纯配置建议——除非能证明其可被利用或与其他问题组合造成实际危害。",
    "【敏感信息】如果验证到真实凭据/密钥/个人信息，请在 evidence 中给出脱敏样本（如前4位+***+后4位）并说明数据量级与接口，严重等级至少定为 high。",
    "【等级口径】critical=RCE/获取管理员权限/批量敏感数据；high=未授权读取敏感数据、可利用注入、弱口令；medium=需登录的越权或中危 XSS；low 必须能说明具体实际影响，否则不要记录。",
    "【数量】只保留最有价值的 10 条以内，宁可少报也不要凑数。",
])


def _build_prompt(target, name, fast=True):
    # 字段清单必须与 CyberStrikeAI 漏洞记录工具的 required 字段一致，
    # 否则 Agent 的 record_vulnerability 调用会被工具直接拒绝。
    record_rule = (
        "每确认一个漏洞，必须调用漏洞记录工具写入漏洞库，字段包括："
        "title、description、severity（critical/high/medium/low/info）、vulnerability_type、"
        "target、reproduction_steps、evidence、impact、recommendation；"
        "preconditions、retest_notes 推荐填写。"
        "reproduction_steps 要能让人照做复现；evidence 必须包含可复核的请求/响应片段、"
        "Payload 或命令输出，不要写空话。以工具返回“漏洞已成功记录”为准。"
    )
    header = chr(10).join([
        "请对已授权目标 %s（应用名称：%s）做一次以“实证”为导向的安全检测。" % (target, name or "未命名"),
        QUALITY_RULES,
        record_rule,
    ]) + chr(10)
    if fast:
        return header + (
            "快速模式约束：时间约 8 分钟、工具调用不超过 15 次；只做只读验证"
            "（首页/接口/常见敏感路径/未授权访问/注入入口），不做暴力破解、不做大规模目录枚举。"
            "结束时输出：确认漏洞数、等级分布、每条漏洞一句话影响说明；"
            "如果只有配置类问题，明确写“未发现可验证的高价值漏洞”。"
        )
    return header + (
        "深度模式：在时间预算内对站点做信息收集与常见 Web 漏洞验证"
        "（SQL 注入、XSS、命令注入、越权、SSRF、文件上传、敏感信息泄露、弱口令入口等），"
        "每个问题都要有可复核证据，不要凑数。"
        "结束时输出：确认漏洞数、等级分布、每条漏洞一句话影响说明。"
    )


NOISE_RE = re.compile(
    "(安全响应头|Content-Security-Policy|CSP|X-Frame-Options|HSTS|Strict-Transport|"
    "X-Content-Type-Options|点击劫持|证书|TLS|SSL|Server.?头|版本号|banner|目录列举|目录列表|robots)",
    re.I)
SECRET_RES = [
    ("云/API密钥", re.compile("(AKID[A-Za-z0-9]{10,}|LTAI[A-Za-z0-9]{10,}|sk-[A-Za-z0-9]{16,})")),
    ("Token", re.compile("(Bearer\\s+[A-Za-z0-9._-]{20,}|eyJ[A-Za-z0-9_-]{20,})")),
    ("口令", re.compile("(password|passwd|pwd)[\"']?\\s*[=:]\\s*[\"']?([^\\s\"',;，。；、]{4,32})", re.I)),
    ("手机号", re.compile("(?<![0-9])1[3-9][0-9]{9}(?![0-9])")),
    ("身份证", re.compile("(?<![0-9])[0-9]{17}[0-9Xx](?![0-9])")),
]


def _mask_sample(s):
    s = str(s or "")
    return (s[:4] + "***" + s[-4:]) if len(s) > 8 else "***"


def _redact_text(s):
    """把证据/描述中的真实凭据、Token、手机号、身份证做脱敏后再入库。"""
    text = str(s or "")
    if not text:
        return text
    for _label, rx in SECRET_RES:
        text = rx.sub(lambda mo: _mask_sample(mo.group(0)), text)
    return text


def _sensitive_hits(v):
    text = " ".join(str(v.get(k) or "") for k in ("evidence", "reproduction_steps", "description", "impact"))
    hits = []
    for label, rx in SECRET_RES:
        mo = rx.search(text)
        if mo:
            hits.append(label + "：" + _mask_sample(mo.group(0)))
        if len(hits) >= 3:
            break
    return hits


IMPACT_RE = re.compile(
    "(未授权|越权|注入|RCE|命令执行|反序列化|敏感|凭据|口令|密钥|个人信息|"
    "数据库|读取|下载|绕过|泄露|任意文件|路径穿越|SSRF)", re.I)


def _quality_ok(v):
    """过滤低价值/无证据条目；返回 (是否保留, 原因)"""
    title = str(v.get("title") or "")
    sev = str(v.get("severity") or "").lower()
    ev = str(v.get("evidence") or "").strip()
    rep = str(v.get("reproduction_steps") or "").strip()
    desc = str(v.get("description") or "").strip()
    impact = str(v.get("impact") or "").strip()
    has_ev = len(ev) >= 15 or len(rep) >= 20
    if sev in ("low", "info"):
        if not has_ev:
            return False, "低危/信息级且无证据"
        if NOISE_RE.search(title):
            return False, "低价值配置类"
        # 低危必须有实际危害证据或命中敏感信息，否则不收录
        if not _sensitive_hits(v) and not IMPACT_RE.search(title + " " + impact + " " + desc):
            return False, "低危缺少实际危害"
    if not has_ev and len(desc) < 20:
        return False, "证据与描述均不足"
    return True, ""


def _vuln_status(v):
    return str(v.get("status") or "").strip().lower()


# ---------------- 结果入库 ----------------


def _build_detail(v, restore_from=None, restore_to=None):
    """拼接 evidence/复现/影响，并做地址还原与敏感信息脱敏。"""
    def R(x):
        return _restore_text(x, restore_from, restore_to)

    evidence = _redact_text(R(v.get("evidence")))
    repro = _redact_text(R(v.get("reproduction_steps")))
    impact = _redact_text(R(v.get("impact")))
    parts = []
    if evidence.strip():
        parts.append("证据（已脱敏）：" + evidence)
    if repro.strip():
        parts.append("复现步骤：" + repro)
    if impact.strip():
        parts.append("影响：" + impact)
    detail = (chr(10) + chr(10)).join(parts)
    desc = _redact_text(R(v.get("description"))).strip()
    advice = _redact_text(R(v.get("recommendation"))).strip()
    return detail, desc, advice


def _import_vuln(v, app_id, job_id, target_hint, log, restore_from=None, restore_to=None):
    """导入单条漏洞；返回 (kind, vid)。

    kind: imported / existing / filtered / status_skipped / error
    """
    raw_title = (v.get("title") or "").strip() or "未命名漏洞"
    title = _restore_text(raw_title, restore_from, restore_to)

    if _vuln_status(v) in SKIP_STATUSES:
        return "status_skipped", None

    ok, why = _quality_ok(v)
    if not ok:
        # 已被过滤但仍存在于 CS 库：只刷新 last_seen_at，避免被误判为“已修复”。
        try:
            m.touch_vuln_seen(app_id, "cyberstrike", title)
        except Exception:
            pass
        log("  跳过低价值漏洞：" + title[:60] + "（" + why + "）")
        return "filtered", None

    sev = SEV_MAP.get(str(v.get("severity", "")).lower(), "中")
    hits = _sensitive_hits(v)
    if hits and sev in ("低", "中"):
        sev = "高"
    detail, desc, advice = _build_detail(v, restore_from, restore_to)
    if hits:
        detail = (detail + (chr(10) + chr(10) if detail else "")
                  + "敏感信息命中：" + "；".join(hits) + "（已脱敏）")
    target = _restore_text((v.get("target") or target_hint or "").strip(), restore_from, restore_to)
    try:
        vid, is_new = m.create_vuln_ex({
            "app_id": app_id,
            "source_type": "cyberstrike",
            "title": title,
            "description": desc,
            "severity": sev,
            "target": target,
            "detail": detail,
            "advice": advice,
            "job_id": job_id or 0,
            # 去重命中时保留人工调整过的等级，不被每次重拉覆盖
            "keep_severity": True,
            # test_question 留空，create_vuln_ex 按 应用+来源+标题 自动去重
        })
    except Exception as e:
        log("  导入漏洞失败：" + title[:60] + "：" + str(e))
        return "error", None
    if is_new:
        log("  导入漏洞：[" + sev + "] " + title)
        return "imported", vid
    return "existing", vid


def _import_vulns(vulns, app_id, job_id, target_hint, log, restore_from=None, restore_to=None):
    counts = {"imported": 0, "existing": 0, "filtered": 0,
              "status_skipped": 0, "error": 0}
    for v in vulns:
        kind, _vid = _import_vuln(v, app_id, job_id, target_hint, log,
                                  restore_from=restore_from, restore_to=restore_to)
        counts[kind] = counts.get(kind, 0) + 1
    return counts


# ---------------- 扫描主流程 ----------------


def _create_conversation(cfg, title, log_cb=None):
    """预先创建一个扫描会话，便于即使 Agent 超时也能按 conversation_id 回拉部分结果。"""
    log = log_cb or (lambda s: None)
    try:
        resp = _authed_json(cfg, "/api/conversations", method="POST",
                            data={"title": title[:100] or "AI 资产安全扫描"},
                            timeout=REQUEST_TIMEOUT, log_cb=log)
        cid = resp.get("id") or resp.get("conversationId")
        if not cid and isinstance(resp.get("data"), dict):
            cid = resp["data"].get("id") or resp["data"].get("conversationId")
        if cid:
            log("创建扫描会话：" + str(cid))
        return str(cid or "")
    except Exception as e:
        log("创建扫描会话失败（将退回主机匹配模式）：" + str(e))
        return ""


def _ensure_agent_completed(resp):
    """校验 Agent 是否真正产出可用的最终结果；未完成时抛出异常。"""
    if not isinstance(resp, dict):
        return
    if resp.get("error"):
        raise RuntimeError("Agent 返回错误：" + str(resp.get("error"))[:300])
    finalized = resp.get("finalized")
    status = str(resp.get("status") or "").strip().lower()
    if finalized is not None and finalized is not True:
        reason = resp.get("completionReason") or status or "unknown"
        missing = resp.get("missingChecks") or []
        msg = "Agent 未达到最终结果（reason=%s）" % reason
        if missing:
            msg += "；缺失：" + "; ".join(str(x) for x in missing)[:300]
        raise RuntimeError(msg)
    if status and status not in ("completed", "success", "done"):
        raise RuntimeError("Agent 状态异常：" + status)


def _try_partial_import(cfg, conversation_id, targets, app_id, job_id, target_hint,
                        restore_from, restore_to, log):
    if not conversation_id:
        return 0
    try:
        vulns = _list_scan_vulns(cfg, conversation_id, targets, log)
        counts = _import_vulns(vulns, app_id, job_id, target_hint, log,
                               restore_from=restore_from, restore_to=restore_to)
        log("已回拉本次扫描的部分结果：导入 %d 条" % counts["imported"])
        return counts["imported"]
    except Exception as e:
        log("回拉部分结果失败：" + str(e))
        return 0


def run_website_scan(app_row, log_cb=None, job_id=0, agent_timeout=None, fast=None,
                     stop_check=None):
    """
    对指定应用（网站）执行 CyberStrikeAI 漏洞扫描，并把结果导入本系统漏洞库。
    app_row: m.get_app() 返回的应用字典；log_cb: 实时日志回调
    job_id: 归属的批量测绘任务；agent_timeout: 单次 Agent 扫描超时（秒）
    stop_check: 可选回调，返回 True 时向 CyberStrikeAI 发送取消请求
    返回：新导入本系统的漏洞数量
    异常：ScanIncompleteError —— 扫描未完成（调用方不得执行“已修复”判定）
    """
    log = log_cb or (lambda s: None)
    cfg = _get_cfg()
    if not cfg["password"]:
        raise RuntimeError("未配置 CyberStrikeAI 管理密码，请到「系统设置」填写")
    # 清理 URL 中的空白字符（如 "http:// 1.2.3.4"），避免生成非法扫描目标
    target = re.sub(r"\s+", "", (app_row.get("url") or "").strip())
    if not target:
        raise RuntimeError("应用未配置 URL")
    if not target.lower().startswith(("http://", "https://")):
        target = "http://" + target
    # 扫描在 CyberStrike 所在主机执行，本机地址需改写为 VMnet 主机 IP
    scan_target = _rewrite_target(target, log)

    # 公网实例 + 内网/本机目标：提前给出明确错误，避免 Agent 空等到超时
    warn = _public_cs_private_target_warning(cfg, scan_target)
    if warn:
        log("跳过扫描：" + warn)
        raise RuntimeError(warn)

    # 地址还原用：扫描地址 → 原地址
    restore_from = _host_of(scan_target)
    restore_to = _host_of(target)

    if fast is None:
        fast = (m.get_setting("cs_fast_mode", "1") or "1") == "1"
    else:
        fast = bool(fast)
    log("扫描模式：" + ("快速（限制范围与轮次）" if fast else "深度"))

    # 先建会话：拿到 conversation_id 后，即使 Agent 超时也能精确回拉部分结果
    conv_title = "AI资产扫描-%s-%s" % ((app_row.get("name") or "未命名")[:40],
                                     datetime.now().strftime("%m-%d %H:%M:%S"))
    conversation_id = _create_conversation(cfg, conv_title, log)

    prompt = _build_prompt(scan_target, app_row.get("name"), fast=fast)
    payload = {"message": prompt}
    if conversation_id:
        payload["conversationId"] = conversation_id

    log("下发 AI Agent 扫描任务，目标：" + scan_target)
    log("扫描进行中，可能需要数分钟，请耐心等待...")

    # 停止按钮：轮询 stop_check，向 CyberStrikeAI 发送任务取消请求
    watch = {"done": False}
    watcher = None
    if stop_check and conversation_id:
        def _watch_stop():
            while not watch["done"]:
                try:
                    if stop_check():
                        try:
                            _authed_json(
                                cfg, "/api/agent-loop/cancel", method="POST",
                                data={"conversationId": conversation_id,
                                      "reason": "用户停止扫描"},
                                timeout=10, log_cb=log)
                            log("已向 CyberStrikeAI 发送任务取消请求")
                        except Exception as ex:
                            log("发送取消请求失败：" + str(ex))
                except Exception:
                    pass
                time.sleep(2)
        watcher = threading.Thread(target=_watch_stop, daemon=True)
        watcher.start()

    try:
        resp = _authed_json(cfg, "/api/eino-agent", method="POST", data=payload,
                            timeout=agent_timeout or AGENT_TIMEOUT, log_cb=log)
        if not conversation_id:
            conversation_id = str(resp.get("conversationId")
                                  or resp.get("conversation_id") or "")
        reply = resp.get("response") or resp.get("reply") or resp.get("content") or ""
        if isinstance(reply, dict):
            reply = reply.get("content", "")
        reply = str(reply)
        summary = re.sub(r"\s+", " ", reply)[:300]
        log("Agent 扫描完成，返回摘要：" + (summary or "(空)"))
        _ensure_agent_completed(resp)
    except Exception as e:
        imported = _try_partial_import(cfg, conversation_id, [target, scan_target],
                                       app_row["id"], job_id, target,
                                       restore_from, restore_to, log)
        raise ScanIncompleteError(
            "CyberStrikeAI 扫描未完成：%s（已导入部分结果 %d 条，本次不做“已修复”判定）"
            % (e, imported), imported=imported) from e
    finally:
        watch["done"] = True
        if watcher is not None:
            watcher.join(timeout=1)

    # 拉取本次会话的漏洞并导入（失败时同样不得做基线判定）
    imported = 0
    try:
        vulns = _list_scan_vulns(cfg, conversation_id, [target, scan_target], log)
        counts = _import_vulns(vulns, app_row["id"], job_id, target, log,
                               restore_from=restore_from, restore_to=restore_to)
        imported = counts["imported"]
    except Exception as e:
        raise ScanIncompleteError(
            "扫描已完成但结果入库失败：%s（已导入 %d 条）" % (e, imported),
            imported=imported) from e

    log("CyberStrikeAI 扫描结束，导入 %d 个漏洞，过滤低价值 %d 条，状态跳过 %d 条"
        % (imported, counts["filtered"], counts["status_skipped"]))
    # 可选：删除本次扫描会话，控制 CyberStrike 侧会话数量增长（漏洞记录仍保留）
    if conversation_id and (m.get_setting("cs_cleanup_conversation", "0") or "0") == "1":
        try:
            _authed_json(cfg, "/api/conversations/" + urllib.parse.quote(conversation_id),
                         method="DELETE", timeout=10, log_cb=log)
            log("已删除本次 CyberStrike 扫描会话（漏洞记录保留）")
        except Exception as e:
            log("删除扫描会话失败：" + str(e))
    return imported


# ---------------- 手动同步（控制台扫描结果回拉） ----------------


def sync_vulnerabilities(log_cb=None, limit_total=5000):
    """把 CyberStrike 漏洞库中能匹配到本平台应用（主机+端口）的漏洞同步进来。

    用于在 CyberStrike 控制台直接扫描后，手动把结果拉回本平台。
    改进点：
      * 跳过 fixed/false_positive/ignored 状态；
      * 把本机镜像地址（cs_local_target_ip）映射回 127.0.0.1，避免创建幽灵应用；
      * 同主机兜底只允许 80↔443，避免跨端口错配；
      * 默认不自动为内网/回环目标建应用，防止资产库被污染。
    """
    log = log_cb or (lambda s: None)
    cfg = _get_cfg()
    if not cfg["password"]:
        raise RuntimeError("未配置 CyberStrikeAI 管理密码，请到「系统设置」填写")

    local_ip = (m.get_setting("cs_local_target_ip", "") or "").strip().lower()
    auto_create = (m.get_setting("cs_sync_auto_create", "1") or "1") != "0"
    allow_private_create = (m.get_setting("cs_sync_auto_private", "0") or "0") == "1"
    try:
        max_create = max(0, min(int(m.get_setting("cs_sync_max_create", "50") or 50), 500))
    except Exception:
        max_create = 50

    vulns = _fetch_vulns(cfg, "", limit_total=limit_total, log_cb=log)
    log("CyberStrike 漏洞库共 %d 条" % len(vulns))

    conn = m.get_conn()
    apps = [dict(r) for r in conn.execute("SELECT id,name,url,ip,port FROM apps").fetchall()]
    conn.close()

    def ep_of(u):
        return _endpoint_of(u)

    base_host = urllib.parse.urlparse(cfg["base_url"]).hostname or ""
    base_is_loopback = _is_loopback_host(base_host)

    emap = {}
    hmap = {}          # 只用于 80/443 的同主机兜底
    for a in apps:
        e = ep_of(a.get("url"))
        if e:
            emap[e] = a["id"]
            if e[1] in (80, 443):
                hmap.setdefault(e[0], a["id"])
        if a.get("ip"):
            try:
                port = int(a.get("port") or 0)
            except Exception:
                port = 0
            if port:
                key = (str(a["ip"]).lower(), port)
                emap[key] = a["id"]
                if port in (80, 443):
                    hmap.setdefault(key[0], a["id"])

    def endpoint_variants(e):
        """同一个物理主机可能以 127.0.0.1 或 VMnet 镜像地址出现，两种都尝试匹配。"""
        res = [e]
        host, port = e
        if local_ip and host == local_ip:
            for lh in ("127.0.0.1", "localhost"):
                res.append((lh, port))
        return res

    matched = imported = existing = skipped = status_skipped = 0
    unmatched = []
    new_ids = []
    app_rows = {a["id"]: dict(a) for a in apps}
    created = 0

    for v in vulns:
        status = _vuln_status(v)
        if status in SKIP_STATUSES:
            status_skipped += 1
            continue
        e = ep_of(v.get("target"))
        if not e:
            unmatched.append((v.get("target") or "")[:80])
            continue
        host, port = e
        # 跨实例保护：对端不是本机，却出现 127.0.0.1/localhost 目标 → 那是对端自己的本机
        if _is_loopback_host(host) and not base_is_loopback:
            unmatched.append((v.get("target") or "")[:80] + "（对端本机地址，已跳过）")
            continue

        aid = None
        for cand in endpoint_variants(e):
            if cand in emap:
                aid = emap[cand]
                break
        if not aid and port in (80, 443):
            for cand in endpoint_variants(e):
                if cand[0] in hmap:
                    aid = hmap[cand[0]]
                    break

        restore_from = restore_to = None
        if aid:
            app_url = (app_rows.get(aid) or {}).get("url") or ""
            app_host = _host_of(app_url)
            if host != app_host:
                # 例如漏洞 target=192.168.98.1，应用 URL=127.0.0.1
                restore_from, restore_to = host, app_host

        if not aid:
            if not auto_create:
                unmatched.append((v.get("target") or "")[:80] + "（未开启自动建站）")
                continue
            if _is_private_host(host) and not allow_private_create:
                unmatched.append((v.get("target") or "")[:80] + "（内网目标未自动建站）")
                continue
            if created >= max_create:
                unmatched.append((v.get("target") or "")[:80] + "（自动建站已达上限）")
                continue
            # 本机镜像地址 → 用 127.0.0.1 建应用，避免出现“幽灵应用”
            create_host = "127.0.0.1" if (local_ip and host == local_ip) else host
            try:
                import asset_scanner as _as
                scheme0 = "https" if port == 443 else "http"
                root = _as._http_get(create_host, port, "/", timeout=5, scheme=scheme0)
                org0, icp0 = _as._extract_registration(root)
                hostport = create_host if port in (80, 443) else "%s:%d" % (create_host, port)
                url0 = "%s://%s/" % (scheme0, hostport)
                row0 = m.create_app({
                    "name": (root.get("title") or create_host)[:80],
                    "url": url0, "org": org0 or "",
                    "record_no": icp0 or "", "province": m.province_of_icp(icp0),
                    "port": port, "service_type": "",
                })
                aid = row0["id"]
                created += 1
                emap[(create_host, port)] = aid
                emap[e] = aid
                app_rows[aid] = dict(row0)
                if host != create_host:
                    restore_from, restore_to = host, create_host
                log("  自动创建应用：%s（单位：%s）" % (url0, org0 or "未识别"))
            except Exception as ex:
                log("  自动创建应用失败 %s：%s" % (v.get("target"), ex))
                unmatched.append((v.get("target") or "")[:80])
                continue

        matched += 1
        kind, vid = _import_vuln(v, aid, 0,
                                 target_hint=(app_rows.get(aid) or {}).get("url") or "",
                                 log=log, restore_from=restore_from, restore_to=restore_to)
        if kind == "imported":
            imported += 1
            new_ids.append(vid)
        elif kind == "existing":
            existing += 1
        elif kind == "filtered":
            skipped += 1
        elif kind == "status_skipped":
            status_skipped += 1

    # 把本次同步新增的漏洞归到一个“手动同步”批次，便于在报告页按批次查看
    job_id = 0
    if new_ids:
        try:
            job_id = m.create_job("CyberStrike 手动同步 " + datetime.now().strftime("%Y-%m-%d %H:%M"), "")
            conn = m.get_conn()
            ph = ",".join("?" * len(new_ids))
            conn.execute("UPDATE vulnerabilities SET job_id=? WHERE id IN (%s)" % ph, [job_id] + new_ids)
            conn.commit()
            conn.close()
            m.update_job(job_id, status="done", finished_at=m.now_str(),
                         vuln_count=len(new_ids), asset_count=0, app_count=0,
                         log="从 CyberStrike 漏洞库同步 %d 条漏洞" % len(new_ids))
        except Exception as e:
            log("创建同步批次失败（不影响漏洞导入）：" + str(e))
            job_id = 0
    log("同步完成：匹配 %d，新增 %d，已存在 %d，过滤低价值 %d，状态跳过 %d，未匹配 %d"
        % (matched, imported, existing, skipped, status_skipped, len(unmatched)))
    return {"total": len(vulns), "matched": matched, "imported": imported,
            "existing": existing, "skipped": skipped, "status_skipped": status_skipped,
            "unmatched": len(unmatched), "unmatched_samples": unmatched[:10],
            "created_apps": created, "job_id": job_id}
