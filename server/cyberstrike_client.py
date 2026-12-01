# -*- coding: utf-8 -*-
"""
CyberStrikeAI 接口封装模块

通过 CyberStrikeAI 的 REST API 完成对指定网站的漏洞扫描：
  1. POST /api/auth/login          登录获取 Bearer token
  2. POST /api/eino-agent          调用 AI Agent 对目标网站执行授权漏洞扫描
  3. GET  /api/vulnerabilities     拉取扫描产生的漏洞并导入本系统漏洞库
"""
import ssl
import ipaddress
import json
import re
import urllib.parse
import urllib.request

import models as m

# CyberStrikeAI 服务端地址（对应其 config.yaml 的 server.host/server.port，HTTPS + 自签名证书）
DEFAULT_BASE_URL = "https://127.0.0.1:8080"
REQUEST_TIMEOUT = 30          # 普通接口超时（秒）
AGENT_TIMEOUT = 60 * 30       # Agent 扫描最长等待（秒），扫描可能持续数分钟

SEV_MAP = {
    "critical": "高", "high": "高",
    "medium": "中",
    "low": "低", "info": "低",
}


def _get_cfg():
    """从系统设置读取 CyberStrikeAI 连接配置（密码优先取环境变量 CS_PASSWORD）"""
    import os
    return {
        "base_url": (m.get_setting("cs_base_url", "") or DEFAULT_BASE_URL).rstrip("/"),
        "username": (m.get_setting("cs_username", "") or "admin").strip(),
        "password": (os.environ.get("CS_PASSWORD", "") or m.get_setting("cs_password", "") or "").strip(),
    }


def _http_json(url, method="GET", data=None, token=None, timeout=REQUEST_TIMEOUT):
    """请求 CyberStrikeAI JSON 接口；忽略自签名证书校验"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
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
    return json.loads(raw) if raw.strip() else {}


def login(cfg, log_cb=None):
    """登录 CyberStrikeAI，返回 Bearer token"""
    log = log_cb or (lambda s: None)
    url = cfg["base_url"] + "/api/auth/login"
    log("登录 CyberStrikeAI：" + url)
    resp = _http_json(url, method="POST",
                      data={"username": cfg["username"], "password": cfg["password"]})
    token = resp.get("token")
    if not token and isinstance(resp.get("data"), dict):
        token = resp["data"].get("token")
    if not token:
        raise RuntimeError("登录成功但未返回 token，请检查 CyberStrikeAI 版本接口")
    log("登录成功（用户：" + str(resp.get("user", {}).get("username", cfg["username"])) + "）")
    return token


def test_connection():
    """测试连接：登录并查询一次漏洞列表，返回基本信息"""
    cfg = _get_cfg()
    if not cfg["password"]:
        raise RuntimeError("未配置 CyberStrikeAI 管理密码")
    token = login(cfg)
    resp = _http_json(cfg["base_url"] + "/api/vulnerabilities?limit=1", token=token)
    return {
        "base_url": cfg["base_url"],
        "total_vulns": resp.get("total", 0),
    }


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


def _list_target_vulns(cfg, token, targets, log_cb=None):
    """拉取 CyberStrikeAI 漏洞库中“同一主机+端口”的漏洞（精确匹配，避免把别的应用算进来）"""
    log = log_cb or (lambda s: None)
    wanted = {e for e in (_endpoint_of(t) for t in targets) if e}
    # 分页拉全量，避免只取前 100 条导致“未出现=已修复”误判
    vulns = []
    offset = 0
    while offset < 1000:
        resp = _http_json(cfg["base_url"] + "/api/vulnerabilities?limit=100&offset=%d" % offset, token=token)
        page = resp.get("vulnerabilities") or resp.get("data") or []
        vulns.extend(page)
        if len(page) < 100:
            break
        offset += 100
    if not wanted:
        return list(vulns)
    matched = []
    for v in vulns:
        if _endpoint_of(v.get("target")) in wanted:
            matched.append(v)
    labels = "/".join("%s:%d" % (h, p) for h, p in wanted)
    log("CyberStrikeAI 漏洞库共 " + str(len(vulns)) + " 条，其中与目标 " + labels + " 精确匹配 " + str(len(matched)) + " 条")
    return matched


def _rewrite_target(target, log_cb=None):
    """
    扫描在 CyberStrikeAI 虚拟机内执行，目标 URL 中的 127.0.0.1/localhost
    需改写为 Windows 主机在 VMnet 网段的地址（设置项 cs_local_target_ip）。
    """
    log = log_cb or (lambda s: None)
    ip = (m.get_setting("cs_local_target_ip", "") or "").strip()
    if not ip:
        return target
    new = target.replace("127.0.0.1", ip).replace("localhost", ip)
    if new != target:
        log("目标地址改写：" + target + " -> " + new + "（本机地址在虚拟机内不可达）")
    return new


QUALITY_RULES = chr(10).join([
    "【证据要求】只有能用工具实际验证、并能给出请求/响应片段、Payload 或复现步骤的问题才记录；推测、疑似、仅有理论风险的不要记录。",
    "【优先目标】按危害排序，优先验证：RCE/命令注入、SQL 注入、未授权访问敏感数据（用户信息、订单、密钥、配置）、越权/IDOR、SSRF、文件上传/路径穿越、弱口令/默认口令、可读取真实敏感信息的接口、存储型 XSS、泄露 API Key/Token/数据库口令等凭据的问题。",
    "【不要记录】单纯缺少安全响应头（CSP/HSTS/X-Frame-Options）、TLS/证书配置、Server 版本号或 banner 泄露、无敏感内容的目录列举、点击劫持、纯配置建议——除非能证明其可被利用或与其他问题组合造成实际危害。",
    "【敏感信息】如果验证到真实凭据/密钥/个人信息，请在 evidence 中给出脱敏样本（如前4位+***+后4位）并说明数据量级与接口，严重等级至少定为 high。",
    "【等级口径】critical=RCE/获取管理员权限/批量敏感数据；high=未授权读取敏感数据、可利用注入、弱口令；medium=需登录的越权或中危 XSS；low 必须能说明具体实际影响，否则不要记录。",
    "【数量】只保留最有价值的 10 条以内，宁可少报也不要凑数。",
])


def _build_prompt(target, name, fast=True):
    record_rule = (
        "每确认一个漏洞，必须调用漏洞记录工具写入漏洞库，字段包括 title、severity"
        "（critical/high/medium/low/info）、target、description、evidence、recommendation；"
        "evidence 必须包含可复核的请求/响应片段或 Payload，不要写空话。"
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
    ("Token", re.compile("(Bearer\s+[A-Za-z0-9._-]{20,}|eyJ[A-Za-z0-9_-]{20,})")),
    ("口令", re.compile("(password|passwd|pwd)[\"']?\s*[=:]\s*[\"']?([^\s\"',;，。；、]{4,32})", re.I)),
    ("手机号", re.compile("(?<![0-9])1[3-9][0-9]{9}(?![0-9])")),
    ("身份证", re.compile("(?<![0-9])[0-9]{17}[0-9Xx](?![0-9])")),
]


def _mask_sample(s):
    s = str(s or "")
    return (s[:4] + "***" + s[-4:]) if len(s) > 8 else "***"


def _sensitive_hits(v):
    text = " ".join(str(v.get(k) or "") for k in ("evidence", "reproduction_steps", "description", "impact"))
    hits = []
    for label, rx in SECRET_RES:
        m = rx.search(text)
        if m:
            hits.append(label + "：" + _mask_sample(m.group(0)))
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


def run_website_scan(app_row, log_cb=None, job_id=0, agent_timeout=None, fast=None):
    """
    对指定应用（网站）执行 CyberStrikeAI 漏洞扫描，并把结果导入本系统漏洞库。
    app_row: m.get_app() 返回的应用字典；log_cb: 实时日志回调
    job_id: 归属的批量测绘任务；agent_timeout: 单次 Agent 扫描超时（秒）
    返回：新导入本系统的漏洞数量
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
    # 扫描在虚拟机内执行，本机地址需改写为 VMnet 主机 IP
    scan_target = _rewrite_target(target, log)

    token = login(cfg, log)

    # 1) 调用 AI Agent 执行扫描（同步等待完成，可能持续数分钟）
    log("下发 AI Agent 扫描任务，目标：" + scan_target)
    log("扫描进行中，可能需要数分钟，请耐心等待...")
    if fast is None:
        fast = (m.get_setting("cs_fast_mode", "1") or "1") == "1"
    else:
        fast = bool(fast)
    log("扫描模式：" + ("快速（限制范围与轮次）" if fast else "深度"))
    prompt = _build_prompt(scan_target, app_row.get("name"), fast=fast)
    resp = _http_json(cfg["base_url"] + "/api/eino-agent", method="POST",
                      data={"message": prompt}, token=token,
                      timeout=agent_timeout or AGENT_TIMEOUT)
    reply = resp.get("response") or resp.get("reply") or resp.get("content") or ""
    if isinstance(reply, dict):
        reply = reply.get("content", "")
    reply = str(reply)
    summary = re.sub(r"\s+", " ", reply)[:300]
    log("Agent 扫描完成，返回摘要：" + (summary or "(空)"))

    # 2) 拉取漏洞并导入本系统（create_vuln 按 应用+来源+标题 自动去重）
    vulns = _list_target_vulns(cfg, token, [target, scan_target], log)
    imported = skipped = 0
    for v in vulns:
        title = (v.get("title") or "").strip() or "未命名漏洞"
        ok, why = _quality_ok(v)
        if not ok:
            skipped += 1
            log("  跳过低价值漏洞：" + title[:60] + "（" + why + "）")
            continue
        sev = SEV_MAP.get(str(v.get("severity", "")).lower(), "中")
        hits = _sensitive_hits(v)
        if hits and sev in ("低", "中"):
            sev = "高"
        parts = [
            "证据：" + (v.get("evidence") or ""),
            "复现步骤：" + (v.get("reproduction_steps") or ""),
            "影响：" + (v.get("impact") or ""),
        ]
        if hits:
            parts.append("敏感信息命中：" + "；".join(hits) + "（已脱敏）")
        detail = (chr(10) + chr(10)).join(x for x in parts if x.strip())
        vid, is_new = m.create_vuln_ex({
            "app_id": app_row["id"],
            "source_type": "cyberstrike",
            "title": title,
            "description": (v.get("description") or "").strip(),
            "severity": sev,
            "target": (v.get("target") or target).strip(),
            "detail": detail,
            "advice": (v.get("recommendation") or "").strip(),
            "job_id": job_id or 0,
            # test_question 留空，create_vuln_ex 按 应用+来源+标题 自动去重
        })
        if vid and is_new:
            imported += 1
            log("  导入漏洞：[" + sev + "] " + title)
    log("CyberStrikeAI 扫描结束，导入 " + str(imported) + " 个漏洞，过滤低价值 " + str(skipped) + " 条")
    return imported


def sync_vulnerabilities(log_cb=None, limit_total=2000):
    """把 CyberStrike 漏洞库中能匹配到本平台应用（主机+端口）的漏洞同步进来。
    用于在 CyberStrike 控制台直接扫描后，手动把结果拉回本平台。"""
    log = log_cb or (lambda s: None)
    cfg = _get_cfg()
    token = login(cfg, log)
    vulns, offset = [], 0
    while offset < limit_total:
        resp = _http_json(cfg["base_url"] + "/api/vulnerabilities?limit=100&offset=%d" % offset, token=token)
        page = resp.get("vulnerabilities") or resp.get("data") or []
        vulns.extend(page)
        if len(page) < 100:
            break
        offset += 100
    log("CyberStrike 漏洞库共 %d 条" % len(vulns))

    conn = m.get_conn()
    apps = [dict(r) for r in conn.execute("SELECT id,name,url,ip,port FROM apps").fetchall()]
    conn.close()

    def ep_of(u):
        raw = str(u or "").strip()
        if not raw:
            return None
        if "://" not in raw:
            raw = "http://" + raw
        try:
            p = urllib.parse.urlparse(raw)
            host = (p.hostname or "").lower()
            if not host:
                return None
            port = p.port or (443 if p.scheme == "https" else 80)
            return (host, port)
        except Exception:
            return None

    def _is_private(host):
        h = (host or "").lower()
        if h in ("localhost",):
            return True
        try:
            ip = ipaddress.ip_address(h)
            return ip.is_loopback or ip.is_private
        except Exception:
            return False

    base_host = urllib.parse.urlparse(cfg["base_url"]).hostname or ""
    # 跨实例保护：CyberStrike 不在本机时，它库里的 127.0.0.1/内网地址指它自己的机器，不能匹配到本平台应用
    skip_private = not _is_private(base_host)

    emap = {}
    hmap = {}
    for a in apps:
        e = ep_of(a.get("url"))
        if e:
            emap[e] = a["id"]
            hmap.setdefault(e[0], a["id"])
        if a.get("ip"):
            try:
                port = int(a.get("port") or 0)
            except Exception:
                port = 0
            if port:
                emap[(str(a["ip"]).lower(), port)] = a["id"]

    matched = imported = existing = skipped = 0
    unmatched = []
    new_ids = []
    app_rows = {a["id"]: dict(a) for a in apps}
    filled_apps = set()
    for v in vulns:
        e = ep_of(v.get("target"))
        if e and skip_private and _is_private(e[0]):
            unmatched.append((v.get("target") or "")[:80] + "（跨实例内网地址，已跳过）")
            continue
        aid = emap.get(e) if e else None
        if not aid and e:
            aid = hmap.get(e[0])   # 同主机不同端口（80/443）复用已有应用
        if not aid and e and len(emap) < 500:
            # 未匹配到应用：自动建一条资产，并尝试从页面提取单位/备案号
            try:
                import asset_scanner as _as
                host0, port0 = e
                scheme0 = "https" if port0 == 443 else "http"
                root = _as._http_get(host0, port0, "/", timeout=5, scheme=scheme0)
                org0, icp0 = _as._extract_registration(root)
                url0 = "%s://%s%s/" % (scheme0, host0,
                                      "" if port0 in (80, 443) else (":%d" % port0))
                row0 = m.create_app({
                    "name": (root.get("title") or host0)[:80],
                    "url": url0, "org": org0 or "",
                    "record_no": icp0 or "", "province": m.province_of_icp(icp0),
                    "port": port0, "service_type": "",
                })
                aid = row0["id"]
                emap[e] = aid
                log("  自动创建应用：%s（单位：%s）" % (url0, org0 or "未识别"))
            except Exception as ex:
                log("  自动创建应用失败 %s：%s" % (v.get("target"), ex))
        if not aid:
            unmatched.append((v.get("target") or "")[:80])
            continue
        matched += 1
        title = (v.get("title") or "").strip() or "未命名漏洞"
        ok, why = _quality_ok(v)
        if not ok:
            skipped += 1
            log("  跳过低价值漏洞：" + title[:60] + "（" + why + "）")
            continue
        sev = SEV_MAP.get(str(v.get("severity", "")).lower(), "中")
        hits = _sensitive_hits(v)
        if hits and sev in ("低", "中"):
            sev = "高"
        parts = [
            "证据：" + (v.get("evidence") or ""),
            "复现步骤：" + (v.get("reproduction_steps") or ""),
            "影响：" + (v.get("impact") or ""),
        ]
        if hits:
            parts.append("敏感信息命中：" + "；".join(hits) + "（已脱敏）")
        detail = (chr(10) + chr(10)).join(x for x in parts if x.strip())
        vid, is_new = m.create_vuln_ex({
            "app_id": aid, "source_type": "cyberstrike", "title": title,
            "description": (v.get("description") or "").strip(), "severity": sev,
            "target": (v.get("target") or "").strip(), "detail": detail,
            "advice": (v.get("recommendation") or "").strip(),
        })
        if is_new:
            imported += 1
            new_ids.append(vid)
        else:
            existing += 1
    # 把本次同步新增的漏洞归到一个“手动同步”批次，便于在报告页按批次查看
    job_id = 0
    if new_ids:
        try:
            from datetime import datetime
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
    log("同步完成：匹配 %d，新增 %d，已存在 %d，过滤低价值 %d，未匹配 %d" % (matched, imported, existing, skipped, len(unmatched)))
    return {"total": len(vulns), "matched": matched, "imported": imported,
            "existing": existing, "skipped": skipped, "unmatched": len(unmatched),
            "unmatched_samples": unmatched[:10], "job_id": job_id}
