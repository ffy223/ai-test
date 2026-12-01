# -*- coding: utf-8 -*-
"""
网络漏洞检测：
1) 传统方式采集：常见端口探测、HTTP 指纹、敏感路径
2) 将采集结果交给大模型（DeepSeek/豆包/千问/元宝）做安全分析，输出结构化漏洞判断
3) 目标不可达时不产生"目标不可达"漏洞，直接返回空
"""
import socket
import json
import urllib.parse
import requests
from config import COMMON_PORTS, SENSITIVE_PATHS, SCAN_TIMEOUT
from models import create_vuln_ex, get_app
from llm_client import llm
from database import get_conn


def _normalize_url(target):
    if not target:
        return None, None
    if "://" not in target:
        target = "http://" + target
    p = urllib.parse.urlparse(target)
    return f"{p.scheme}://{p.netloc}", p.hostname


def _probe_port(host, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(SCAN_TIMEOUT)
        r = s.connect_ex((host, port))
        s.close()
        return r == 0
    except Exception:
        return False


def _load_vuln_reference(category=None, limit=30):
    """从漏洞库读取常见漏洞类型作为大模型分析参考"""
    try:
        conn = get_conn()
        sql = "SELECT name, category, severity FROM ai_vuln_library WHERE severity='高'"
        args = []
        if category:
            sql += " AND category=?"
            args.append(category)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        rows = conn.execute(sql, args).fetchall()
        conn.close()
        return [f"[{r['category']}] {r['name']}" for r in rows]
    except Exception:
        return []


def _llm_analyze(collect_data):
    """把采集到的网络信息交给大模型分析，返回漏洞列表"""
    if not llm.available():
        # 未配置大模型时，基于采集结果直接判定
        findings = []
        if collect_data.get("open_ports"):
            findings.append({
                "title": "主机开放常见端口",
                "description": "扫描发现目标主机开放了端口：" + ",".join(map(str, collect_data["open_ports"])),
                "severity": "低",
            })
        if collect_data.get("server_header") or collect_data.get("powered_by"):
            findings.append({
                "title": "HTTP 响应头泄露服务版本",
                "description": "Server/X-Powered-By 头暴露了后端组件信息。",
                "severity": "低",
            })
        for sp in collect_data.get("sensitive_paths", []):
            findings.append({
                "title": f"敏感路径可访问: {sp}",
                "description": f"路径 {sp} 返回 200，可能存在信息泄露。",
                "severity": "高" if sp in ("/.env", "/.git/config", "/admin", "/actuator") else "中",
            })
        return findings

    ref_vulns = _load_vuln_reference(limit=40)
    ref_text = "、".join(ref_vulns) if ref_vulns else "无"
    sys_p = (
        "你是网络安全分析师，同时精通AI大模型应用安全。根据以下目标主机的采集信息，"
        "结合参考的常见漏洞类型清单，列出发现的安全漏洞。\n"
        "【参考漏洞类型】" + ref_text + "\n"
        "请重点关注：开放端口对应的服务漏洞、敏感路径泄露、响应头信息泄露、"
        "以及AI应用常见的提示词注入、API未鉴权、密钥泄露、输入输出未过滤等问题。\n"
        "只输出 JSON 数组，每项含 title(漏洞标题，简短)、description(详细漏洞描述，"
        "说明风险原理、影响范围、证据，不少于80字)、severity(高/中/低)。"
        "如果没有明显漏洞，输出空数组 []。不要输出其他内容。"
    )
    user_p = "采集信息：\n" + json.dumps(collect_data, ensure_ascii=False, indent=2)
    raw = llm.chat([
        {"role": "system", "content": sys_p},
        {"role": "user", "content": user_p},
    ], temperature=0.1)
    if not raw:
        return []
    # 提取 JSON
    try:
        start = raw.index("[")
        end = raw.rindex("]") + 1
        return json.loads(raw[start:end])
    except Exception:
        return []


def scan_app(app_id, log_cb=None):
    """对单个应用执行网络漏洞检测，返回新漏洞 id 列表"""
    def _log(msg):
        if log_cb:
            try: log_cb(msg)
            except Exception: pass

    app = get_app(app_id)
    if not app:
        return []

    # 如果应用已标记为离线，不执行网络检测
    if app.get("status") == "offline":
        _log("应用离线，跳过网络检测")
        return []

    base, host = _normalize_url(app.get("url", ""))
    if not base or not host:
        _log("URL 为空，跳过")
        return []
    try:
        from url_safety import blocked_url
        if blocked_url(base):
            _log("目标为云元数据/链路本地地址，已拒绝访问")
            return []
    except Exception:
        pass

    collect = {"open_ports": [], "server_header": "", "powered_by": "",
               "sensitive_paths": [], "homepage_title": "", "reachable": False}

    # 1) 端口扫描
    _log("正在探测主机 " + str(host) + " 的常见端口（" + str(len(COMMON_PORTS)) + " 个）...")
    for p in COMMON_PORTS:
        if _probe_port(host, p):
            collect["open_ports"].append(p)
    if collect["open_ports"]:
        _log("发现开放端口：" + ",".join(map(str, collect["open_ports"])))
    else:
        _log("未发现开放的常见端口")

    # 2) HTTP 采集
    _log("正在请求首页 " + base + " ...")
    try:
        r = requests.get(base, timeout=SCAN_TIMEOUT, verify=False, allow_redirects=True)
        collect["reachable"] = True
        collect["server_header"] = r.headers.get("Server", "")
        collect["powered_by"] = r.headers.get("X-Powered-By", "")
        collect["homepage_title"] = (r.text or "")[:200]
        _log("首页响应 HTTP " + str(r.status_code) + "，Server=" + (collect["server_header"] or "无") + "，X-Powered-By=" + (collect["powered_by"] or "无"))
    except Exception as e:
        _log("首页请求失败：" + str(e)[:80])
        return []

    # 3) 敏感路径
    _log("正在探测 " + str(len(SENSITIVE_PATHS)) + " 个敏感路径...")
    for path in SENSITIVE_PATHS:
        try:
            pr = requests.get(base + path, timeout=SCAN_TIMEOUT, verify=False, allow_redirects=False)
            if pr.status_code == 200 and len(pr.text) > 0:
                collect["sensitive_paths"].append(path)
                _log("  发现可访问敏感路径：" + path + "（HTTP 200，" + str(len(pr.content)) + " 字节）")
        except Exception:
            continue
    if not collect["sensitive_paths"]:
        _log("未发现可访问的敏感路径")

    # 4) 大模型分析
    if llm.available():
        _log("正在调用大模型分析采集结果...")
    else:
        _log("未配置大模型，基于采集规则直接判定")
    findings = _llm_analyze(collect)
    _log("大模型分析完成，识别出 " + str(len(findings)) + " 个网络安全问题")

    # 5) 入库
    ids = []
    for f in findings:
        vid, is_new = create_vuln_ex({
            "app_id": app_id, "source_type": "network",
            "title": f.get("title", "网络安全问题"),
            "description": f.get("description", ""),
            "severity": f.get("severity", "中"),
            "target": base,
            "detail": json.dumps(collect, ensure_ascii=False)[:500],
            "test_question": "端口/敏感路径探测: " + f.get("title", ""),
            "test_result": json.dumps(collect, ensure_ascii=False)[:500],
            "advice": "建议关闭非必要端口、隐藏 Server 响应头、限制敏感路径访问。",
        })
        if vid and is_new:
            ids.append(vid)
    return ids
