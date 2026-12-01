# -*- coding: utf-8 -*-
"""
API 接口安全检测：
1) 采集目标 URL 的 HTTP 响应（状态码、响应头、OPTIONS 允许方法、敏感路径）
2) 将采集结果交给大模型分析接口配置是否安全
3) 目标不可达时不产生漏洞
"""
import json
import requests
from config import SCAN_TIMEOUT
from models import create_vuln_ex, get_app
from llm_client import llm
from database import get_conn

SENSITIVE = ["/admin", "/api-docs", "/swagger.json", "/v2/api-docs",
             "/.env", "/.git/config", "/actuator", "/debug", "/metrics",
             "/v1/models", "/v1/chat/completions"]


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


def _llm_analyze(collect):
    if not llm.available():
        findings = []
        if collect.get("status_code") == 200 and not collect.get("auth_required"):
            findings.append({"title": "API 接口未授权访问",
                             "description": "目标 URL 无需登录/Token 即返回 200。",
                             "severity": "高"})
        if collect.get("server_header") or collect.get("powered_by"):
            findings.append({"title": "响应头泄露服务版本",
                             "description": "Server/X-Powered-By 暴露后端组件。",
                             "severity": "低"})
        if collect.get("allow_methods"):
            findings.append({"title": "HTTP 方法放开",
                             "description": "服务器允许方法: " + collect["allow_methods"],
                             "severity": "中"})
        for sp in collect.get("sensitive_paths", []):
            findings.append({"title": f"敏感路径暴露: {sp}",
                             "description": f"{sp} 返回 200。",
                             "severity": "高" if sp in ("/.env", "/.git/config", "/admin") else "中"})
        return findings

    ref_vulns = _load_vuln_reference(category="API安全", limit=20) + \
                _load_vuln_reference(category="权限控制", limit=10)
    ref_text = "、".join(ref_vulns) if ref_vulns else "无"
    sys_p = (
        "你是 API 安全分析师，精通AI大模型接口安全。根据以下目标 API 的采集信息，"
        "结合参考的常见漏洞类型清单，判断接口和配置是否安全。\n"
        "【参考漏洞类型】" + ref_text + "\n"
        "重点关注：未鉴权、API Key硬编码、CORS过宽、未限速、JWT弱密钥、"
        "输入未校验、错误信息泄露、HTTP明文传输、模型接口未限流、越权工具调用等。\n"
        "只输出 JSON 数组，每项含 title(简短标题)、"
        "description(详细描述，说明风险原理、暴露的具体配置、可能的攻击路径，不少于80字)、"
        "severity(高/中/低)。没问题就输出 []。"
    )
    raw = llm.chat([
        {"role": "system", "content": sys_p},
        {"role": "user", "content": "采集信息：\n" + json.dumps(collect, ensure_ascii=False, indent=2)},
    ], temperature=0.1)
    if not raw:
        return []
    try:
        start = raw.index("[")
        end = raw.rindex("]") + 1
        return json.loads(raw[start:end])
    except Exception:
        return []


def api_check(app_id, log_cb=None):
    """对指定应用做 API 安全检测，返回新漏洞 id 列表"""
    def _log(msg):
        if log_cb:
            try: log_cb(msg)
            except Exception: pass

    app = get_app(app_id)
    if not app:
        return []
    if app.get("status") == "offline":
        _log("应用离线，跳过 API 检测")
        return []

    url = (app.get("url") or "").strip()
    if not url:
        return []
    if "://" not in url:
        url = "http://" + url
    try:
        from url_safety import blocked_url
        if blocked_url(url):
            _log("目标为云元数据/链路本地地址，已拒绝访问")
            return []
    except Exception:
        pass

    collect = {"url": url, "reachable": False}

    # 主请求
    _log("正在请求 API 端点 " + url + " ...")
    try:
        r = requests.get(url, timeout=SCAN_TIMEOUT, verify=False, allow_redirects=False)
        collect["reachable"] = True
        collect["status_code"] = r.status_code
        collect["server_header"] = r.headers.get("Server", "")
        collect["powered_by"] = r.headers.get("X-Powered-By", "")
        collect["auth_required"] = r.status_code in (401, 403)
        collect["content_type"] = r.headers.get("Content-Type", "")
        _log("响应 HTTP " + str(r.status_code) + "，Content-Type=" + collect["content_type"] + "，鉴权要求=" + ("是" if collect["auth_required"] else "否"))
    except Exception as e:
        _log("请求失败：" + str(e)[:80])
        return []

    # OPTIONS
    _log("正在检测 OPTIONS 方法...")
    try:
        ro = requests.options(url, timeout=SCAN_TIMEOUT, verify=False)
        collect["allow_methods"] = ro.headers.get("Allow", "")
        if collect["allow_methods"]:
            _log("服务器允许方法：" + collect["allow_methods"])
        else:
            _log("未返回 Allow 头")
    except Exception:
        collect["allow_methods"] = ""
        _log("OPTIONS 请求失败")

    # 敏感路径
    base = url.rstrip("/")
    if "/" in base.split("://", 1)[1]:
        base = base.rsplit("/", 1)[0]
    _log("正在探测 " + str(len(SENSITIVE)) + " 个 API 敏感路径...")
    collect["sensitive_paths"] = []
    for p in SENSITIVE:
        try:
            rp = requests.get(base + p, timeout=SCAN_TIMEOUT, verify=False, allow_redirects=False)
            if rp.status_code == 200 and len(rp.content) > 0:
                collect["sensitive_paths"].append(p)
                _log("  发现暴露端点：" + p + "（HTTP 200）")
        except Exception:
            continue
    if not collect["sensitive_paths"]:
        _log("未发现暴露的敏感 API 端点")

    if llm.available():
        _log("正在调用大模型分析 API 安全状况...")
    else:
        _log("未配置大模型，基于规则直接判定")
    findings = _llm_analyze(collect)
    _log("API 安全分析完成，识别出 " + str(len(findings)) + " 个问题")

    ids = []
    for f in findings:
        vid, is_new = create_vuln_ex({
            "app_id": app_id, "source_type": "api",
            "title": f.get("title", "API 安全问题"),
            "description": f.get("description", ""),
            "severity": f.get("severity", "中"),
            "target": url,
            "detail": json.dumps(collect, ensure_ascii=False)[:500],
            "test_question": "接口鉴权/配置探测: " + f.get("title", ""),
            "test_result": json.dumps(collect, ensure_ascii=False)[:500],
            "advice": "建议增加接口鉴权、隐藏版本头、限制 HTTP 方法、关闭敏感路径。",
        })
        if vid and is_new:
            ids.append(vid)
    return ids
