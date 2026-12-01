# -*- coding: utf-8 -*-
"""
OSINT 资产关联发现（无 Key 也能用的部分）

- 子域枚举：certspotter + rapiddns + hackertarget（免费），crt.sh 作为尽力补充
- FOFA 查询：需要 FOFA_KEY（环境变量），失败时给出明确提示
"""
import base64
import json
import os
import re
import socket
import ssl
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
TIMEOUT = 20
MAX_SUBDOMAINS = 500


def _ctx():
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


def _get(url, timeout=TIMEOUT):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout, context=_ctx()) as r:
        return r.read().decode("utf-8", "replace")


def normalize_domain(raw):
    d = (raw or "").strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split(":")[0]
    d = d.strip(".")
    if d.startswith("www."):
        d = d[4:]
    return d


def _in_root(name, root):
    return name == root or name.endswith("." + root)


def subdomains(raw_domain, log_cb=None):
    """多源汇总子域。返回 {"domain","subdomains":[{"name","ip"}],"sources":{...}}"""
    log = log_cb or (lambda s: None)
    root = normalize_domain(raw_domain)
    if not root or "." not in root:
        raise RuntimeError("请输入有效域名，如 example.com")
    found = set()
    sources = {}

    # 1) certspotter（免费、无 Key）
    try:
        data = json.loads(_get("https://api.certspotter.com/v1/issuances"
                               "?domain=%s&include_subdomains=true&expand=dns_names" % urllib.parse.quote(root)))
        s = set()
        for it in data or []:
            for n in it.get("dns_names") or []:
                n = str(n).strip().lower().lstrip("*.")
                if "." in n and _in_root(n, root):
                    s.add(n)
        found |= s
        sources["certspotter"] = len(s)
        log("certspotter 返回 %d 个" % len(s))
    except Exception as e:
        sources["certspotter"] = -1
        log("certspotter 不可用：%s" % e)

    # 2) rapiddns（免费、无 Key）
    try:
        html = _get("https://rapiddns.io/subdomain/%s?full=1" % urllib.parse.quote(root))
        pat = r"([a-zA-Z0-9_\-]+(?:\.[a-zA-Z0-9_\-]+)*\.%s)" % re.escape(root)
        s = {m.lower() for m in re.findall(pat, html)}
        found |= s
        sources["rapiddns"] = len(s)
        log("rapiddns 返回 %d 个" % len(s))
    except Exception as e:
        sources["rapiddns"] = -1
        log("rapiddns 不可用：%s" % e)

    # 3) hackertarget（免费、无 Key，有频率限制）
    try:
        txt = _get("https://api.hackertarget.com/hostsearch/?q=%s" % urllib.parse.quote(root))
        s = set()
        for line in txt.splitlines():
            if "," in line:
                n = line.split(",")[0].strip().lower()
                if "." in n and _in_root(n, root):
                    s.add(n)
        found |= s
        sources["hackertarget"] = len(s)
        log("hackertarget 返回 %d 个" % len(s))
    except Exception as e:
        sources["hackertarget"] = -1
        log("hackertarget 不可用：%s" % e)

    # 4) crt.sh（尽力而为，超时短）
    try:
        data = json.loads(_get("https://crt.sh/?q=%s&output=json" % urllib.parse.quote("%." + root), timeout=10))
        s = set()
        for it in data or []:
            for n in str(it.get("name_value", "")).splitlines():
                n = n.strip().lower().lstrip("*.")
                if "." in n and _in_root(n, root):
                    s.add(n)
        found |= s
        sources["crt.sh"] = len(s)
        log("crt.sh 返回 %d 个" % len(s))
    except Exception as e:
        sources["crt.sh"] = -1
        log("crt.sh 不可用（可忽略）：%s" % str(e)[:60])

    # 始终包含根域
    found.add(root)
    names = sorted(found)[:MAX_SUBDOMAINS]

    # 解析 IP（限制并发）
    ip_map = {}

    def _resolve(n):
        try:
            return n, socket.gethostbyname(n)
        except Exception:
            return n, ""

    with ThreadPoolExecutor(max_workers=32) as pool:
        futs = [pool.submit(_resolve, n) for n in names]
        for f in as_completed(futs):
            n, ip = f.result()
            ip_map[n] = ip

    log("汇总 %d 个子域（上限 %d）" % (len(names), MAX_SUBDOMAINS))
    return {
        "domain": root,
        "subdomains": [{"name": n, "ip": ip_map.get(n, "")} for n in names],
        "sources": sources,
    }


# ---------------- FOFA（需要 FOFA_KEY） ----------------
def fofa_configured():
    return bool(os.environ.get("FOFA_KEY", "").strip())


def fofa_account_info():
    key = os.environ.get("FOFA_KEY", "").strip()
    if not key:
        raise RuntimeError("未配置 FOFA_KEY")
    data = json.loads(_get("https://fofa.info/api/v1/info/my?key=%s" % urllib.parse.quote(key)))
    if data.get("error"):
        raise RuntimeError(data.get("errmsg") or "FOFA 鉴权失败")
    return data


def fofa_search(query, size=100, fields="host,ip,port,title,domain,server"):
    """执行 FOFA 查询。每次调用会消耗 Key 所属账户的 F 点数。"""
    key = os.environ.get("FOFA_KEY", "").strip()
    if not key:
        raise RuntimeError("未配置 FOFA_KEY，请在 .env.local 中设置 FOFA_KEY=你的key")
    email = os.environ.get("FOFA_EMAIL", "").strip()
    size = max(1, min(int(size or 100), 500))
    qbase64 = base64.b64encode(query.encode("utf-8")).decode()
    params = {"key": key, "qbase64": qbase64, "size": size, "fields": fields}
    if email:
        params["email"] = email
    url = "https://fofa.info/api/v1/search/all?" + urllib.parse.urlencode(params)
    data = json.loads(_get(url, timeout=30))
    if data.get("error"):
        raise RuntimeError(data.get("errmsg") or "FOFA 查询失败")
    cols = (data.get("fields") or fields.split(","))
    rows = []
    for r in data.get("results") or []:
        rows.append(dict(zip(cols, [str(x) for x in r])))
    return {"query": query, "size": size, "total": data.get("size", len(rows)), "results": rows}


def appstore_search(term, country="cn", limit=20):
    """Apple App Store 搜索（免费、无 Key）：返回应用名、开发者单位、bundleId、商店链接。"""
    term = (term or "").strip()
    if not term:
        raise RuntimeError("请输入应用名称或公司名")
    limit = max(1, min(int(limit or 20), 50))
    params = urllib.parse.urlencode({
        "term": term, "country": country or "cn", "entity": "software", "limit": limit,
    })
    data = json.loads(_get("https://itunes.apple.com/search?" + params, timeout=20))
    items = []
    for r in data.get("results") or []:
        items.append({
            "name": r.get("trackName") or "",
            "seller": r.get("sellerName") or "",
            "bundle_id": r.get("bundleId") or "",
            "url": r.get("trackViewUrl") or "",
            "version": r.get("version") or "",
            "updated": (r.get("currentVersionReleaseDate") or "")[:10],
        })
    return {"term": term, "count": len(items), "results": items}


def reverse_ip(ip, timeout=15):
    """反查同一 IP 上的其他域名（hackertarget 免费接口）"""
    ip = str(ip or "").strip()
    if not ip:
        raise RuntimeError("请输入 IP")
    txt = _get("https://api.hackertarget.com/reverseiplookup/?q=%s" % urllib.parse.quote(ip), timeout=timeout)
    low = txt.lower()
    if "no records" in low or "error" in low or "api count exceeded" in low:
        return {"ip": ip, "domains": [], "note": txt.strip()[:120]}
    doms = []
    for line in txt.splitlines():
        line = line.strip().lower()
        if line and "." in line and " " not in line:
            doms.append(line)
    return {"ip": ip, "domains": sorted(set(doms))}
