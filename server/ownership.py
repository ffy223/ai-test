# -*- coding: utf-8 -*-
"""应用资产归属信息补全

按可靠来源为应用资产补齐：
- 责任单位：仅当为空或“未归属”时，用站点页面备案信息（ICP 主办单位）补全，不凭空猜测
- 省/市/区县：备案号省份 → 单位/名称中的地名 → IP 归属地（pconline，带缓存）
- 应用类别：为空时，非 APP/小程序 的统一填“网站”

所有字段只补空值，不覆盖已有人工数据。
"""
import json
import re
import socket
import urllib.request

import models as m

# 省名（全称）
PROVINCES = [
    "北京市", "天津市", "上海市", "重庆市", "河北省", "山西省", "辽宁省", "吉林省",
    "黑龙江省", "江苏省", "浙江省", "安徽省", "福建省", "江西省", "山东省", "河南省",
    "湖北省", "湖南省", "广东省", "海南省", "四川省", "贵州省", "云南省", "陕西省",
    "甘肃省", "青海省", "内蒙古自治区", "广西壮族自治区", "西藏自治区", "宁夏回族自治区",
    "新疆维吾尔自治区", "香港特别行政区", "澳门特别行政区",
]

# 城市 → 省份（覆盖直辖市及主要地级市）
CITY_PROVINCE = {
    # 湖南
    "长沙": "湖南省", "株洲": "湖南省", "湘潭": "湖南省", "衡阳": "湖南省", "邵阳": "湖南省",
    "岳阳": "湖南省", "常德": "湖南省", "张家界": "湖南省", "益阳": "湖南省", "郴州": "湖南省",
    "永州": "湖南省", "怀化": "湖南省", "娄底": "湖南省", "湘西": "湖南省",
    # 广东
    "广州": "广东省", "深圳": "广东省", "东莞": "广东省", "佛山": "广东省", "珠海": "广东省",
    "惠州": "广东省", "中山": "广东省", "汕头": "广东省", "江门": "广东省",
    # 浙江 / 江苏
    "杭州": "浙江省", "宁波": "浙江省", "温州": "浙江省", "嘉兴": "浙江省", "绍兴": "浙江省",
    "南京": "江苏省", "苏州": "江苏省", "无锡": "江苏省", "常州": "江苏省", "南通": "江苏省",
    # 其它省会/主要城市
    "成都": "四川省", "绵阳": "四川省", "武汉": "湖北省", "宜昌": "湖北省", "西安": "陕西省",
    "郑州": "河南省", "洛阳": "河南省", "济南": "山东省", "青岛": "山东省", "合肥": "安徽省",
    "福州": "福建省", "厦门": "福建省", "南昌": "江西省", "沈阳": "辽宁省", "大连": "辽宁省",
    "哈尔滨": "黑龙江省", "长春": "吉林省", "昆明": "云南省", "贵阳": "贵州省",
    "南宁": "广西壮族自治区", "石家庄": "河北省", "太原": "山西省", "兰州": "甘肃省",
    "西宁": "青海省", "银川": "宁夏回族自治区", "呼和浩特": "内蒙古自治区",
    "拉萨": "西藏自治区", "海口": "海南省", "三亚": "海南省", "乌鲁木齐": "新疆维吾尔自治区",
    "北京": "北京市", "天津": "天津市", "上海": "上海市", "重庆": "重庆市",
}

# 常见城市拼音（商店/英文主体名）
PINYIN_CITY = {
    "changsha": "长沙", "zhuzhou": "株洲", "xiangtan": "湘潭", "beijing": "北京",
    "shanghai": "上海", "shenzhen": "深圳", "guangzhou": "广州", "hangzhou": "杭州",
    "chengdu": "成都", "wuhan": "武汉", "nanjing": "南京", "tianjin": "天津",
    "suzhou": "苏州", "zhengzhou": "郑州", "changde": "常德", "xiangxi": "湘西",
    "xiaoxiang": "长沙", "mango": "长沙",
}


def _clean(s):
    return re.sub(r"\s+", " ", str(s or "")).strip()


def _split_urls(app):
    raw = " ".join(str(app.get(k) or "") for k in ("url", "extra_urls"))
    parts = re.split(r"[\s,，;；]+", raw)
    out = []
    for p in parts:
        p = p.strip()
        if not p:
            continue
        if "://" not in p:
            p = "http://" + p
        if p not in out:
            out.append(p)
    return out


def _host_port(url):
    import urllib.parse
    try:
        p = urllib.parse.urlparse(url)
        host = (p.hostname or "").lower()
        if not host:
            return None
        port = p.port or (443 if p.scheme == "https" else 80)
        return host, port, p.scheme or "http", p.path or "/"
    except Exception:
        return None


def _resolve_ip(host):
    try:
        return socket.gethostbyname(host)
    except Exception:
        return ""


_ICP_THROTTLE_LOCK = __import__("threading").Lock()
_ICP_LAST_REQ = [0.0]


def _icp_throttle(min_interval=1.2):
    """icplishi 有频率限制，串行请求并保持最小间隔"""
    import time
    with _ICP_THROTTLE_LOCK:
        wait = min_interval - (time.time() - _ICP_LAST_REQ[0])
        if wait > 0:
            time.sleep(wait)
        _ICP_LAST_REQ[0] = time.time()


def company_domains(org, timeout=15):
    """按单位名称查 ICP 备案域名（icplishi 公司页），返回 [{record_no, domain}]
    结果缓存 7 天；查不到返回 []。"""
    org = _clean(org)
    if not org:
        return []
    cached = m.cache_get("company_domains", org, ttl_hours=168)
    if cached is not None:
        return cached
    import ssl
    import urllib.parse
    import urllib.request
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    url = "https://icplishi.com/company/%s/" % urllib.parse.quote(org)
    html = ""
    import time as _t
    for attempt in range(2):
        _icp_throttle()
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
            html = urllib.request.urlopen(req, timeout=timeout, context=ctx).read().decode("utf-8", "replace")
            break
        except Exception:
            html = ""
            if attempt == 0:
                _t.sleep(3)
    if not html:
        return []
    # 只解析正文第一张备案表，避免把侧栏“最新查询”混进来
    mtab = re.search(r"<table>(.*?)</table>", html, re.S)
    if not mtab:
        return []
    rows = re.findall(r"<tr>(.*?)</tr>", mtab.group(1), re.S)
    out = []
    for tr in rows:
        rec = re.search(r"([一-龥][ICP备B]{1,3}[0-9A-Za-z\-]{4,30}号(?:-\d+)?)", tr)
        dom = re.search(r'href="/([a-zA-Z0-9][a-zA-Z0-9\-\.]*\.[a-zA-Z]{2,})/"', tr)
        if dom:
            out.append({"record_no": rec.group(1) if rec else "", "domain": dom.group(1).lower()})
    # 去重
    seen, uniq = set(), []
    for it in out:
        if it["domain"] not in seen:
            seen.add(it["domain"])
            uniq.append(it)
    m.cache_put("company_domains", org, uniq)
    return uniq


def icp_query(q):
    """ICP 反查：输入单位名 → 备案域名；输入域名 → 备案主体/备案号。"""
    q = _clean(q)
    if not q:
        return {"type": "", "org": "", "record_no": "", "domains": []}
    # 支持“域名,单位名”写法：直接按单位查同备案主体的域名
    m_pair = re.match(r"^([^,，\s]+)[,，\s]+(.+)$", q)
    if m_pair and "." in m_pair.group(1) and re.search(r"[一-龥]", m_pair.group(2)):
        dom0, org0 = m_pair.group(1), m_pair.group(2).strip()
        doms = [{"domain": dom0, "record_no": ""}]
        for d in company_domains(org0):
            if all(x["domain"] != d["domain"] for x in doms):
                doms.append({"domain": d["domain"], "record_no": d.get("record_no", "")})
        return {"type": "company", "org": org0, "record_no": "", "domains": doms}
    if re.match(r"^([a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}$", q):
        info = icp_lookup(q) or {}
        org0 = info.get("org", "")
        rec0 = info.get("record_no", "")
        doms = [{"domain": q, "record_no": rec0}]
        # 同一备案主体下的其他域名（如万兴的 tomoviee.cn / reelmate.cn）
        if org0:
            try:
                for d in company_domains(org0):
                    dm = d.get("domain")
                    if dm and all(x["domain"] != dm for x in doms):
                        doms.append({"domain": dm, "record_no": d.get("record_no", "")})
            except Exception:
                pass
        return {"type": "domain", "org": org0, "record_no": rec0, "domains": doms}
    doms = company_domains(q)
    if not doms and not q.endswith(("公司", "中心", "研究院", "集团")):
        # 用户常只输入简称，补全常见后缀再试
        for suf in ("有限公司", "股份有限公司", "集团有限公司"):
            doms = company_domains(q + suf)
            if doms:
                q = q + suf
                break
    org = ""
    rec = ""
    if doms:
        info = icp_lookup(doms[0]["domain"]) or {}
        org = info.get("org") or q
        rec = info.get("record_no") or ""
    return {"type": "company", "org": org or q, "record_no": rec,
            "domains": [{"domain": d["domain"], "record_no": d.get("record_no", "")} for d in doms]}


def ip_geo(ip):
    """IP 归属地（pconline 免费接口），带 30 天缓存。返回 {province,city,district,addr}"""
    ip = _clean(ip)
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
        return {}
    cached = m.cache_get("ipgeo", ip, ttl_hours=720)
    if cached is not None:
        return cached
    url = "https://whois.pconline.com.cn/ipJson.jsp?json=true&ip=%s" % ip
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    raw = urllib.request.urlopen(req, timeout=8).read()
    text = raw.decode("gbk", "replace")
    j = json.loads(text)
    if j.get("err"):
        return {}
    out = {
        "province": _clean(j.get("pro")),
        "city": _clean(j.get("city")),
        "district": _clean(j.get("region")),
        "addr": _clean(j.get("addr")),
    }
    m.cache_put("ipgeo", ip, out)
    return out


def detect_place(*texts, allow_pinyin=True):
    """从单位/应用名称/备案信息中识别省市区县（只认已知地名，避免误判）"""
    s = " ".join(_clean(t) for t in texts if t)
    if not s:
        return "", "", ""
    province = ""
    for p in PROVINCES:
        core = p[:-1] if p.endswith(("省", "市")) else ""
        if p in s or (core and core in s):
            province = p
            break
    if not province:
        short = [("广西", "广西壮族自治区"), ("内蒙古", "内蒙古自治区"), ("西藏", "西藏自治区"),
                 ("宁夏", "宁夏回族自治区"), ("新疆", "新疆维吾尔自治区")]
        for a, b in short:
            if a in s:
                province = b
                break
    city = ""
    for c, p in CITY_PROVINCE.items():
        if c in s:
            city = c + ("市" if not c.endswith("市") else "")
            if not province:
                province = p
            break
    if not city and allow_pinyin:
        low = s.lower()
        for py, c in PINYIN_CITY.items():
            if re.search(r"\b" + re.escape(py) + r"\b", low):
                city = c + "市"
                province = province or CITY_PROVINCE.get(c, "")
                break
    district = ""
    if city or province:
        mm = re.search(r"(?:市|省|自治区)[一-龥]{0,6}?([一-龥]{2,6}(?:区|县|旗))", s)
        if mm:
            cand = mm.group(1)
            if cand not in ("城区", "市区", "小区", "辖区"):
                district = cand
    return province, city, district


def icp_lookup(domain, timeout=15):
    """ICP 备案查询（icplishi.com），返回 {org, record_no, icp_type, approved, source}
    备案主体即责任单位，备案号可用于推断省份。结果缓存 7 天。"""
    import ssl
    import urllib.request
    domain = re.sub(r"^https?://", "", str(domain or "").strip().lower()).split("/")[0].split(":")[0]
    if not domain or "." not in domain:
        return {}
    cached = m.cache_get("icp", domain, ttl_hours=168)
    if cached is not None:
        return cached
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    html = ""
    for _ in range(2):
        _icp_throttle()
        try:
            req = urllib.request.Request("https://icplishi.com/%s/" % domain,
                                         headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
            html = urllib.request.urlopen(req, timeout=timeout, context=ctx).read().decode("utf-8", "replace")
            if "备案主体" in html or "备案号" in html:
                break
        except Exception:
            html = ""
    if not html:
        return {}
    out = {}
    mm = re.search(r"备案主体</td>\s*<td>\s*<a[^>]*>([^<]{2,60})</a>", html)
    if mm:
        out["org"] = _clean(mm.group(1))
    mn = re.search(r"备案号</td>\s*<td>[^<]*(?:<[^>]+>\s*)*<a[^>]*>([^<]{5,40})</a>", html)
    if mn:
        out["record_no"] = _clean(mn.group(1))
    mt = re.search(r"备案类型</td>\s*<td>\s*<span>([^<]{1,10})</span>", html)
    if mt:
        out["icp_type"] = _clean(mt.group(1))
    md = re.search(r"审核通过日期</td>\s*<td>\s*<span>([^<]{4,20})</span>", html)
    if md:
        out["approved"] = _clean(md.group(1))
    if out:
        out["source"] = "icplishi.com"
        m.cache_put("icp", domain, out)
    return out


def _page_registration(url, timeout=6):
    """抓取站点首页，提取 ICP 备案号与主办单位"""
    import asset_scanner as _as
    hp = _host_port(url)
    if not hp:
        return "", ""
    host, port, scheme, path = hp
    try:
        resp = _as._http_get(host, port, path or "/", timeout=timeout, scheme=scheme)
    except Exception:
        return "", ""
    if not resp or not resp.get("ok"):
        return "", ""
    try:
        return _as._extract_registration(resp)
    except Exception:
        return "", ""


def plan_app(app, timeout=6):
    """计算单个应用可补全的字段；返回 {字段: 新值} 及来源说明"""
    cur = {
        "org": _clean(app.get("org")),
        "province": _clean(app.get("province")),
        "city": _clean(app.get("city")),
        "district": _clean(app.get("district")),
        "record_no": _clean(app.get("record_no")),
        "ip": _clean(app.get("ip")),
        "app_type": _clean(app.get("app_type")),
    }
    raw_type = _clean(app.get("app_type_raw")).upper()
    plan, src = {}, {}

    # 1) 应用类别：非 APP/小程序 且为空 → 网站
    if not cur["app_type"]:
        if not ("APP" in raw_type or "小程序" in raw_type):
            plan["app_type"] = "网站"
            src["app_type"] = "默认网站"

    # 2) 责任单位 / 备案号：ICP 备案查询（备案主体）优先，页面备案信息兜底
    urls = _split_urls(app)
    icp_org = ""
    if urls and (not cur["org"] or cur["org"] == "未归属" or not cur["record_no"]):
        host = _host_port(urls[0])
        icp_info = {}
        if host:
            try:
                icp_info = icp_lookup(host[0], timeout=max(timeout, 10))
            except Exception:
                icp_info = {}
        icp_org = icp_info.get("org") or ""
        if icp_org and (not cur["org"] or cur["org"] == "未归属"):
            plan["org"] = icp_org
            src["org"] = "ICP 备案主体"
        if icp_info.get("record_no") and not cur["record_no"]:
            plan["record_no"] = icp_info["record_no"]
            src["record_no"] = "ICP 备案查询"
        if (not plan.get("org") and (not cur["org"] or cur["org"] == "未归属")) or                 (not plan.get("record_no") and not cur["record_no"]):
            org, icp = _page_registration(urls[0], timeout=timeout)
            if org and not plan.get("org") and (not cur["org"] or cur["org"] == "未归属"):
                plan["org"] = org
                src["org"] = "站点备案单位"
            if icp and not plan.get("record_no") and not cur["record_no"]:
                plan["record_no"] = icp
                src["record_no"] = "站点备案号"

    # 3) 地名：单位/名称/ICP 备案主体/备案号
    p0, c0, d0 = detect_place(plan.get("org") or app.get("org"), app.get("name"),
                              app.get("model_name"), icp_org,
                              plan.get("record_no") or cur["record_no"], app.get("record_no"))
    if not cur["province"] and not p0 and (plan.get("record_no") or cur["record_no"]):
        p0 = m.province_of_icp(plan.get("record_no") or cur["record_no"])
    if not cur["province"] and p0:
        plan["province"] = p0
        src["province"] = "单位/备案信息"
    if not cur["city"] and c0:
        plan["city"] = c0
        src["city"] = "单位/名称地名"
    if not cur["district"] and d0:
        plan["district"] = d0
        src["district"] = "单位/名称地名"

    # 4) IP 归属地兜底：仅在责任单位未知（空/未归属）时使用，避免把 CDN 机房所在地
    #    误当成责任单位所在地
    unknown_org = (not cur["org"]) or cur["org"] == "未归属"
    if unknown_org and urls and (not plan.get("province") and not cur["province"]
                                 or not plan.get("city") and not cur["city"]
                                 or not plan.get("district") and not cur["district"]):
        ip = cur["ip"]
        hp = _host_port(urls[0])
        if not ip and hp:
            ip = _resolve_ip(hp[0])
            if ip:
                plan["ip"] = ip
                src["ip"] = "域名解析"
        if ip:
            try:
                geo = ip_geo(ip)
            except Exception:
                geo = {}
            if geo:
                if not cur["province"] and not plan.get("province") and geo.get("province"):
                    plan["province"] = geo["province"]
                    src["province"] = "IP 归属地"
                # 市/区县不从 IP 推断：CDN/机房节点常跨市，容易把机房所在地当成单位所在地；
                # 市/区县仅从单位名、应用名、备案信息中识别。

    return plan, src


def backfill(apps, dry_run=True, timeout=6):
    """批量补全；apps 为应用 dict 列表。返回 [{id,name,changes,sources}]"""
    results = []
    for app in apps:
        try:
            plan, src = plan_app(app, timeout=timeout)
        except Exception as e:
            results.append({"id": app.get("id"), "name": app.get("name"),
                            "changes": {}, "sources": {}, "error": str(e)})
            continue
        if plan and not dry_run:
            try:
                m.update_app(app["id"], plan, source="归属补全")
            except Exception as e:
                results.append({"id": app.get("id"), "name": app.get("name"),
                                "changes": plan, "sources": src, "error": str(e)})
                continue
        results.append({"id": app.get("id"), "name": app.get("name"),
                        "changes": plan, "sources": src})
    return results


def pick_candidates(limit=100, ids=None):
    """挑选需要补全的应用：有 URL 且缺单位/地区/类别，或名称中带地名可推断"""
    conn = m.get_conn()
    if ids:
        ph = ",".join("?" * len(ids))
        rows = conn.execute("SELECT * FROM apps WHERE id IN (%s)" % ph, list(ids)).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM apps WHERE COALESCE(org,'') IN ('','未归属') OR COALESCE(province,'')='' "
            "OR COALESCE(city,'')='' OR COALESCE(district,'')='' OR COALESCE(app_type,'')='' "
            "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def backfill_after_import(limit=30, timeout=4):
    """导入后自动补全（有界，避免请求过慢）"""
    apps = pick_candidates(limit=limit)
    if not apps:
        return {"count": 0, "items": []}
    res = backfill(apps, dry_run=False, timeout=timeout)
    filled = sum(1 for r in res if r.get("changes") and not r.get("error"))
    return {"count": filled, "items": res}
