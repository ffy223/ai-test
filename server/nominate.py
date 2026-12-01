# -*- coding: utf-8 -*-
"""备案名录采集

- 解析网信办《深度合成服务算法备案清单》PDF（按表头列还原成结构化记录）
- 抓取中央网信办公告页/任意新闻页，自动发现附件（PDF/Word/Excel），下载并提取文本
- 附件无法结构化时，用大模型从文本中提取“单位/应用/类型/链接/备案号”

注意：beian.cac.gov.cn 的公开查询接口带滑块验证码，本模块不绕过验证码；
只采集公开发布的公告与附件。
"""
import io
import json
import re
import ssl
import urllib.parse
import urllib.request

import fitz

import models as m
import ownership
from llm_client import llm

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
MAX_ATTACH = 3
MAX_BYTES = 30 * 1024 * 1024


def _ctx():
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


def _blocked_url(url):
    """禁止抓取云元数据/链路本地地址，避免 SSRF。"""
    try:
        from url_safety import blocked_url as _u_blocked
        if _u_blocked(url):
            return True
    except Exception:
        pass
    try:
        import ipaddress
        import socket as _s
        import urllib.parse as _u
        host = (_u.urlparse(url).hostname or "").strip().lower()
        if not host:
            return True
        if host in ("metadata.google.internal", "metadata", "instance-data"):
            return True
        ip = ipaddress.ip_address(_s.gethostbyname(host))
        return bool(ip.is_link_local or ip.is_multicast or ip.is_unspecified)
    except Exception:
        return False


def _open(url, timeout=25):
    if _blocked_url(url):
        raise RuntimeError("禁止访问该地址（链路本地/元数据地址）")
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    return urllib.request.urlopen(req, timeout=timeout, context=_ctx())


def _decode(raw, content_type=""):
    charset = ""
    m = re.search(r"charset=([\w\-]+)", content_type or "", re.I)
    if m:
        charset = m.group(1)
    for enc in [charset, "utf-8", "gb18030"]:
        if not enc:
            continue
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", "replace")


def _clean(s):
    return re.sub(r"\s+", "", str(s or ""))


# ---------------- PDF 算法备案清单 ----------------
def parse_filing_pdf(data, keywords=("长沙", "湖南")):
    """解析《境内深度合成服务算法备案清单》PDF，返回结构化记录列表。"""
    doc = fitz.open(stream=data, filetype="pdf")
    rows = []
    for page in doc:
        try:
            tabs = page.find_tables().tables
        except Exception:
            tabs = []
        for t in tabs:
            try:
                data_rows = t.extract()
            except Exception:
                continue
            valid = False
            for r in data_rows:
                cells = [_clean(c) for c in r]
                joined = "".join(cells)
                if "主体名称" in joined:
                    valid = True
                    continue
                if "算法名称" in joined or not valid:
                    continue
                item = _row_from_cells(cells)
                if item:
                    rows.append(item)
    doc.close()
    kws = [k for k in (keywords or ()) if k]
    if kws:
        rows = [r for r in rows
                if any(k in (r["org"] + r["product"] + r["algo"]) for k in kws)]
    return rows


def _row_from_cells(cells):
    if len(cells) < 6 or not re.match(r"^\d+$", cells[0] or ""):
        return None
    return {
        "seq": cells[0], "algo": cells[1], "role": cells[2], "org": cells[3],
        "product": cells[4], "purpose": cells[5] if len(cells) > 5 else "",
        "record_no": cells[6] if len(cells) > 6 else "",
    }


def parse_filing_docx(data, keywords=("长沙", "湖南")):
    """解析 Word 版算法备案清单（表格结构）"""
    import docx
    d = docx.Document(io.BytesIO(data))
    rows = []
    for t in d.tables:
        for r in t.rows:
            cells = [_clean(c.text) for c in r.cells]
            joined = "".join(cells)
            if "主体名称" in joined or "算法名称" in joined:
                continue
            item = _row_from_cells(cells)
            if item:
                rows.append(item)
    kws = [k for k in (keywords or ()) if k]
    if kws:
        rows = [r for r in rows if any(k in (r["org"] + r["product"] + r["algo"]) for k in kws)]
    return rows


def _ole_to_docx(data):
    """用本机 Word 把旧版 .doc 另存为 .docx，返回 docx 字节；失败返回 b''"""
    import os
    import tempfile
    fd, path = tempfile.mkstemp(suffix=".doc")
    out = path + "x"
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        import win32com.client
        word = win32com.client.DispatchEx("Word.Application")
        word.Visible = False
        word.DisplayAlerts = 0
        try:
            doc = word.Documents.Open(os.path.abspath(path), ReadOnly=True)
            doc.SaveAs2(os.path.abspath(out), FileFormat=16)
            doc.Close(False)
        finally:
            word.Quit()
        if os.path.exists(out):
            with open(out, "rb") as f:
                return f.read()
        return b""
    except Exception:
        return b""
    finally:
        for f in (path, out):
            try:
                os.unlink(f)
            except Exception:
                pass


def parse_generic_tables(data, name="", keywords=()):
    """通用表格解析：适配“生成式AI备案/算法备案/区块链备案”等不同表头。
    自动找表头（含 单位/主体 与 模型/应用/算法/服务），返回 org/product/record_no/province。"""
    low = (name or "").lower()
    tables = []
    try:
        if data[:4] == b"%PDF" or low.endswith(".pdf"):
            doc = fitz.open(stream=data, filetype="pdf")
            for page in doc:
                try:
                    for t in page.find_tables().tables:
                        tables.append(t.extract())
                except Exception:
                    continue
            doc.close()
        elif low.endswith((".docx", ".doc")) or data[:2] == b"PK":
            import docx
            d = docx.Document(io.BytesIO(data))
            for t in d.tables:
                tables.append([[c.text for c in row.cells] for row in t.rows])
        elif low.endswith((".xlsx", ".xls")) or data[:2] == b"PK":
            import openpyxl
            wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
            for ws in wb.worksheets:
                tables.append([[("" if c is None else str(c)) for c in row] for row in ws.iter_rows(values_only=True)])
    except Exception:
        return []
    rows_out = []
    for tab in tables:
        if not tab:
            continue
        header = None
        for r in tab[:3]:
            cells = [_clean(c) for c in r]
            joined = "".join(cells)
            if ("单位" in joined or "主体" in joined or "企业" in joined) and (
                    "模型" in joined or "应用" in joined or "算法" in joined or "服务" in joined or "产品" in joined):
                header = cells
                break
        if not header:
            continue
        def find(*keys, exclude=()):
            for i, h in enumerate(header):
                if any(x in h for x in exclude):
                    continue
                if any(k in h for k in keys):
                    return i
            return -1
        i_org = find("单位", "主体", "企业")
        i_prod = find("模型", "应用", "产品", "服务", "算法")
        i_rec = find("备案号", "编号", "备案编号")
        i_prov = find("属地", "省", "地区")
        if i_org < 0:
            continue
        for r in tab:
            cells = [_clean(c) for c in r]
            if "".join(cells) == "".join(header) or not any(cells):
                continue
            def g(i):
                return cells[i] if 0 <= i < len(cells) else ""
            org = g(i_org)
            if not org or "单位" in org or len(org) > 60:
                continue
            if "清单" in org or "公告" in org:
                continue
            if org == g(i_prod) and org == g(i_rec):
                continue
            rows_out.append({
                "org": org, "product": g(i_prod), "algo": g(i_prod),
                "record_no": g(i_rec), "province": g(i_prov), "role": "",
            })
    kws = [k for k in (keywords or ()) if k]
    if kws:
        rows_out = [r for r in rows_out if any(k in (r["org"] + r["product"] + r["province"]) for k in kws)]
    return rows_out


_PROD_RE = re.compile_PROD_RE = re.compile(r"^(.*?)[（(](网站|APP|App|app|小程序)[）)]$")


def rows_to_lines(rows):
    """把备案记录转成批量测绘文本框的逐行格式。"""
    out, seen = [], set()
    for r in rows:
        org = r.get("org") or ""
        rec = r.get("record_no") or ""
        prov, city, dist = ownership.detect_place(org, r.get("product"), r.get("algo"))
        products = [p.strip() for p in re.split(r"[、,，;；]+", r.get("product") or "") if p.strip()]
        for p in products:
            if p in ("--", "-"):
                continue
            m = _PROD_RE.match(p)
            if m:
                name, typ = m.group(1).strip(), m.group(2)
            else:
                name, typ = p, "网站"
            prefix = "小程序" if "小程序" in typ else ("APP" if typ.upper() == "APP" else "网站")
            line = "%s:%s,%s,%s,%s,%s,%s" % (prefix, name, org, prov, city, dist, rec)
            line = line.rstrip(",")
            if line not in seen:
                seen.add(line)
                out.append(line)
    return out


# ---------------- 公告/新闻抓取 ----------------
def cac_articles(page=1, page_size=10):
    """中央网信办备案系统公告列表（公开接口，无验证码）"""
    url = "https://beian.cac.gov.cn/api/v1/article/list?page=%d&pageSize=%d" % (page, page_size)
    raw = _open(url, timeout=20).read()
    data = json.loads(raw.decode("utf-8", "replace"))
    return data.get("dataList") or []


_ATT_EXT = re.compile(r"\.(pdf|docx?|xlsx?|csv|zip)$", re.I)


def find_attachments(html, base_url):
    links = re.findall(r'href=["\']([^"\']+)["\']', html or "", re.I)
    out, seen = [], set()
    for link in links:
        link = link.replace("&amp;", "&").strip()
        if not link or link.lower().startswith(("javascript:", "#", "mailto:")):
            continue
        low = link.lower()
        if not ("downloadfile" in low or "download.jsp" in low or "附件" in link or _ATT_EXT.search(low)):
            continue
        full = urllib.parse.urljoin(base_url, link)
        if full in seen:
            continue
        seen.add(full)
        out.append(full)
    return out


def _fix_name(s):
    """http 头默认按 latin-1 解码，中文文件名需还原为 utf-8"""
    s = str(s or "")
    try:
        return s.encode("latin-1").decode("utf-8")
    except Exception:
        return s


def _filename(url, headers):
    cd = headers.get("Content-Disposition", "") if headers else ""
    m = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)", cd or "", re.I)
    if m:
        try:
            return _fix_name(urllib.parse.unquote(m.group(1)))
        except Exception:
            return _fix_name(m.group(1))
    q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    for key in ("fText", "filename", "name"):
        if q.get(key):
            try:
                return urllib.parse.unquote(q[key][0])
            except Exception:
                return q[key][0]
    path = urllib.parse.urlparse(url).path
    return path.rsplit("/", 1)[-1] or "attachment"


def _doc_text(data):
    """旧版 .doc（OLE）转文本：优先 antiword，失败时用 Word COM"""
    import os
    import shutil
    import subprocess
    import tempfile
    fd, path = tempfile.mkstemp(suffix=".doc")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        exe = shutil.which("antiword") or shutil.which("antiword.exe")
        if exe:
            try:
                out = subprocess.run([exe, "-m", "UTF-8.txt", path], capture_output=True, timeout=90)
                txt = out.stdout.decode("utf-8", "replace")
                if txt.strip():
                    return txt
                out = subprocess.run([exe, path], capture_output=True, timeout=90)
                return out.stdout.decode("gb18030", "replace")
            except Exception:
                pass
        try:
            import win32com.client
            word = win32com.client.DispatchEx("Word.Application")
            word.Visible = False
            word.DisplayAlerts = 0
            doc = word.Documents.Open(os.path.abspath(path), ReadOnly=True)
            txt = doc.Content.Text
            doc.Close(False)
            word.Quit()
            return txt
        except Exception:
            return ""
    finally:
        try:
            os.unlink(path)
        except Exception:
            pass


def extract_text(name, data, max_chars=20000):
    low = (name or "").lower()
    if data[:4] == bytes([0xD0, 0xCF, 0x11, 0xE0]) or low.endswith(".doc"):
        return (_doc_text(data) or "")[:max_chars]
    try:
        if data[:4] == b"%PDF" or low.endswith(".pdf"):
            doc = fitz.open(stream=data, filetype="pdf")
            txt = "\n".join(page.get_text() for page in doc)
            doc.close()
            return txt[:max_chars]
        if low.endswith((".docx", ".doc")):
            import docx
            d = docx.Document(io.BytesIO(data))
            parts = [p.text for p in d.paragraphs]
            for t in d.tables:
                for row in t.rows:
                    parts.append("\t".join(c.text for c in row.cells))
            return "\n".join(parts)[:max_chars]
        if low.endswith((".xlsx", ".xls")):
            import openpyxl
            wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
            out = []
            for ws in wb.worksheets:
                out.append("### " + ws.title)
                for row in ws.iter_rows(values_only=True):
                    out.append("\t".join("" if c is None else str(c) for c in row))
            return "\n".join(out)[:max_chars]
        if low.endswith((".csv", ".txt")):
            return _decode(data)[:max_chars]
    except Exception:
        return ""
    return ""


def llm_extract(text, keywords, max_chars=12000):
    """用大模型从附件文本中提取单位/应用信息"""
    if not text:
        return []
    kw = "、".join(keywords or [])
    prompt = (
        "你是数据整理助手。从下面的文本中提取与关键字（%s）相关的 AI/大模型应用或企业信息。\n"
        "输出 JSON 数组，每个元素字段：org（单位全称）、app（应用或产品名）、"
        "type（网站/APP/小程序，无法判断留空）、link（网址，没有留空）、record_no（备案号，没有留空）。\n"
        "只提取文本中真实存在的信息，不要编造；没有相关内容输出 []。只输出 JSON，不要解释。"
    ) % (kw or "不限")
    content = llm.chat([
        {"role": "system", "content": "你只输出合法 JSON。"},
        {"role": "user", "content": prompt + "\n\n文本：\n" + text[:max_chars]},
    ], temperature=0.1, timeout=120)
    if not content:
        return []
    m = re.search(r"\[.*\]", content, re.S)
    if not m:
        return []
    try:
        data = json.loads(m.group(0))
    except Exception:
        return []
    out = []
    for it in data if isinstance(data, list) else []:
        if not isinstance(it, dict):
            continue
        org = str(it.get("org") or "").strip()
        app = str(it.get("app") or "").strip()
        if not org and not app:
            continue
        out.append({
            "org": org, "app": app,
            "type": str(it.get("type") or "").strip(),
            "link": str(it.get("link") or "").strip(),
            "record_no": str(it.get("record_no") or "").strip(),
        })
    return out


def rows_from_items(items):
    """把 LLM 提取结果转成批量测绘行"""
    lines, seen = [], set()
    for it in items:
        org, app = it.get("org") or "", it.get("app") or ""
        prov, city, dist = ownership.detect_place(org, app)
        rec = it.get("record_no") or ""
        link = it.get("link") or ""
        typ = (it.get("type") or "").upper()
        if link:
            line = "%s,%s,%s,%s,%s,%s" % (link, org, prov, city, dist, rec)
        elif "小程序" in typ:
            line = "小程序:%s,%s,%s,%s,%s,%s" % (app or org, org, prov, city, dist, rec)
        elif "APP" in typ:
            line = "APP:%s,%s,%s,%s,%s,%s" % (app or org, org, prov, city, dist, rec)
        else:
            line = "网站:%s,%s,%s,%s,%s,%s" % (app or org, org, prov, city, dist, rec)
        line = line.rstrip(",")
        if line not in seen:
            seen.add(line)
            lines.append(line)
    return lines


def crawl(url, keywords=None, max_attach=MAX_ATTACH):
    """抓取一个公告/新闻页，返回 {title, attachments:[{name,size,chars,rows}], rows, lines}
    附件按“PDF > Word > 其它”优先处理；同一内容去重；结构化解析失败时用大模型提取。"""
    resp = _open(url)
    html = _decode(resp.read(), resp.headers.get("Content-Type", ""))
    title = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.S | re.I)
    if m:
        title = re.sub(r"\s+", " ", m.group(1)).strip()

    atts = find_attachments(html, url)
    import hashlib
    PDF_MAGIC = b"%PDF"
    OLE_MAGIC = bytes([0xD0, 0xCF, 0x11, 0xE0])
    downloaded, failed, seen, seen_name = [], [], set(), set()
    for a in atts[:10]:
        try:
            r = _open(a, timeout=90)
            data = r.read(MAX_BYTES)
            name = _filename(a, r.headers)
        except Exception as e:
            failed.append({"url": a, "name": "", "error": str(e)[:120]})
            continue
        h = hashlib.md5(data).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        # 同一附件常有多个下载地址/版本，按文件名去重
        nk = re.sub(r"[\s（）()]+", "", (name or "").lower())
        if nk and nk in seen_name:
            continue
        if nk:
            seen_name.add(nk)
        if data[:4] == PDF_MAGIC:
            kind = "pdf"
        elif data[:4] == OLE_MAGIC:
            kind = "ole"
        else:
            kind = "other"
        downloaded.append({"url": a, "name": name, "data": data, "kind": kind})

    order = {"pdf": 0, "ole": 1, "other": 2}
    downloaded.sort(key=lambda x: order[x["kind"]])

    out, all_rows, seen_row = [], [], set()
    for d in downloaded[:max_attach]:
        name, data, kind = d["name"], d["data"], d["kind"]
        rows, text, conv = [], "", b""
        try:
            if kind == "pdf":
                rows = parse_filing_pdf(data, keywords or ())
                text = extract_text(name or "x.pdf", data)
            elif kind == "ole":
                conv = _ole_to_docx(data)
                if conv:
                    try:
                        rows = parse_filing_docx(conv, keywords or ())
                    except Exception:
                        rows = []
                    text = extract_text((name or "x") + ".docx", conv)
            else:
                if (name or "").lower().endswith((".docx", ".doc")):
                    try:
                        rows = parse_filing_docx(data, keywords or ())
                    except Exception:
                        rows = []
                text = extract_text(name, data)
        except Exception:
            pass
        if not rows and text:
            try:
                rows = parse_generic_tables(data if kind == "pdf" else (conv or data), name, keywords or ())
            except Exception:
                rows = []
        if not rows and text:
            rows = llm_extract(text, keywords or ())
        out.append({"url": d["url"], "name": name, "size": len(data),
                    "chars": len(text or ""), "rows": rows})
        for r in rows:
            k = (r.get("org"), r.get("product"), r.get("record_no"), r.get("algo"))
            if k in seen_row:
                continue
            seen_row.add(k)
            all_rows.append(r)

    saved = 0
    if all_rows:
        try:
            saved = m.save_filing_records(all_rows, source=title or url)
        except Exception:
            saved = 0
    return {"title": title, "attachments": out + failed, "rows": all_rows,
            "saved": saved,
            "lines": rows_to_lines(all_rows) if all_rows else []}
