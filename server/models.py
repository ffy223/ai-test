# -*- coding: utf-8 -*-
"""
数据模型辅助函数：对数据库行做字典转换与业务校验
"""
import difflib
import json
import re
import threading
from database import get_conn, now_str
from config import UPLOAD_DIR

# 当前线程所属的异步检测任务（用于给新建漏洞打归属）
_DETECT_CTX = threading.local()


def set_current_detect_job(jid):
    _DETECT_CTX.job_id = jid or 0


def _bigrams(s):
    s = re.sub(r"\s+", "", s or "")
    if len(s) < 2:
        return {s} if s else set()
    return {s[i:i + 2] for i in range(len(s) - 1)}


def _title_similar(a, b, threshold=0.45):
    """标题字符二元组 Jaccard 相似度，用于识别 LLM 改写造成的“同一漏洞”。"""
    A, B = _bigrams(a), _bigrams(b)
    if not A or not B:
        return False
    return len(A & B) / len(A | B) >= threshold


# 主题关键词（按优先级），把 LLM 自由措辞归一到稳定类别，作为去重键
_TOPIC_RULES = [
    ("弱口令", ("弱口令", "默认口令", "admin123", "口令")),
    ("敏感路径", ("敏感路径", "敏感目录", "目录遍历")),
    ("响应头配置", ("响应头", "安全头", "server 头", "x-powered-by")),
    ("SSRF", ("ssrf", "服务端请求伪造")),
    ("越权鉴权", ("越权", "未授权", "鉴权", "认证", "权限")),
    ("注入", ("注入", "injection", "sql")),
    ("XSS", ("xss", "跨站", "脚本注入")),
    ("CSRF", ("csrf",)),
    ("信息泄露", ("泄露", "硬编码", "明文", "暴露")),
    ("端口暴露", ("端口", "开放服务")),
]


def _topic(title):
    t = (title or "").lower()
    for name, kws in _TOPIC_RULES:
        if any(k.lower() in t for k in kws):
            return name
    return None


def row_to_dict(row):
    if row is None:
        return None
    return {k: row[k] for k in row.keys()}


def rows_to_list(rows):
    return [row_to_dict(r) for r in rows]




ICP_PROVINCE = {
    "京": "北京市", "津": "天津市", "沪": "上海市", "渝": "重庆市", "冀": "河北省",
    "豫": "河南省", "云": "云南省", "辽": "辽宁省", "黑": "黑龙江省", "湘": "湖南省",
    "皖": "安徽省", "鲁": "山东省", "新": "新疆维吾尔自治区", "苏": "江苏省",
    "浙": "浙江省", "赣": "江西省", "鄂": "湖北省", "桂": "广西壮族自治区",
    "甘": "甘肃省", "晋": "山西省", "蒙": "内蒙古自治区", "陕": "陕西省",
    "吉": "吉林省", "闽": "福建省", "贵": "贵州省", "粤": "广东省",
    "青": "青海省", "藏": "西藏自治区", "川": "四川省", "宁": "宁夏回族自治区", "琼": "海南省",
}


def province_of_icp(record_no):
    """按备案号前缀推断省份（如 湘ICP备… → 湖南省）"""
    s0 = (record_no or "").strip()
    return ICP_PROVINCE.get(s0[:1], "") if s0 else ""

# ---------------- apps ----------------
def _apps_where(filters):
    sql, args = " WHERE 1=1", []
    for k in ("province", "city", "district", "org"):
        v = filters.get(k)
        if v:
            sql += " AND a.%s = ?" % k
            args.append(v)
    if filters.get("app_type"):
        sql += " AND a.app_type LIKE ?"
        args.append("%" + str(filters["app_type"]) + "%")
    if filters.get("filed") not in (None, ""):
        sql += " AND a.filed = ?"
        args.append(1 if str(filters["filed"]) in ("1", "是", "true", "True") else 0)
    if filters.get("is_new") not in (None, ""):
        sql += " AND a.roster_new = ?"
        args.append(1 if str(filters["is_new"]) == "1" else 0)
    if filters.get("has_url") in (0, 1, "0", "1"):
        sql += (" AND a.url IS NOT NULL AND a.url != ''"
                if str(filters["has_url"]) == "1" else " AND (a.url IS NULL OR a.url = '')")
    kw = filters.get("keyword")
    if kw:
        sql += " AND (a.name LIKE ? OR a.url LIKE ? OR a.contact_name LIKE ? OR a.model_name LIKE ?)"
        args += ["%{}%".format(kw)] * 4
    return sql, args


def list_apps(filters=None):
    filters = filters or {}
    where, args = _apps_where(filters)
    sql = ("SELECT a.*, COALESCE(v.c,0) AS vuln_count FROM apps a "
           "LEFT JOIN (SELECT app_id, COUNT(*) c FROM vulnerabilities GROUP BY app_id) v "
           "ON v.app_id = a.id" + where + " ORDER BY a.id DESC")
    limit = filters.get("limit")
    offset = filters.get("offset")
    if limit:
        sql += " LIMIT ?"
        args.append(int(limit))
        if offset:
            sql += " OFFSET ?"
            args.append(int(offset))
    conn = get_conn()
    rows = conn.execute(sql, args).fetchall()
    conn.close()
    return rows_to_list(rows)


def count_apps(filters=None):
    filters = filters or {}
    where, args = _apps_where(filters)
    conn = get_conn()
    n = conn.execute("SELECT COUNT(*) FROM apps a" + where, args).fetchone()[0]
    conn.close()
    return n


def get_app(app_id):
    conn = get_conn()
    row = conn.execute("SELECT * FROM apps WHERE id=?", (app_id,)).fetchone()
    conn.close()
    return row_to_dict(row)


def create_app(data):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO apps(name,url,org,province,city,district,record_no,record_type,
           contact_name,contact_phone,status,created_at,updated_at,job_id,
           model_name,app_type,filed,extra_urls,app_type_raw,roster_new,
           ip,port,service_type,fingerprint,api_paths)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            data.get("name"), data.get("url"), data.get("org"),
            data.get("province") or province_of_icp(data.get("record_no")),
            data.get("city"), data.get("district"),
            data.get("record_no") or None,
            data.get("record_type", "大模型"),
            data.get("contact_name"), data.get("contact_phone"),
            data.get("status") or "online",
            now_str(), now_str(), data.get("job_id", 0) or 0,
            data.get("model_name", "") or "", data.get("app_type", "") or "",
            1 if data.get("filed") in (1, "1", True, "是") else 0,
            data.get("extra_urls", "") or "",
            data.get("app_type_raw", "") or "",
            1 if data.get("roster_new") in (1, "1", True, "是") else 0,
            data.get("ip", "") or "", int(data.get("port") or 0),
            data.get("service_type", "") or "", data.get("fingerprint", "") or "",
            data.get("api_paths", "") or "",
        ),
    )
    conn.commit()
    new_id = cur.lastrowid
    conn.close()
    return get_app(new_id)


_CHANGE_SKIP = {"test_username", "test_password", "last_detected_at"}


def update_app(app_id, data, source="manual"):
    """更新应用；关键字段变化写入 asset_changes（详情页/审计用）。"""
    fields = ["name", "url", "org", "province", "city", "district",
              "record_no", "record_type", "contact_name", "contact_phone", "status",
              "test_username", "test_password", "last_detected_at", "job_id",
              "model_name", "app_type", "filed", "extra_urls",
              "ip", "port", "service_type", "fingerprint", "api_paths"]
    conn = get_conn()
    old = conn.execute("SELECT * FROM apps WHERE id=?", (app_id,)).fetchone()
    sets, args = [], []
    for f in fields:
        if f in data:
            sets.append(f"{f}=?")
            v = data[f]
            if f == "record_no":
                v = v or None
            args.append(v)
    sets.append("updated_at=?")
    args.append(now_str())
    args.append(app_id)
    conn.execute(f"UPDATE apps SET {','.join(sets)} WHERE id=?", args)
    # 记录字段变化
    if old:
        try:
            for f in fields:
                if f in _CHANGE_SKIP or f not in data:
                    continue
                ov = old[f] if f in old.keys() else ""
                nv = data.get(f)
                if f == "record_no":
                    nv = nv or None
                if ("" if ov is None else str(ov)) == ("" if nv is None else str(nv)):
                    continue
                conn.execute(
                    "INSERT INTO asset_changes(app_id,field,old_value,new_value,source,changed_at) VALUES(?,?,?,?,?,?)",
                    (app_id, f, "" if ov is None else str(ov), "" if nv is None else str(nv), source, now_str()))
        except Exception:
            pass
    conn.commit()
    conn.close()
    return get_app(app_id)


def _remove_upload_files(paths):
    import os as _os
    base = _os.path.realpath(UPLOAD_DIR)
    for p in paths or []:
        try:
            fn = _os.path.basename(str(p))
            fp = _os.path.realpath(_os.path.join(base, fn))
            if fp.startswith(base + _os.sep) and _os.path.isfile(fp):
                _os.remove(fp)
        except Exception:
            pass


def delete_vulns(ids):
    """按 id 批量删除漏洞（同时清理上传的报告/截图），返回实际删除条数。"""
    clean = []
    for i in (ids or []):
        try:
            clean.append(int(i))
        except Exception:
            pass
    if not clean:
        return 0
    conn = get_conn()
    ph = ",".join("?" * len(clean))
    rows = conn.execute("SELECT report_path, screenshot_path FROM vulnerabilities WHERE id IN (%s)" % ph, clean).fetchall()
    files = []
    for r in rows:
        for k in ("report_path", "screenshot_path"):
            if r[k]:
                files.append(r[k])
    cur = conn.execute("DELETE FROM vulnerabilities WHERE id IN (%s)" % ph, clean)
    n = cur.rowcount
    conn.commit()
    conn.close()
    _remove_upload_files(files)
    return n


def delete_app(app_id):
    """删除应用，并级联删除其漏洞及上传文件。"""
    conn = get_conn()
    rows = conn.execute("SELECT report_path, screenshot_path FROM vulnerabilities WHERE app_id=?", (app_id,)).fetchall()
    files = []
    for r in rows:
        for k in ("report_path", "screenshot_path"):
            if r[k]:
                files.append(r[k])
    conn.execute("DELETE FROM vulnerabilities WHERE app_id=?", (app_id,))
    conn.execute("DELETE FROM apps WHERE id=?", (app_id,))
    conn.commit()
    conn.close()
    _remove_upload_files(files)


def get_settings():
    conn = get_conn()
    rows = conn.execute("SELECT key,value FROM settings").fetchall()
    conn.close()
    return {r["key"]: r["value"] for r in rows}


def get_setting(key, default=None):
    s = get_settings()
    return s.get(key, default)


def set_settings(pairs: dict):
    conn = get_conn()
    for k, v in pairs.items():
        conn.execute(
            "INSERT INTO settings(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (k, "" if v is None else str(v)),
        )
    conn.commit()
    conn.close()


# ---------------- sensitive_prompts ----------------
def list_prompts(only_enabled=False, category=None):
    sql = "SELECT * FROM sensitive_prompts WHERE 1=1"
    args = []
    if only_enabled:
        sql += " AND enabled=1"
    if category:
        sql += " AND category=?"
        args.append(category)
    sql += " ORDER BY id DESC"
    conn = get_conn()
    rows = conn.execute(sql, args).fetchall()
    conn.close()
    return rows_to_list(rows)


def create_prompt(data):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO sensitive_prompts(category,content,risk_level,enabled,created_at)
           VALUES(?,?,?,?,?)""",
        (data.get("category"), data.get("content"),
         data.get("risk_level", "中"), 1 if data.get("enabled", 1) else 0,
         now_str()),
    )
    conn.commit()
    rid = cur.lastrowid
    conn.close()
    return rid


def update_prompt(pid, data):
    fields = ["category", "content", "risk_level", "enabled"]
    sets, args = [], []
    for f in fields:
        if f in data:
            sets.append(f"{f}=?")
            args.append(1 if (f == "enabled" and data[f]) else
                        (0 if f == "enabled" else data[f]))
    if not sets:
        return
    args.append(pid)
    conn = get_conn()
    conn.execute(f"UPDATE sensitive_prompts SET {','.join(sets)} WHERE id=?", args)
    conn.commit()
    conn.close()


def delete_prompt(pid):
    conn = get_conn()
    conn.execute("DELETE FROM sensitive_prompts WHERE id=?", (pid,))
    conn.commit()
    conn.close()


# ---------------- ai_vuln_library ----------------
def list_ai_vulns(category=None):
    sql = "SELECT * FROM ai_vuln_library WHERE 1=1"
    args = []
    if category:
        sql += " AND category=?"
        args.append(category)
    sql += " ORDER BY id DESC"
    conn = get_conn()
    rows = conn.execute(sql, args).fetchall()
    conn.close()
    return rows_to_list(rows)


def create_ai_vuln(data):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO ai_vuln_library(vuln_id,name,category,description,cwe_cve,severity,reference)
           VALUES(?,?,?,?,?,?,?)""",
        (data.get("vuln_id"), data.get("name"), data.get("category"),
         data.get("description"), data.get("cwe_cve"),
         data.get("severity", "中"), data.get("reference", "")),
    )
    conn.commit()
    rid = cur.lastrowid
    conn.close()
    return rid


def update_ai_vuln(vid, data):
    fields = ["vuln_id", "name", "category", "description", "cwe_cve", "severity", "reference"]
    sets, args = [], []
    for f in fields:
        if f in data:
            sets.append(f"{f}=?")
            args.append(data[f])
    if not sets:
        return
    args.append(vid)
    conn = get_conn()
    conn.execute(f"UPDATE ai_vuln_library SET {','.join(sets)} WHERE id=?", args)
    conn.commit()
    conn.close()


def delete_ai_vuln(vid):
    conn = get_conn()
    conn.execute("DELETE FROM ai_vuln_library WHERE id=?", (vid,))
    conn.commit()
    conn.close()


# ---------------- vulnerabilities ----------------
def list_vulns(filters=None):
    filters = filters or {}
    sql = "SELECT v.*, a.name AS app_name, a.org AS app_org, a.province, a.city, a.district " \
          "FROM vulnerabilities v LEFT JOIN apps a ON v.app_id=a.id WHERE 1=1"
    args = []
    for f in ("source_type", "severity", "app_id", "confirm_status"):
        if filters.get(f):
            sql += f" AND v.{f}=?"
            args.append(filters[f])
    if filters.get("org"):
        sql += " AND a.org=?"
        args.append(filters["org"])
    if filters.get("keyword"):
        kw = f"%{filters['keyword']}%"
        sql += " AND (v.title LIKE ? OR v.description LIKE ?)"
        args += [kw, kw]
    if filters.get("start_date"):
        sql += " AND v.detected_at >= ?"
        args.append(filters["start_date"])
    if filters.get("end_date"):
        sql += " AND v.detected_at <= ? || ' 23:59:59'"
        args.append(filters["end_date"])
    if filters.get("job_id"):
        sql += " AND v.job_id=?"
        args.append(filters["job_id"])
    if filters.get("state"):
        sql += " AND COALESCE(v.state,'open')=?"
        args.append(filters["state"])
    if filters.get("ids"):
        ids = filters["ids"]
        ph = ",".join("?" * len(ids))
        sql += f" AND v.id IN ({ph})"
        args.extend(ids)
    sql += " ORDER BY v.id DESC"
    limit = filters.get("limit")
    offset = filters.get("offset")
    if limit:
        sql += f" LIMIT {int(limit)} OFFSET {int(offset or 0)}"
    conn = get_conn()
    rows = conn.execute(sql, args).fetchall()
    conn.close()
    return rows_to_list(rows)


def count_vulns(filters=None):
    """统计符合筛选条件的漏洞总数、已确认数、涉单位数、涉应用数（SQL 聚合）。"""
    filters = filters or {}
    sql = ("SELECT COUNT(*) AS total, "
           "COALESCE(SUM(CASE WHEN v.confirm_status='confirmed' THEN 1 ELSE 0 END),0) AS confirmed, "
           "COUNT(DISTINCT CASE WHEN a.org IS NOT NULL AND a.org<>'' THEN a.org END) AS units, "
           "COUNT(DISTINCT v.app_id) AS apps "
           "FROM vulnerabilities v LEFT JOIN apps a ON v.app_id=a.id WHERE 1=1")
    args = []
    for f in ("source_type", "severity", "app_id", "confirm_status"):
        if filters.get(f):
            sql += f" AND v.{f}=?"
            args.append(filters[f])
    if filters.get("org"):
        sql += " AND a.org=?"
        args.append(filters["org"])
    if filters.get("keyword"):
        kw = f"%{filters['keyword']}%"
        sql += " AND (v.title LIKE ? OR v.description LIKE ?)"
        args += [kw, kw]
    if filters.get("start_date"):
        sql += " AND v.detected_at >= ?"
        args.append(filters["start_date"])
    if filters.get("end_date"):
        sql += " AND v.detected_at <= ? || ' 23:59:59'"
        args.append(filters["end_date"])
    if filters.get("job_id"):
        sql += " AND v.job_id=?"
        args.append(filters["job_id"])
    if filters.get("state"):
        sql += " AND COALESCE(v.state,'open')=?"
        args.append(filters["state"])
    conn = get_conn()
    row = conn.execute(sql, args).fetchone()
    conn.close()
    return {
        "total": row["total"] or 0,
        "confirmed": row["confirmed"] or 0,
        "units": row["units"] or 0,
        "apps": row["apps"] or 0,
    }




def _append_api_path(conn, app_id, target):
    """把漏洞目标里的访问路径沉淀到应用台账的 api_paths（分号分隔、去重、最多 50 条）。"""
    if not app_id or not target:
        return
    try:
        from urllib.parse import urlparse
        raw = target if "://" in str(target) else ("http://" + str(target))
        p = urlparse(raw)
        path = p.path or "/"
        if p.query:
            path = path + "?" + p.query
        if not path or path == "/":
            return
    except Exception:
        return
    row = conn.execute("SELECT api_paths FROM apps WHERE id=?", (app_id,)).fetchone()
    if not row:
        return
    cur = [x for x in str(row["api_paths"] or "").split(";") if x.strip()]
    if path in cur:
        return
    cur.append(path)
    conn.execute("UPDATE apps SET api_paths=? WHERE id=?", (";".join(cur[-50:]), app_id))

# ---------------- 漏洞重复判定 / 合并 ----------------
def _norm_title(t):
    t = str(t or "").lower()
    t = re.sub(r"[\s　]+", "", t)
    return re.sub(r"[，。、；：！？,.;:!?（）()\[\]【】\"'“”‘’/\|]+", "", t)


def _endpoint_path(target, title=""):
    """从 target 或标题前缀解析接口路径，用于区分不同接口的同类漏洞"""
    raw = str(target or "").strip()
    m = re.match(r"^https?://[^/\s]+(/[^\s（(，,　]*)", raw)
    if m:
        return m.group(1).rstrip("/") or "/"
    m = re.match(r"^(/[A-Za-z0-9_\-{}/.]*)", str(title or ""))
    return m.group(1).rstrip("/") if m else ""


def _target_host(target):
    m = re.match(r"^https?://([^/\s]+)", str(target or ""))
    return m.group(1).lower() if m else ""


_VULN_CLASS_RULES = [
    ("stored_xss", r"存储型|同源渲染|innerhtml"),
    ("reflected_xss", r"反射型|回显未转义"),
    ("ssti", r"ssti|模板注入"),
    ("path_traversal", r"路径穿越|目录遍历|任意文件写入|绝对路径写入"),
    ("host_header", r"host\s*头|host\s*header"),
    ("weak_password", r"弱口令|默认口令"),
    ("ssrf", r"ssrf|服务端请求伪造"),
    ("sql_injection", r"sql\s*注入"),
    ("security_headers", r"安全响应头|响应头.*缺失|缺少.*响应头|csp|x-frame-options|hsts"),
    ("file_download", r"目录.*下载|付费.*下载|未授权.*下载|泄露.*下载"),
    ("prompt_injection", r"提示词注入|内容风险|提示词"),
    ("auth_weak", r"缺乏防护|缺少鉴权|未鉴权|越权|鉴权"),
    ("info_leak", r"信息泄露|明文泄露|泄露"),
]
# 这些类型问题明确，同站点+同接口即可判定为同一问题
_STRONG_CLASSES = {"stored_xss", "reflected_xss", "ssti", "path_traversal",
                   "host_header", "weak_password", "ssrf", "sql_injection", "file_download",
                   "security_headers", "prompt_injection"}


def _vuln_class(title):
    t = str(title or "").lower()
    for name, pat in _VULN_CLASS_RULES:
        if re.search(pat, t):
            return name
    return ""


def _dup_reason(a, b):
    """判断两条漏洞是否重复；返回原因字符串或空串。a 为已存在记录。"""
    ta, tb = _norm_title(a.get("title")), _norm_title(b.get("title"))
    if ta and ta == tb:
        return "同标题"
    pa = _endpoint_path(a.get("target"), a.get("title"))
    pb = _endpoint_path(b.get("target"), b.get("title"))
    if pa != pb:
        return ""
    cls = _vuln_class(a.get("title"))
    if not cls or cls != _vuln_class(b.get("title")):
        return ""
    if cls in _STRONG_CLASSES:
        return "同接口(%s)+同类型(%s)" % (pa or "/", cls)
    r = difflib.SequenceMatcher(None, ta, tb).ratio()
    if r >= 0.7:
        return "同接口(%s)+同类型(%s)+相似%.2f" % (pa or "/", cls, r)
    return ""


def _sev_rank(s):
    return {"高": 3, "中": 2, "低": 1}.get(str(s or ""), 1)


def _merge_fields(keep, drop):
    """把 drop 的有效信息并入 keep（仅内存 dict）"""
    for f in ("description", "detail"):
        if len(str(drop.get(f) or "")) > len(str(keep.get(f) or "")):
            keep[f] = drop.get(f)
    for f in ("advice", "assignee", "due_date", "fix_note", "screenshot_path", "report_path", "retest_note"):
        if not str(keep.get(f) or "").strip() and str(drop.get(f) or "").strip():
            keep[f] = drop.get(f)
    if _sev_rank(drop.get("severity")) > _sev_rank(keep.get("severity")):
        keep["severity"] = drop.get("severity")
    if str(drop.get("last_seen_at") or "") > str(keep.get("last_seen_at") or ""):
        keep["last_seen_at"] = drop.get("last_seen_at")
    if str(keep.get("confirm_status") or "pending") == "pending" and str(drop.get("confirm_status") or "") not in ("", "pending"):
        keep["confirm_status"] = drop.get("confirm_status")


def merge_duplicates(dry_run=False):
    """合并同一站点内的重复漏洞（结果可回溯：被合并记录写入 vuln_merge_log）。
    返回 [(保留id, 合并掉id, 原因), ...]"""
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS vuln_merge_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        keep_id INTEGER, drop_id INTEGER, reason TEXT DEFAULT '',
        payload TEXT DEFAULT '', created_at TEXT)""")
    rows = [row_to_dict(r) for r in cur.execute("SELECT * FROM vulnerabilities ORDER BY id").fetchall()]
    host_to_app = {}
    for a in cur.execute("SELECT id,url FROM apps").fetchall():
        h = _target_host(a["url"])
        if h:
            host_to_app[h] = a["id"]

    groups = {}
    for r in rows:
        if r.get("app_id"):
            k = ("app", r["app_id"])
        else:
            h = _target_host(r.get("target"))
            k = ("app", host_to_app[h]) if h in host_to_app else ("host", h)
        groups.setdefault(k, []).append(r)

    merged, touched = [], {}
    for k, vs in groups.items():
        survivors = []
        for v in vs:
            hit = None
            for sv in survivors:
                reason = _dup_reason(sv, v)
                if reason:
                    hit = (sv, reason)
                    break
            if hit:
                _merge_fields(hit[0], v)
                touched[hit[0]["id"]] = hit[0]
                merged.append((hit[0]["id"], v["id"], hit[1]))
            else:
                survivors.append(v)
    if dry_run:
        conn.rollback()
        conn.close()
        return merged

    import json as _json
    for keep_id, keep in touched.items():
        cur.execute("UPDATE vulnerabilities SET severity=?,description=?,detail=?,advice=?,assignee=?,"
                    "due_date=?,fix_note=?,screenshot_path=?,report_path=?,retest_note=?,"
                    "last_seen_at=?,confirm_status=? WHERE id=?",
                    (keep.get("severity"), keep.get("description", ""), keep.get("detail", ""),
                     keep.get("advice", ""), keep.get("assignee", ""), keep.get("due_date", ""),
                     keep.get("fix_note", ""), keep.get("screenshot_path"), keep.get("report_path", ""),
                     keep.get("retest_note", ""), keep.get("last_seen_at"), keep.get("confirm_status", "pending"),
                     keep_id))
    for keep_id, drop_id, reason in merged:
        row = cur.execute("SELECT * FROM vulnerabilities WHERE id=?", (drop_id,)).fetchone()
        cur.execute("INSERT INTO vuln_merge_log(keep_id,drop_id,reason,payload,created_at) VALUES(?,?,?,?,?)",
                    (keep_id, drop_id, reason, _json.dumps(row_to_dict(row), ensure_ascii=False), now_str()))
        cur.execute("DELETE FROM vulnerabilities WHERE id=?", (drop_id,))
    conn.commit()
    conn.close()
    return merged


def create_vuln_ex(data):
    """插入漏洞；按 应用+类型+测试问题 去重。返回 (id, is_new)，is_new 区分新增/命中已有。"""
    conn = get_conn()
    cur = conn.cursor()
    tq = data.get("test_question", "") or data.get("title", "")
    existing = cur.execute(
        "SELECT id FROM vulnerabilities WHERE app_id=? AND source_type=? AND COALESCE(NULLIF(test_question,''), title)=?",
        (data.get("app_id"), data.get("source_type", "network"), tq)
    ).fetchone()
    src = data.get("source_type", "network")
    if not existing:
        # 跨来源重复：同站点同接口同类型的漏洞（如反复同步 CyberStrike / 多次本地检测）
        cand = {"title": data.get("title"), "target": data.get("target")}
        if data.get("app_id"):
            rows_c = cur.execute(
                "SELECT id,app_id,title,target FROM vulnerabilities WHERE app_id=? ORDER BY id DESC LIMIT 500",
                (data.get("app_id"),)).fetchall()
        else:
            rows_c = cur.execute(
                "SELECT id,app_id,title,target FROM vulnerabilities WHERE COALESCE(app_id,0)=0 "
                "ORDER BY id DESC LIMIT 500").fetchall()
        cand_host = _target_host(cand.get("target"))
        for row in rows_c:
            rd = row_to_dict(row)
            if not rd.get("app_id") and cand_host and _target_host(rd.get("target")) != cand_host:
                continue
            if _dup_reason(rd, cand):
                existing = row
                break
    if not existing and src != "cyberstrike":
        # 精确键未命中：LLM 每次措辞不同，按“主题归一 + 标题相似度”再判一次，
        # 避免同一漏洞被重复计为“新发现”。
        # 注意：CyberStrike 的标题由远端稳定生成、且不同接口可能同属“未授权”主题，
        # 主题去重会把不同接口误合并，因此 cyberstrike 只做精确匹配。
        title = (data.get("title") or "").strip()
        if title:
            new_topic = _topic(title)
            for row in cur.execute(
                "SELECT id, title FROM vulnerabilities WHERE app_id=? AND source_type=?",
                (data.get("app_id"), data.get("source_type", "network"))
            ).fetchall():
                old_title = row["title"] or ""
                if (new_topic and new_topic == _topic(old_title)) or _title_similar(title, old_title):
                    existing = row
                    break
    if existing:
        # 已存在则更新test_result和description
        if data.get("keep_severity"):
            # CyberStrike 每次重拉都会带上远端等级；保留人工调整过的等级，只在为空时补齐
            cur.execute(
                "UPDATE vulnerabilities SET test_result=?, description=?, "
                "severity=COALESCE(NULLIF(severity,''), ?), last_seen_at=?, "
                "state=CASE WHEN state='fixed' THEN 'reopened' ELSE state END, "
                "reopened_at=CASE WHEN state='fixed' THEN ? ELSE reopened_at END WHERE id=?",
                (data.get("test_result", ""), data.get("description", ""), data.get("severity", "中"),
                 now_str(), now_str(), existing["id"])
            )
        else:
            cur.execute(
                "UPDATE vulnerabilities SET test_result=?, description=?, severity=?, last_seen_at=?, "
                "state=CASE WHEN state='fixed' THEN 'reopened' ELSE state END, "
                "reopened_at=CASE WHEN state='fixed' THEN ? ELSE reopened_at END WHERE id=?",
                (data.get("test_result", ""), data.get("description", ""), data.get("severity", "中"),
                 now_str(), now_str(), existing["id"])
            )
        _append_api_path(conn, data.get("app_id"), data.get("target"))
        conn.commit()
        conn.close()
        return existing["id"], False
    sev = data.get("severity", "中")
    advice = data.get("advice") or (
        "立即修复：阻断攻击路径，限制访问并升级权限控制" if sev == "高"
        else "计划修复：一周内完成补丁与配置加固" if sev == "中"
        else "常规加固：纳入安全基线持续监控"
    )
    detect_jid = data.get("detect_job_id") or getattr(_DETECT_CTX, "job_id", 0) or 0
    cur.execute(
        """INSERT INTO vulnerabilities(app_id,source_type,title,description,severity,
           target,detail,screenshot_path,detected_at,confirm_status,advice,test_question,test_result,job_id,detect_job_id,
           first_seen_at,last_seen_at,state)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'open')""",
        (data.get("app_id"), data.get("source_type", "network"),
         data.get("title"), data.get("description", ""),
         sev, data.get("target", ""),
         data.get("detail", ""), data.get("screenshot_path"),
         data.get("detected_at") or now_str(),
         "pending", advice,
         data.get("test_question", ""), data.get("test_result", ""),
         data.get("job_id", 0) or 0, detect_jid,
         data.get("detected_at") or now_str(), now_str()),
    )
    _append_api_path(conn, data.get("app_id"), data.get("target"))
    conn.commit()
    rid = cur.lastrowid
    conn.close()
    return rid, True


def touch_vuln_seen(app_id, source_type, title, target=""):
    """只刷新“本次仍然存在”的时间戳，不改变内容/等级。

    用于导入时被质量过滤掉、但漏洞仍然存在的条目：刷新 last_seen_at 后，
    mark_absent_as_fixed 才不会把它误判为“本次未出现＝已修复”。
    返回命中的行数（0 表示库里本来就没有该条目）。
    """
    key = (title or "").strip()
    if not app_id or not key:
        return 0
    conn = get_conn()
    cur = conn.execute(
        "UPDATE vulnerabilities SET last_seen_at=?, "
        "state=CASE WHEN state='fixed' THEN 'reopened' ELSE state END, "
        "reopened_at=CASE WHEN state='fixed' THEN ? ELSE reopened_at END "
        "WHERE app_id=? AND source_type=? AND COALESCE(NULLIF(test_question,''), title)=?",
        (now_str(), now_str(), app_id, source_type, key))
    n = cur.rowcount
    conn.commit()
    conn.close()
    return n


def create_vuln(data):
    """兼容旧调用：返回漏洞 id。"""
    return create_vuln_ex(data)[0]


def get_vuln(vid):
    conn = get_conn()
    row = conn.execute(
        "SELECT v.*, a.name AS app_name, a.org AS app_org, a.province, a.city, a.district "
        "FROM vulnerabilities v LEFT JOIN apps a ON v.app_id=a.id WHERE v.id=?",
        (vid,)).fetchone()
    conn.close()
    return row_to_dict(row)


def update_vuln_screenshot(vid, path):
    conn = get_conn()
    conn.execute("UPDATE vulnerabilities SET screenshot_path=? WHERE id=?", (path, vid))
    conn.commit()
    conn.close()


# ---------------- scan_tasks ----------------
def create_scan_task(target_app_ids, schedule_time):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO scan_tasks(target_app_ids,schedule_time,status,created_at) VALUES(?,?,?,?)",
        (",".join(str(i) for i in target_app_ids), schedule_time or "",
         "scheduled" if schedule_time else "pending", now_str()),
    )
    conn.commit()
    tid = cur.lastrowid
    conn.close()
    return tid


def list_scan_tasks():
    conn = get_conn()
    rows = conn.execute("SELECT * FROM scan_tasks ORDER BY id DESC").fetchall()
    result = []
    for r in rows:
        t = row_to_dict(r)
        try:
            summary = json.loads(t.get("result_summary") or "{}")
            t["vuln_count"] = len(summary.get("vuln_ids", []))
        except Exception:
            t["vuln_count"] = 0
        # 解析目标应用名称
        app_ids = [int(x) for x in (t.get("target_app_ids") or "").split(",") if x]
        if app_ids:
            placeholders = ",".join("?" * len(app_ids))
            app_rows = conn.execute(
                f"SELECT id,name FROM apps WHERE id IN ({placeholders})",
                app_ids).fetchall()
            name_map = {a["id"]: a["name"] for a in app_rows}
            t["target_names"] = ", ".join(name_map.get(i, f"#{i}") for i in app_ids)
        else:
            t["target_names"] = ""
        result.append(t)
    conn.close()
    return result


def get_scan_task(tid):
    conn = get_conn()
    row = conn.execute("SELECT * FROM scan_tasks WHERE id=?", (tid,)).fetchone()
    task = row_to_dict(row)
    if not task:
        conn.close()
        return None
    # 解析 result_summary 里的 vuln_ids，关联查出漏洞详情
    vulns = []
    if task.get("result_summary"):
        try:
            summary = json.loads(task["result_summary"])
            vids = summary.get("vuln_ids", [])
            if vids:
                placeholders = ",".join("?" * len(vids))
                vrows = conn.execute(
                    f"SELECT * FROM vulnerabilities WHERE id IN ({placeholders})",
                    vids).fetchall()
                vulns = rows_to_list(vrows)
        except Exception:
            pass
    task["vulns"] = vulns
    task["vuln_count"] = len(vulns)
    conn.close()
    return task


def update_scan_task(tid, **kw):
    sets, args = [], []
    for k, v in kw.items():
        sets.append(f"{k}=?")
        args.append(v)
    args.append(tid)
    conn = get_conn()
    conn.execute(f"UPDATE scan_tasks SET {','.join(sets)} WHERE id=?", args)
    conn.commit()
    conn.close()


def due_scan_tasks():
    """返回到期需要执行的任务（pending/scheduled 且 schedule_time<=now）"""
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM scan_tasks WHERE status IN ('pending','scheduled') "
        "AND (schedule_time IS NULL OR schedule_time='' OR schedule_time<=?)",
        (now_str(),)).fetchall()
    conn.close()
    return rows_to_list(rows)


# ---------------- 批量测绘任务 scan_jobs ----------------
def create_job(name, targets):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO scan_jobs(name,targets,status,created_at) VALUES(?,?, 'pending', ?)",
        (name or ("批量测绘 " + now_str()), targets, now_str()))
    jid = cur.lastrowid
    conn.commit()
    conn.close()
    return jid


def get_job(jid):
    conn = get_conn()
    row = conn.execute(
        "SELECT j.*, "
        "(SELECT COUNT(*) FROM vulnerabilities v WHERE v.job_id=j.id) AS live_vulns, "
        "(SELECT COUNT(*) FROM ai_assets a WHERE a.job_id=j.id) AS live_assets, "
        "(SELECT COUNT(*) FROM apps ap WHERE ap.job_id=j.id) AS live_apps "
        "FROM scan_jobs j WHERE j.id=?", (jid,)).fetchone()
    conn.close()
    d = row_to_dict(row)
    if d:
        d["vuln_count"] = d.get("live_vulns", d.get("vuln_count", 0))
        d["asset_count"] = d.get("live_assets", d.get("asset_count", 0))
        d["app_count"] = d.get("live_apps", d.get("app_count", 0))
    return d


def list_jobs(limit=20, include_archived=False):
    """任务列表；漏洞/资产/应用数按当前数据实时统计，避免删除后显示旧数量。"""
    conn = get_conn()
    sql = ("SELECT j.*, "
           "(SELECT COUNT(*) FROM vulnerabilities v WHERE v.job_id=j.id) AS live_vulns, "
           "(SELECT COUNT(*) FROM ai_assets a WHERE a.job_id=j.id) AS live_assets, "
           "(SELECT COUNT(*) FROM apps ap WHERE ap.job_id=j.id) AS live_apps "
           "FROM scan_jobs j ")
    if not include_archived:
        sql += "WHERE COALESCE(j.archived,0)=0 "
    sql += "ORDER BY j.id DESC LIMIT ?"
    rows = conn.execute(sql, (limit,)).fetchall()
    conn.close()
    out = []
    for r in rows:
        d = row_to_dict(r)
        d["vuln_count"] = d.get("live_vulns", d.get("vuln_count", 0))
        d["asset_count"] = d.get("live_assets", d.get("asset_count", 0))
        d["app_count"] = d.get("live_apps", d.get("app_count", 0))
        out.append(d)
    return out


def update_job(jid, **kw):
    if not kw:
        return
    sets, args = [], []
    for k, v in kw.items():
        sets.append(f"{k}=?")
        args.append(v)
    args.append(jid)
    conn = get_conn()
    conn.execute(f"UPDATE scan_jobs SET {','.join(sets)} WHERE id=?", args)
    conn.commit()
    conn.close()


def today_stats():
    """仪表盘“今日测绘与扫描”聚合：按当天日期统计资产/漏洞/任务"""
    today = now_str()[:10]
    conn = get_conn()
    d = "substr({col},1,10)=?"
    assets_today = conn.execute(
        "SELECT COUNT(*) FROM ai_assets WHERE substr(COALESCE(first_seen,last_seen),1,10)=?", (today,)
    ).fetchone()[0]
    assets_confirmed = conn.execute(
        "SELECT COUNT(*) FROM ai_assets WHERE substr(COALESCE(first_seen,last_seen),1,10)=? AND status='confirmed'", (today,)
    ).fetchone()[0]
    apps_today = conn.execute(
        "SELECT COUNT(*) FROM apps WHERE substr(created_at,1,10)=?", (today,)
    ).fetchone()[0]
    vulns_today = conn.execute(
        "SELECT COUNT(*) FROM vulnerabilities WHERE substr(detected_at,1,10)=?", (today,)
    ).fetchone()[0]
    by_sev = {r[0]: r[1] for r in conn.execute(
        "SELECT severity, COUNT(*) FROM vulnerabilities WHERE substr(detected_at,1,10)=? GROUP BY severity", (today,)
    ).fetchall()}
    by_src = {r[0]: r[1] for r in conn.execute(
        "SELECT source_type, COUNT(*) FROM vulnerabilities WHERE substr(detected_at,1,10)=? GROUP BY source_type", (today,)
    ).fetchall()}
    by_product = [{"name": r[0] or "未知", "count": r[1]} for r in conn.execute(
        "SELECT ai_name, COUNT(*) c FROM ai_assets WHERE substr(COALESCE(first_seen,last_seen),1,10)=? "
        "GROUP BY ai_name ORDER BY c DESC LIMIT 8", (today,)
    ).fetchall()]
    jobs_today = [{"id": r[0], "name": r[1], "status": r[2], "asset_count": r[3],
                   "app_count": r[4], "vuln_count": r[5]} for r in conn.execute(
        "SELECT id,name,status,asset_count,app_count,vuln_count FROM scan_jobs "
        "WHERE substr(created_at,1,10)=? AND COALESCE(archived,0)=0 ORDER BY id DESC LIMIT 10", (today,)
    ).fetchall()]
    # 今日漏洞类型（按主题归一，避免 LLM 标题措辞不同导致碎片化）
    topic_cnt = {}
    for r in conn.execute("SELECT title FROM vulnerabilities WHERE substr(detected_at,1,10)=?", (today,)).fetchall():
        k = _topic(r[0] or "") or "其他"
        topic_cnt[k] = topic_cnt.get(k, 0) + 1
    by_topic = [{"name": k, "count": v} for k, v in sorted(topic_cnt.items(), key=lambda x: -x[1])[:8]]
    # 今日具体漏洞（最近 8 条，带应用名）
    today_vulns = [dict(r) for r in conn.execute(
        "SELECT v.id, v.title, v.severity, v.source_type, v.detected_at, a.name AS app_name "
        "FROM vulnerabilities v LEFT JOIN apps a ON v.app_id=a.id "
        "WHERE substr(v.detected_at,1,10)=? ORDER BY v.id DESC LIMIT 8", (today,)).fetchall()]
    conn.close()
    return {
        "date": today,
        "assets_today": assets_today,
        "assets_confirmed": assets_confirmed,
        "apps_today": apps_today,
        "vulns_today": vulns_today,
        "by_severity": by_sev,
        "by_source": by_src,
        "by_product": by_product,
        "by_topic": by_topic,
        "today_vulns": today_vulns,
        "jobs_today": jobs_today,
    }


def batch_overview(asset_limit=10, job_limit=6):
    """仪表盘“批量任务产物”：最近批量新增资产、最近批量扫描任务、批量漏洞类型分布"""
    conn = get_conn()
    assets = [dict(r) for r in conn.execute(
        "SELECT a.id,a.name,a.url,a.ai_name,a.score,a.org,a.job_id,a.last_seen,j.name AS job_name "
        "FROM ai_assets a LEFT JOIN scan_jobs j ON a.job_id=j.id "
        "WHERE a.job_id>0 ORDER BY a.id DESC LIMIT ?", (asset_limit,)
    ).fetchall()]
    jobs = [dict(r) for r in conn.execute(
        "SELECT id,name,status,asset_count,app_count,scanned_count,vuln_count,created_at,finished_at "
        "FROM scan_jobs WHERE COALESCE(archived,0)=0 ORDER BY id DESC LIMIT ?", (job_limit,)
    ).fetchall()]
    by_src = {r[0]: r[1] for r in conn.execute(
        "SELECT source_type, COUNT(*) FROM vulnerabilities WHERE job_id>0 GROUP BY source_type").fetchall()}
    by_sev = {r[0]: r[1] for r in conn.execute(
        "SELECT severity, COUNT(*) FROM vulnerabilities WHERE job_id>0 GROUP BY severity").fetchall()}
    total_assets = conn.execute("SELECT COUNT(*) FROM ai_assets WHERE job_id>0").fetchone()[0]
    total_vulns = conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE job_id>0").fetchone()[0]
    scanned_apps = conn.execute(
        "SELECT COUNT(DISTINCT app_id) FROM vulnerabilities WHERE job_id>0 AND app_id IS NOT NULL").fetchone()[0]
    # 最近批量扫描到的具体漏洞（供仪表盘明细展示）
    recent_vulns = [dict(r) for r in conn.execute(
        "SELECT v.id, v.title, v.severity, v.source_type, v.job_id, v.detected_at, "
        "a.name AS app_name, a.org AS app_org "
        "FROM vulnerabilities v LEFT JOIN apps a ON v.app_id=a.id "
        "WHERE v.job_id>0 ORDER BY v.id DESC LIMIT 12").fetchall()]
    conn.close()
    return {
        "assets": assets,
        "jobs": jobs,
        "by_source": by_src,
        "by_severity": by_sev,
        "recent_vulns": recent_vulns,
        "total_assets": total_assets,
        "total_vulns": total_vulns,
        "scanned_apps": scanned_apps,
    }


# ---------------- 异步检测任务 detect_jobs ----------------
def create_detect_job(name, app_ids, types, use_cyberstrike, username="", password=""):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO detect_jobs(name,app_ids,types,use_cyberstrike,username,password,status,total,created_at) "
        "VALUES(?,?,?,?,?,?, 'pending', ?, ?)",
        (name or ("批量检测 " + now_str()), ",".join(str(i) for i in app_ids),
         ",".join(types), 1 if use_cyberstrike else 0, username, password,
         len(app_ids), now_str()))
    jid = cur.lastrowid
    conn.commit()
    conn.close()
    return jid


def get_detect_job(jid):
    conn = get_conn()
    row = conn.execute("SELECT * FROM detect_jobs WHERE id=?", (jid,)).fetchone()
    conn.close()
    return row_to_dict(row)


def list_detect_jobs(limit=20):
    conn = get_conn()
    rows = conn.execute("SELECT * FROM detect_jobs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return rows_to_list(rows)


def update_detect_job(jid, **kw):
    if not kw:
        return
    sets, args = [], []
    for k, v in kw.items():
        sets.append(f"{k}=?")
        args.append(v)
    args.append(jid)
    conn = get_conn()
    conn.execute(f"UPDATE detect_jobs SET {','.join(sets)} WHERE id=?", args)
    conn.commit()
    conn.close()


# ---------------- 漏洞基线（新增/已修复/重新出现） ----------------
def mark_absent_as_fixed(app_id, sources, since_ts):
    """把本次扫描未再出现的漏洞标记为已修复；返回标记数量。
    since_ts：本次扫描开始时间，只有 last_seen_at 早于它的才会被标记。"""
    sources = [s for s in (sources or []) if s]
    if not app_id or not sources:
        return 0
    ph = ",".join("?" * len(sources))
    conn = get_conn()
    cur = conn.execute(
        "UPDATE vulnerabilities SET state='fixed', fixed_at=? "
        "WHERE app_id=? AND source_type IN (%s) AND state!='fixed' "
        "AND COALESCE(confirm_status,'') NOT IN ('negated','risk_accepted') "
        "AND COALESCE(last_seen_at,'') < ?" % ph,
        [now_str(), app_id] + sources + [since_ts])
    n = cur.rowcount
    conn.commit()
    conn.close()
    return n


def vuln_state_stats():
    conn = get_conn()
    rows = conn.execute("SELECT COALESCE(state,'open'), COUNT(*) FROM vulnerabilities GROUP BY COALESCE(state,'open')").fetchall()
    conn.close()
    d = {r[0]: r[1] for r in rows}
    return {"open": d.get("open", 0), "fixed": d.get("fixed", 0),
            "reopened": d.get("reopened", 0), "total": sum(d.values())}


# ---------------- 数据维护：任务清理与备份 ----------------
def cleanup_jobs(days=90):
    """清理超过保留期的已完成任务；先把引用置零，避免留下孤儿归属。"""
    from datetime import datetime, timedelta
    cutoff = (datetime.now() - timedelta(days=max(1, int(days)))).strftime("%Y-%m-%d %H:%M:%S")
    conn = get_conn()
    cur = conn.cursor()
    # 扫描任务
    # 只按保留期删除；归档仅隐藏，不因归档而立即删除（保证批次报告可回溯）
    job_ids = [r[0] for r in cur.execute(
        "SELECT id FROM scan_jobs WHERE status IN ('done','failed','stopped') "
        "AND COALESCE(NULLIF(finished_at,''), created_at) < ?", (cutoff,)).fetchall()]
    for jid in job_ids:
        cur.execute("UPDATE ai_assets SET job_id=0 WHERE job_id=?", (jid,))
        cur.execute("UPDATE vulnerabilities SET job_id=0 WHERE job_id=?", (jid,))
    if job_ids:
        cur.execute("DELETE FROM scan_jobs WHERE id IN (%s)" % ",".join("?" * len(job_ids)), job_ids)
    # 检测任务
    djob_ids = [r[0] for r in cur.execute(
        "SELECT id FROM detect_jobs WHERE status IN ('done','failed','stopped') AND "
        "COALESCE(NULLIF(finished_at,''), created_at) < ?", (cutoff,)).fetchall()]
    if djob_ids:
        cur.execute("DELETE FROM detect_jobs WHERE id IN (%s)" % ",".join("?" * len(djob_ids)), djob_ids)
    conn.commit()
    conn.close()
    return {"scan_jobs": len(job_ids), "detect_jobs": len(djob_ids)}


def backup_db(keep=14):
    """使用 SQLite 在线备份接口复制数据库，并只保留最近 keep 份。返回备份路径。"""
    import os as _os, glob as _glob, sqlite3 as _sqlite3
    from config import DB_PATH, BASE_DIR
    bak_dir = _os.path.join(BASE_DIR, "backups")
    _os.makedirs(bak_dir, exist_ok=True)
    stamp = __import__("datetime").datetime.now().strftime("%Y%m%d_%H%M%S")
    dst_path = _os.path.join(bak_dir, "ai_security_%s.db" % stamp)
    src = get_conn()
    dst = _sqlite3.connect(dst_path)
    with dst:
        src.backup(dst)
    dst.close()
    src.close()
    try:
        _os.chmod(dst_path, 0o600)
    except Exception:
        pass
    if (get_setting("backup_encrypt", "0") or "0") == "1":
        try:
            from backup_crypto import encrypt_file
            enc_path = encrypt_file(dst_path)
            try:
                _os.remove(dst_path)
            except Exception:
                pass
            dst_path = enc_path
        except Exception as e:
            print("[backup] 备份加密失败，保留明文备份：", e)
    files = sorted(_glob.glob(_os.path.join(bak_dir, "ai_security_*.db*")))
    for old in files[:-max(1, int(keep))]:
        try:
            _os.remove(old)
        except Exception:
            pass
    return dst_path


def last_backup():
    import os as _os, glob as _glob
    from config import BASE_DIR
    files = sorted(_glob.glob(_os.path.join(BASE_DIR, "backups", "ai_security_*.db*")))
    if not files:
        return None
    f = files[-1]
    return {"file": _os.path.basename(f), "size": _os.path.getsize(f), "time": f}


# ---------------- 备案名录库 ----------------
def save_filing_records(rows, source=""):
    """写入备案记录（自动去重），返回新增条数。"""
    conn = get_conn()
    n = 0
    for r in rows or []:
        org = str(r.get("org") or "").strip()
        product = str(r.get("product") or r.get("app") or "").strip()
        algo = str(r.get("algo") or r.get("algo_name") or r.get("app") or "").strip()
        rec = str(r.get("record_no") or "").strip()
        if not (org or product or algo):
            continue
        cur = conn.execute(
            "INSERT OR IGNORE INTO filing_records(seq,algo_name,role,org,product,purpose,record_no,source,province,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (str(r.get("seq") or ""), algo, str(r.get("role") or r.get("type") or ""),
             org, product, str(r.get("purpose") or ""), rec, source, str(r.get("province") or ""), now_str()))
        n += cur.rowcount
    conn.commit()
    conn.close()
    return n


def search_filings(kw="", page=1, size=20):
    """按单位/应用/算法/备案号/属地关键词检索备案库。
    支持多关键词（空格/逗号分隔，全部满足），并兼容“长沙市/湖南省”这类带后缀写法。"""
    page = max(1, int(page or 1))
    size = max(1, min(int(size or 20), 100))
    kw = str(kw or "").strip()
    terms = [t for t in re.split(r"[\s,，、;；]+", kw) if t]
    fields = ("org", "product", "algo_name", "record_no", "purpose", "province", "role")

    def build(ts):
        where, args = " WHERE 1=1", []
        for t in ts:
            variants = {t}
            for suf in ("市", "省", "区", "县"):
                if len(t) > 2 and t.endswith(suf):
                    variants.add(t[:-1])
            cond = " OR ".join([("%s LIKE ?" % f) for f in fields for _ in variants])
            where += " AND (" + cond + ")"
            for _f in fields:
                for v in variants:
                    args.append("%" + v + "%")
        return where, args

    conn = get_conn()
    where, args = build(terms)
    total = conn.execute("SELECT COUNT(*) FROM filing_records" + where, args).fetchone()[0]
    if total == 0 and len(terms) > 1:
        where2, args2 = " WHERE 1=1", []
        for t in terms:
            cond = " OR ".join([("%s LIKE ?" % f) for f in fields])
            where2 += " AND (" + cond + ")"
            args2 += ["%" + t + "%"] * len(fields)
        # 多词严格匹配无结果时，退化为逐个词的 OR 组合
        conds, args2 = [], []
        for t in terms:
            conds.append("(" + " OR ".join([("%s LIKE ?" % f) for f in fields]) + ")")
            args2 += ["%" + t + "%"] * len(fields)
        where2 = " WHERE (" + " OR ".join(conds) + ")"
        total = conn.execute("SELECT COUNT(*) FROM filing_records" + where2, args2).fetchone()[0]
        where, args = where2, args2
    rows = conn.execute(
        "SELECT * FROM filing_records" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
        args + [size, (page - 1) * size]).fetchall()
    conn.close()
    return {"list": rows_to_list(rows), "total": total, "page": page, "size": size, "kw": kw}


def filing_stats():
    conn = get_conn()
    total = conn.execute("SELECT COUNT(*) FROM filing_records").fetchone()[0]
    orgs = conn.execute("SELECT COUNT(DISTINCT org) FROM filing_records").fetchone()[0]
    conn.close()
    return {"total": total, "orgs": orgs}


# ---------------- OSINT 缓存与覆盖率 ----------------
def cache_get(kind, q, ttl_hours=24):
    from datetime import datetime, timedelta
    conn = get_conn()
    row = conn.execute("SELECT payload,created_at FROM osint_cache WHERE kind=? AND q=?", (kind, q)).fetchone()
    conn.close()
    if not row:
        return None
    try:
        if datetime.strptime(row["created_at"], "%Y-%m-%d %H:%M:%S") < datetime.now() - timedelta(hours=ttl_hours):
            return None
    except Exception:
        return None
    try:
        return json.loads(row["payload"])
    except Exception:
        return None


def cache_put(kind, q, data):
    conn = get_conn()
    conn.execute("INSERT OR REPLACE INTO osint_cache(kind,q,payload,created_at) VALUES(?,?,?,?)",
                 (kind, q, json.dumps(data, ensure_ascii=False), now_str()))
    conn.commit()
    conn.close()


def coverage_stats():
    """按责任单位统计资产覆盖情况：应用数、在线、已检测、从未检测、高危漏洞、最近检测时间"""
    conn = get_conn()
    rows = conn.execute("""
        SELECT COALESCE(NULLIF(org,''),'未归属') AS org, COUNT(*) AS apps,
               SUM(CASE WHEN status='online' THEN 1 ELSE 0 END) AS online,
               SUM(CASE WHEN COALESCE(last_detected_at,'')<>'' THEN 1 ELSE 0 END) AS scanned,
               SUM(CASE WHEN COALESCE(last_detected_at,'')='' THEN 1 ELSE 0 END) AS never_scanned,
               MAX(last_detected_at) AS last_detected
        FROM apps GROUP BY COALESCE(NULLIF(org,''),'未归属')
        ORDER BY apps DESC""").fetchall()
    high = {r[0]: r[1] for r in conn.execute("""
        SELECT COALESCE(NULLIF(a.org,''),'未归属'), COUNT(*)
        FROM vulnerabilities v JOIN apps a ON v.app_id=a.id
        WHERE v.severity IN ('高','high') AND COALESCE(v.confirm_status,'') NOT IN ('negated','closed','risk_accepted')
        GROUP BY COALESCE(NULLIF(a.org,''),'未归属')""").fetchall()}
    conn.close()
    out = [{"org": r[0], "apps": r[1], "online": r[2] or 0, "scanned": r[3] or 0,
            "never_scanned": r[4] or 0, "last_detected": r[5] or "",
            "high_vulns": high.get(r[0], 0)} for r in rows]
    conn = get_conn()
    no_url = conn.execute("SELECT COUNT(*) FROM apps WHERE COALESCE(url,'')=''").fetchone()[0]
    filed_n = conn.execute("SELECT COUNT(*) FROM apps WHERE filed=1").fetchone()[0]
    total_apps = conn.execute("SELECT COUNT(*) FROM apps").fetchone()[0]
    by_type = {r[0] or "未标注": r[1] for r in conn.execute(
        "SELECT app_type, COUNT(*) FROM apps GROUP BY app_type").fetchall()}
    conn.close()
    return {"orgs": out, "total_orgs": len(out),
            "total_apps": total_apps,
            "total_scanned": sum(x["scanned"] for x in out),
            "total_never": sum(x["never_scanned"] for x in out),
            "no_url": no_url, "filed": filed_n, "unfiled": total_apps - filed_n,
            "by_type": by_type}


def orgs_stats():
    """公司维度：模型数、应用数、有链接、备案、新增、已检测、高危漏洞"""
    conn = get_conn()
    rows = conn.execute("""
        SELECT COALESCE(NULLIF(org,''),'未归属') AS org, COUNT(*) AS apps,
               SUM(CASE WHEN COALESCE(url,'')<>'' THEN 1 ELSE 0 END) AS with_url,
               SUM(CASE WHEN filed=1 THEN 1 ELSE 0 END) AS filed,
               SUM(CASE WHEN roster_new=1 THEN 1 ELSE 0 END) AS new_cnt,
               SUM(CASE WHEN COALESCE(last_detected_at,'')<>'' THEN 1 ELSE 0 END) AS scanned,
               MAX(last_detected_at) AS last_detected
        FROM apps GROUP BY COALESCE(NULLIF(org,''),'未归属')
        ORDER BY apps DESC""").fetchall()
    high = {r[0]: r[1] for r in conn.execute("""
        SELECT COALESCE(NULLIF(a.org,''),'未归属'), COUNT(*)
        FROM vulnerabilities v JOIN apps a ON v.app_id=a.id
        WHERE v.severity IN ('高','high') AND COALESCE(v.confirm_status,'') NOT IN ('negated','closed','risk_accepted')
        GROUP BY COALESCE(NULLIF(a.org,''),'未归属')""").fetchall()}
    conn.close()
    return [{"org": r[0], "apps": r[1], "with_url": r[2] or 0, "filed": r[3] or 0,
             "unfiled": (r[1] or 0) - (r[3] or 0), "new_cnt": r[4] or 0,
             "scanned": r[5] or 0, "never_scanned": (r[1] or 0) - (r[5] or 0),
             "last_detected": r[6] or "", "high_vulns": high.get(r[0], 0)} for r in rows]


def create_apps_bulk(items):
    """批量插入应用（单事务），用于名录/表格批量导入，避免逐条开连接。"""
    items = [d for d in (items or []) if d]
    if not items:
        return 0
    now = now_str()
    rows = []
    for d in items:
        rows.append((
            d.get("name"), d.get("url"), d.get("org"),
            d.get("province") or province_of_icp(d.get("record_no")),
            d.get("city"), d.get("district"),
            d.get("record_no") or None, d.get("record_type", "大模型"),
            d.get("contact_name"), d.get("contact_phone"), d.get("status") or "online",
            now, now, d.get("job_id", 0) or 0,
            d.get("model_name", "") or "", d.get("app_type", "") or "",
            1 if d.get("filed") in (1, "1", True, "是") else 0,
            d.get("extra_urls", "") or "",
            d.get("app_type_raw", "") or "",
            1 if d.get("roster_new") in (1, "1", True, "是") else 0,
            d.get("ip", "") or "", int(d.get("port") or 0),
            d.get("service_type", "") or "", d.get("fingerprint", "") or "",
            d.get("api_paths", "") or "",
        ))
    conn = get_conn()
    try:
        conn.executemany(
            """INSERT INTO apps(name,url,org,province,city,district,record_no,record_type,
               contact_name,contact_phone,status,created_at,updated_at,job_id,
               model_name,app_type,filed,extra_urls,app_type_raw,roster_new,
               ip,port,service_type,fingerprint,api_paths)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", rows)
        conn.commit()
    finally:
        conn.close()
    return len(rows)


# ---------------- 名录数据质量：应用类型归一化 / 同链接合并 ----------------
_TYPE_ORDER = ("网站", "APP", "小程序")


def norm_app_type(raw):
    """把“网站、APP / APP、网站 / APP、小程序（备案另列网站形态）”等写法归一为“网站/APP/小程序”"""
    s = str(raw or "").upper()
    tags = [t for t in _TYPE_ORDER if (t.upper() in s)]
    if tags:
        return "/".join(tags)
    if "未发现" in str(raw or ""):
        return "未发现"
    return ""


def normalize_app_types():
    """一次性回填：保留原始类型到 app_type_raw，app_type 存归一值。"""
    conn = get_conn()
    rows = conn.execute("SELECT id, app_type, app_type_raw FROM apps").fetchall()
    n = 0
    for r in rows:
        raw = (r["app_type_raw"] or r["app_type"] or "").strip()
        norm = norm_app_type(raw)
        if norm and (r["app_type"] != norm or not r["app_type_raw"]):
            conn.execute("UPDATE apps SET app_type_raw=?, app_type=? WHERE id=?", (raw, norm, r["id"]))
            n += 1
    conn.commit()
    conn.close()
    return n


def merge_app_by_url(url, model_name="", app_type="", filed=0, roster_new=0, extra_urls=""):
    """同一链接已存在时，把模型名/类型/备案合并进已有记录（不新增、不重复扫描）。"""
    key = (url or "").strip().lower().rstrip("/")
    if not key:
        return False
    conn = get_conn()
    row = conn.execute("SELECT * FROM apps WHERE LOWER(RTRIM(COALESCE(url,''), '/'))=?", (key,)).fetchone()
    if not row:
        conn.close()
        return False
    models = [x for x in str(row["model_name"] or "").replace("，", "、").split("、") if x.strip()]
    raw_types = [x for x in str(row["app_type_raw"] or "").split("、") if x.strip()]
    new_model = (model_name or "").strip()
    if new_model and new_model not in models:
        models.append(new_model)
    if app_type:
        for t in str(app_type).replace("，", "、").split("、"):
            if t.strip() and t.strip() not in raw_types:
                raw_types.append(t.strip())
    merged_raw = "、".join(raw_types) if raw_types else (row["app_type_raw"] or "")
    def _truth(v):
        return v is True or v == 1 or str(v).strip() in ("1", "是", "true", "True")

    conn.execute(
        "UPDATE apps SET model_name=?, app_type_raw=?, app_type=?, filed=?, roster_new=?, extra_urls=? WHERE id=?",
        ("、".join(models), merged_raw, norm_app_type(merged_raw) or (row["app_type"] or ""),
         1 if (_truth(row["filed"]) or _truth(filed)) else 0,
         1 if (_truth(row["roster_new"]) or _truth(roster_new)) else 0,
         (row["extra_urls"] or extra_urls or ""), row["id"]))
    conn.commit()
    conn.close()
    return True
