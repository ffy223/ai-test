# -*- coding: utf-8 -*-
"""
AI 大模型及算法应用安全检测系统 - Flask 主程序
"""
import os
import json
import re
import secrets
import uuid
import threading
import time
import urllib.parse
from datetime import datetime, timedelta

from flask import (Flask, request, jsonify, render_template, send_file, abort,
                   redirect, url_for, session)
from werkzeug.utils import secure_filename

from config import (BASE_DIR, HOST, PORT, UPLOAD_DIR,
                    ALLOWED_IMAGE_EXT, MAX_UPLOAD_SIZE, LLM_PROVIDERS)
from database import init_db, get_conn, now_str
import models as m

# 实时检测日志：{app_id: [{"time":..., "msg":...}], ...}
DETECT_LOG = {}
DETECT_LOG_LOCK = threading.Lock()

def _log(app_id, msg):
    with DETECT_LOG_LOCK:
        DETECT_LOG.setdefault(app_id, []).append({"time": now_str(), "msg": msg})
from llm_client import llm
import scanner
import content_security
import api_security
import report_exporter
import asset_scanner
import city_ipdb
import cyberstrike_client
import osint

# ---------------- Flask 初始化 ----------------
app = Flask(__name__,
            template_folder=os.path.join(BASE_DIR, "templates"),
            static_folder=os.path.join(BASE_DIR, "static"))
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_SIZE
# 模板改动即时生效（避免改了页面还要重启服务才能看到）
app.config["TEMPLATES_AUTO_RELOAD"] = True
try:
    app.jinja_env.auto_reload = True
except Exception:
    pass
def _load_secret_key():
    env = os.environ.get("SECRET_KEY", "").strip()
    if env:
        return env
    path = os.path.join(BASE_DIR, ".secret_key")
    try:
        with open(path, "r", encoding="utf-8") as f:
            key = f.read().strip()
        if len(key) >= 32:
            return key
    except Exception:
        pass
    key = secrets.token_hex(32)
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(key)
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass
    except Exception:
        pass
    return key


app.secret_key = _load_secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=(os.environ.get("COOKIE_SECURE", "0") == "1"),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    MAX_CONTENT_LENGTH=MAX_UPLOAD_SIZE,
)


# 安全响应头 + 禁止缓存 HTML
@app.after_request
def _security_headers(resp):
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "font-src 'self' https://cdn.jsdelivr.net data:; "
        "img-src 'self' data: blob: https:; "
        "connect-src 'self'; object-src 'none'; base-uri 'self'; "
        "frame-ancestors 'self'; form-action 'self'"
    )
    if os.environ.get("COOKIE_SECURE", "0") == "1":
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp

# 启动时初始化数据库
init_db()
try:
    m.normalize_app_types()
except Exception:
    pass

# ---------------- 登录验证 ----------------
DEFAULT_USER = "admin"
# 测试/特殊环境可通过 CSRF_DISABLED=1 关闭；生产默认开启
CSRF_ENABLED = os.environ.get("CSRF_DISABLED", "0") != "1"
_LOGIN_FAILS = {}
_LOGIN_LOCK = threading.Lock()


def _clear_legacy_password():
    try:
        conn = m.get_conn()
        conn.execute("DELETE FROM settings WHERE key='admin_password'")
        conn.commit()
        conn.close()
    except Exception:
        pass


def _ensure_admin_password_hash():
    """确保存在管理员密码哈希；首次启动用 ADMIN_PASSWORD 或随机密码初始化。"""
    from werkzeug.security import generate_password_hash
    try:
        h = m.get_setting("admin_password_hash", "") or ""
    except Exception:
        h = ""
    legacy = ""
    try:
        legacy = m.get_setting("admin_password", "") or ""
    except Exception:
        legacy = ""
    if h:
        if legacy:
            _clear_legacy_password()
        return h
    env_pw = (os.environ.get("ADMIN_PASSWORD") or "").strip()
    pw = env_pw or legacy
    if not pw:
        pw = secrets.token_urlsafe(12)
        print("[初始化] 未配置管理员密码，已生成随机密码：%s（登录后请立即修改）" % pw)
    h = generate_password_hash(pw)
    m.set_settings({"admin_password_hash": h})
    _clear_legacy_password()
    return h


def _check_admin_password(pwd):
    from werkzeug.security import check_password_hash
    try:
        return check_password_hash(_ensure_admin_password_hash(), str(pwd or ""))
    except Exception:
        return False


# 启动时完成口令哈希初始化/旧明文迁移，首次运行会打印随机初始密码
_ensure_admin_password_hash()


def _sess_epoch():
    try:
        return str(m.get_setting("session_epoch", "1") or "1")
    except Exception:
        return "1"


def _bump_epoch():
    try:
        m.set_settings({"session_epoch": str(int(_sess_epoch()) + 1)})
    except Exception:
        pass


def _login_allowed(ip):
    now = time.time()
    with _LOGIN_LOCK:
        arr = [t for t in _LOGIN_FAILS.get(ip, []) if now - t < 300]
        _LOGIN_FAILS[ip] = arr
        return len(arr) < 5


def _login_fail(ip):
    with _LOGIN_LOCK:
        _LOGIN_FAILS.setdefault(ip, []).append(time.time())


def _login_ok(ip):
    with _LOGIN_LOCK:
        _LOGIN_FAILS.pop(ip, None)


def _csrf_token():
    tok = session.get("csrf")
    if not tok:
        tok = secrets.token_urlsafe(32)
        session["csrf"] = tok
    return tok


@app.context_processor
def _inject_csrf():
    return {"csrf_token": _csrf_token()}


EXCLUDE_PATHS = ("/login", "/logout", "/static")


@app.before_request
def require_login():
    path = request.path
    if path.startswith(EXCLUDE_PATHS):
        return None
    if not session.get("user"):
        if path.startswith("/api/"):
            return jsonify({"code": 401, "msg": "未登录"}), 401
        return redirect("/login")
    # 会话吊销：登出/改密后旧 Cookie 立即失效
    if str(session.get("epoch", "")) != _sess_epoch():
        session.clear()
        if path.startswith("/api/"):
            return jsonify({"code": 401, "msg": "登录已失效，请重新登录"}), 401
        return redirect("/login")
    # CSRF：所有状态变更 API 必须携带会话内 token
    if CSRF_ENABLED and request.method in ("POST", "PUT", "DELETE", "PATCH") \
            and path.startswith("/api/"):
        tok = session.get("csrf")
        sent = request.headers.get("X-CSRF-Token")
        if not tok or not sent or not secrets.compare_digest(str(tok), str(sent)):
            return jsonify({"code": 403, "msg": "CSRF 校验失败，请刷新页面后重试"}), 403


# ---------------- 页面路由 ----------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if session.get("user"):
            return redirect("/")
        return render_template("login.html")
    ip = request.remote_addr or ""
    if not _login_allowed(ip):
        return jsonify({"code": 1, "msg": "尝试次数过多，请 5 分钟后再试"}), 429
    data = request.get_json(silent=True) or request.form
    user = str(data.get("username", "")).strip()
    pwd = str(data.get("password", ""))
    if user == DEFAULT_USER and _check_admin_password(pwd):
        session.clear()
        session["user"] = user
        session["epoch"] = _sess_epoch()
        session.permanent = True
        _login_ok(ip)
        return jsonify({"code": 0, "msg": "登录成功"})
    _login_fail(ip)
    return jsonify({"code": 1, "msg": "用户名或密码错误"}), 401


@app.route("/logout")
def logout():
    _bump_epoch()
    session.clear()
    return redirect("/login")


# ---------------- 用户信息 ----------------
@app.route("/api/profile", methods=["GET"])
def api_profile_get():
    from models import get_setting
    return jsonify({"code": 0, "data": {
        "username": session.get("user", DEFAULT_USER),
        "real_name": get_setting("admin_real_name", "系统管理员"),
        "phone": get_setting("admin_phone", ""),
    }})


@app.route("/api/profile", methods=["PUT"])
def api_profile_put():
    from models import set_settings
    data = request.get_json(force=True) or {}
    pairs = {}
    if data.get("real_name") is not None:
        pairs["admin_real_name"] = str(data["real_name"]).strip()
    if data.get("phone") is not None:
        pairs["admin_phone"] = str(data["phone"]).strip()
    new_pw = str(data.get("password") or "").strip()
    if new_pw:
        if len(new_pw) < 8:
            return jsonify({"code": 1, "msg": "新密码至少 8 位"}), 400
        if not _check_admin_password(str(data.get("current_password") or "")):
            return jsonify({"code": 1, "msg": "当前密码不正确"}), 400
        from werkzeug.security import generate_password_hash
        pairs["admin_password_hash"] = generate_password_hash(new_pw)
    set_settings(pairs)
    if new_pw:
        _clear_legacy_password()
        _bump_epoch()
        session["epoch"] = _sess_epoch()
    return jsonify({"code": 0})


@app.route("/")
def page_dashboard():
    return render_template("dashboard.html")


@app.route("/apps")
def page_apps():
    return render_template("apps.html")


@app.route("/ai-assets")
def page_ai_assets():
    return render_template("ai_assets.html")


@app.route("/reports")
def page_reports():
    return render_template("reports.html")


@app.route("/prompts")
def page_prompts():
    return render_template("prompts.html")


@app.route("/vulns")
def page_vulns():
    return render_template("vulns.html")


@app.route("/settings")
def page_settings():
    return render_template("settings.html")


# ---------------- 应用登记 ----------------
@app.route("/api/apps", methods=["GET"])
def api_apps_list():
    args = request.args
    filters = dict(args)
    if args.get("page") or args.get("size"):
        try:
            page = max(1, int(args.get("page") or 1))
        except Exception:
            page = 1
        try:
            size = max(5, min(int(args.get("size") or 30), 200))
        except Exception:
            size = 30
        filters["limit"] = size
        filters["offset"] = (page - 1) * size
        rows = m.list_apps(filters)
        total = m.count_apps(filters)
        for r in rows:
            if not r.get("record_no"):
                r["record_no"] = "未备案"
        return jsonify({"code": 0, "data": {"list": rows, "total": total, "page": page, "size": size}})
    rows = m.list_apps(filters)
    # 未备案显示"未备案"
    for r in rows:
        if not r.get("record_no"):
            r["record_no"] = "未备案"
    return jsonify({"code": 0, "data": rows, "total": len(rows)})


@app.route("/api/apps", methods=["POST"])
def api_apps_create():
    data = request.get_json(force=True)
    if not data.get("name") or not data.get("url"):
        return jsonify({"code": 1, "msg": "应用名称与URL必填"}), 400
    row = m.create_app(data)
    return jsonify({"code": 0, "data": row})


# Excel/CSV 批量导入：下载模板
@app.route("/api/apps/import-template", methods=["GET"])
def api_apps_import_template():
    """导入模板：单一名录格式（与《长沙市大模型 AI 应用名录》一致）"""
    import openpyxl
    from io import BytesIO
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "导入模板"
    headers = ["序号", "公司名", "大模型备案名", "应用类型", "对应链接", "是否新增", "是否备案"]
    ws.append(headers)
    ws.append([1, "某某科技有限公司", "某某多模态大模型算法", "网站、APP",
               "https://example.com/ | 应用商店搜索“某某AI”", "是", "是"])
    for i, w in enumerate([6, 30, 34, 16, 52, 10, 10], start=1):
        ws.column_dimensions[openpyxl.utils.get_column_letter(i)].width = w
    bio = BytesIO()
    wb.save(bio)
    bio.seek(0)
    return send_file(bio, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                     as_attachment=True, download_name="导入模板.xlsx")


def _split_links(raw):
    """拆分“对应链接”：支持 | ｜ ; ； 换行；只保留 http(s) 链接，去重保序"""
    text = str(raw or "")
    for ch in ["|", "｜", ";", "；"]:
        text = text.replace(ch, chr(10))
    urls = []
    for p in text.split():
        p = p.strip().strip("，,。 ")
        if p.lower().startswith(("http://", "https://")):
            urls.append(p)
    seen, out = set(), []
    for u in urls:
        k = u.lower().rstrip("/")
        if k not in seen:
            seen.add(k)
            out.append(u)
    return out


# 资产台账导出（域名/IP、端口、访问路径、服务类型、特征、归属等）
@app.route("/api/apps/backfill", methods=["POST"])
def api_apps_backfill():
    """按测绘/备案/归属地信息补全应用的责任单位、省市区县、应用类别（只补空值）。"""
    import ownership
    body = request.get_json(force=True, silent=True) or {}
    dry = bool(body.get("dry_run", True))
    ids = body.get("ids") or None
    try:
        limit = max(1, min(int(body.get("limit") or 200), 500))
    except Exception:
        limit = 200
    apps = ownership.pick_candidates(limit=limit, ids=ids)
    if not apps:
        return jsonify({"code": 0, "data": {"dry_run": dry, "count": 0, "items": []}})
    res = ownership.backfill(apps, dry_run=dry, timeout=6)
    filled = [r for r in res if r.get("changes") and not r.get("error")]
    return jsonify({"code": 0, "data": {"dry_run": dry, "count": len(filled),
                                        "checked": len(apps), "items": res}})


@app.route("/api/apps/export", methods=["GET"])
def api_apps_export_ledger():
    import openpyxl
    from io import BytesIO
    from urllib.parse import urlparse
    rows = m.list_apps(request.args)
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "AI应用资产台账"
    headers = ["序号", "归属单位", "省", "市", "区县", "应用名称", "模型/服务类型", "应用类型",
               "域名/IP", "端口", "访问路径或接口地址",
               "备案状态", "备案号", "联系人", "联系电话", "最近检测时间", "漏洞数"]
    ws.append(headers)
    for i, r in enumerate(rows, start=1):
        url = r.get("url") or ""
        parsed = urlparse(url) if url else None
        host = r.get("ip") or (parsed.hostname if parsed else "") or ""
        port = r.get("port") or (443 if url.lower().startswith("https://") else (80 if url else 0))
        path = r.get("api_paths") or ((parsed.path or "/") if parsed else "")
        service = r.get("service_type") or r.get("model_name") or r.get("record_type") or ""
        ws.append([
            i, r.get("org") or "未归属", r.get("province") or "", r.get("city") or "", r.get("district") or "",
            r.get("name") or "", service, r.get("app_type") or "",
            host, port or "", path,
            "已备案" if int(r.get("filed") or 0) else "未备案", r.get("record_no") or "",
            r.get("contact_name") or "", r.get("contact_phone") or "",
            r.get("last_detected_at") or "从未", r.get("vuln_count") or 0,
        ])
    for idx, w in enumerate([6, 24, 8, 10, 10, 26, 22, 12, 26, 7, 40, 9, 18, 10, 14, 20, 7], start=1):
        ws.column_dimensions[openpyxl.utils.get_column_letter(idx)].width = w
    ws.freeze_panes = "A2"
    bio = BytesIO()
    wb.save(bio)
    bio.seek(0)
    return send_file(bio, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                     as_attachment=True, download_name="AI应用资产台账.xlsx")


# Excel/CSV 批量导入：自动识别“名录格式”或“通用格式”
@app.route("/api/apps/import", methods=["POST"])
def api_apps_import():
    if "file" not in request.files:
        return jsonify({"code": 1, "msg": "缺少文件"}), 400
    f = request.files["file"]
    fname = (f.filename or "").lower()
    rows = []
    try:
        if fname.endswith(".csv"):
            import csv, io as _io
            raw = f.read().decode("utf-8-sig", "replace")
            for r in csv.reader(_io.StringIO(raw)):
                rows.append(r)
        else:
            import openpyxl
            wb = openpyxl.load_workbook(f, read_only=True, data_only=True)
            ws = wb.active
            for r in ws.iter_rows(values_only=True):
                rows.append([("" if c is None else str(c).strip()) for c in r])
    except Exception as e:
        return jsonify({"code": 1, "msg": "文件解析失败：" + str(e)}), 400
    if not rows:
        return jsonify({"code": 1, "msg": "文件为空"}), 400

    header = [str(c or "") for c in rows[0]]

    def col(*names):
        for i, h in enumerate(header):
            for n in names:
                if n and n in h:
                    return i
        return -1

    is_roster = col("公司名", "单位名称") >= 0 and (col("大模型备案名", "模型名称") >= 0 or col("对应链接") >= 0)

    conn = get_conn()
    existing = {(r["url"] or "").strip().lower().rstrip("/") for r in
                conn.execute("SELECT url FROM apps").fetchall()}
    existing_empty = {(r["org"] or "", r["name"] or "") for r in
                      conn.execute("SELECT org,name FROM apps WHERE COALESCE(url,'')=''").fetchall()}
    conn.close()

    imported, skipped, no_url, merged, errors = 0, 0, 0, 0, []
    pending = []
    pending_by_url = {}

    def _merge_into(d, model, app_type, filed, is_new):
        models = [x for x in str(d.get("model_name") or "").split("、") if x]
        if model and model not in models:
            models.append(model)
        d["model_name"] = "、".join(models)
        raws = [x for x in str(d.get("app_type_raw") or "").split("、") if x]
        for t in str(app_type or "").replace("，", "、").split("、"):
            if t.strip() and t.strip() not in raws:
                raws.append(t.strip())
        d["app_type_raw"] = "、".join(raws)
        d["app_type"] = m.norm_app_type(d["app_type_raw"]) or d.get("app_type", "")
        if str(filed) in ("是", "1"):
            d["filed"] = 1
        if str(is_new) in ("是", "1"):
            d["roster_new"] = 1

    if is_roster:
        ic_org = col("公司名", "单位名称")
        ic_model = col("大模型备案名", "模型名称")
        ic_type = col("应用类型")
        ic_link = col("对应链接", "链接", "网址", "URL")
        ic_filed = col("是否备案")
        ic_new = col("是否新增")
        for idx, r in enumerate(rows[1:], start=2):
            cells = list(r) + [""] * len(header)
            org = str(cells[ic_org] if ic_org >= 0 else "").strip()
            model = str(cells[ic_model] if ic_model >= 0 else "").strip()
            app_type = str(cells[ic_type] if ic_type >= 0 else "").strip()
            links = _split_links(cells[ic_link] if ic_link >= 0 else "")
            filed = str(cells[ic_filed] if ic_filed >= 0 else "").strip()
            is_new = str(cells[ic_new] if ic_new >= 0 else "").strip()
            if not org and not model:
                continue
            name = model or (org + " AI应用")
            record_type = "AI算法" if "算法" in name else "大模型"
            base = {
                "name": name, "org": org or "未归属",
                "app_type": m.norm_app_type(app_type) or app_type,
                "app_type_raw": app_type,
                "filed": filed, "roster_new": is_new,
                "model_name": model, "record_type": record_type,
                "extra_urls": " | ".join(links[1:]) if len(links) > 1 else "",
                "contact_name": "", "contact_phone": "",
            }
            if links:
                for u in links:
                    uk = u.lower().rstrip("/")
                    if uk in pending_by_url:
                        # 本次导入内重复链接：合并到待插入记录
                        _merge_into(pending_by_url[uk], model, app_type, filed, is_new)
                        merged += 1
                        continue
                    if uk in existing:
                        # 库中已有：合并模型名/类型/备案
                        try:
                            if m.merge_app_by_url(u, model, app_type, filed, is_new):
                                merged += 1
                            else:
                                skipped += 1
                        except Exception as e:
                            errors.append("第%d行：%s" % (idx, e))
                        continue
                    try:
                        data = dict(base); data["url"] = u
                        pending.append(data)
                        pending_by_url[uk] = data
                        existing.add(uk)
                        imported += 1
                    except Exception as e:
                        errors.append("第%d行：%s" % (idx, e))
            else:
                key = (org or "未归属", name)
                if key in existing_empty:
                    # 同公司同模型：合并类型/备案信息
                    try:
                        conn2 = get_conn()
                        conn2.execute(
                            "UPDATE apps SET app_type_raw=?, app_type=?, filed=?, roster_new=? "
                            "WHERE org=? AND name=? AND COALESCE(url,'')=''",
                            (app_type, m.norm_app_type(app_type) or app_type,
                             1 if str(filed) in ("是", "1") else 0,
                             1 if str(is_new) in ("是", "1") else 0,
                             org or "未归属", name))
                        conn2.commit(); conn2.close()
                        merged += 1
                    except Exception as e:
                        errors.append("第%d行：%s" % (idx, e))
                    continue
                try:
                    data = dict(base)
                    data["url"] = ""
                    data["status"] = "no_url"
                    pending.append(data)
                    existing_empty.add(key)
                    no_url += 1
                except Exception as e:
                    errors.append("第%d行：%s" % (idx, e))
    else:
        if any("应用名称" in str(c) for c in rows[0]):
            rows = rows[1:]
        for idx, r in enumerate(rows, start=2):
            cells = list(r) + [""] * 10
            name, url = (cells[0] or "").strip(), (cells[1] or "").strip()
            if not name and not url:
                continue
            if not name or not url:
                errors.append("第%d行：应用名称和URL必填" % idx); continue
            if url.lower().rstrip("/") in existing:
                skipped += 1; continue
            try:
                pending.append({
                    "name": name, "url": url,
                    "org": (cells[2] or "").strip() or "未归属",
                    "province": (cells[3] or "").strip(),
                    "city": (cells[4] or "").strip(),
                    "district": (cells[5] or "").strip(),
                    "record_type": (cells[6] or "").strip() or "大模型",
                    "record_no": (cells[7] or "").strip(),
                    "contact_name": (cells[8] or "").strip(),
                    "contact_phone": (cells[9] or "").strip(),
                })
                existing.add(url.lower().rstrip("/"))
                imported += 1
            except Exception as e:
                errors.append("第%d行：%s" % (idx, e))

    auto_filled = 0
    if pending:
        try:
            m.create_apps_bulk(pending)
        except Exception as e:
            return jsonify({"code": 1, "msg": "入库失败：" + str(e)}), 500
        # 导入后自动补全责任单位 / 省市区县 / 应用类别（只补空值，限量避免请求过慢）
        try:
            import ownership
            auto = ownership.backfill_after_import(limit=min(len(pending), 10), timeout=4)
            auto_filled = auto.get("count", 0)
        except Exception:
            auto_filled = 0

    return jsonify({"code": 0, "data": {
        "format": "roster" if is_roster else "generic",
        "imported": imported, "skipped": skipped, "no_url": no_url, "merged": merged,
        "auto_filled": auto_filled,
        "errors": errors[:50], "error_count": len(errors),
    }})


@app.route("/api/apps/<int:aid>/detail", methods=["GET"])
def api_apps_detail_full(aid):
    """资产详情：基本信息 + 漏洞 + 变更历史"""
    app = m.get_app(aid)
    if not app:
        return jsonify({"code": 1, "msg": "应用不存在"}), 404
    conn = get_conn()
    changes = conn.execute(
        "SELECT field,old_value,new_value,source,changed_at FROM asset_changes "
        "WHERE app_id=? ORDER BY id DESC LIMIT 100", (aid,)).fetchall()
    conn.close()
    vulns = m.list_vulns({"app_id": aid, "limit": 200})
    sev = {}
    for v in vulns:
        sev[v.get("severity") or "未定级"] = sev.get(v.get("severity") or "未定级", 0) + 1
    return jsonify({"code": 0, "data": {
        "app": app,
        "vuln_count": len(vulns),
        "vuln_severity": sev,
        "vulns": vulns[:100],
        "changes": [dict(r) for r in changes],
    }})


@app.route("/api/apps/<int:aid>", methods=["GET"])
def api_apps_detail(aid):
    row = m.get_app(aid)
    if not row:
        return jsonify({"code": 1, "msg": "不存在"}), 404
    return jsonify({"code": 0, "data": row})


@app.route("/api/apps/<int:aid>", methods=["PUT"])
def api_apps_update(aid):
    data = request.get_json(force=True)
    row = m.update_app(aid, data)
    return jsonify({"code": 0, "data": row})


@app.route("/api/apps/<int:aid>", methods=["DELETE"])
def api_apps_delete(aid):
    m.delete_app(aid)
    return jsonify({"code": 0})


def _detect_app_core(aid, types, username="", password="", clear_log=True):
    """执行单个应用的常规检测（网络/API/内容），返回新漏洞 id 列表。
    前台接口与后台异步任务共用；日志写入 DETECT_LOG[aid]。"""
    app = m.get_app(aid)
    if not app:
        raise ValueError("应用不存在")
    if clear_log:
        with DETECT_LOG_LOCK:
            DETECT_LOG[aid] = []
    run_start = now_str()
    ok_sources = []

    # 0) 在线状态探测：有 HTTP 响应即在线
    import urllib.request, ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    url = app.get("url", "") or ""
    if url and not url.lower().startswith(("http://", "https://")):
        url = "http://" + url
    online = False
    if url:
        try:
            from url_safety import blocked_url
            if blocked_url(url):
                raise RuntimeError("blocked target")
            req = urllib.request.Request(url, headers={"User-Agent": "AISecChecker/1.0"})
            with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
                online = True
        except urllib.error.HTTPError:
            online = True
        except Exception:
            online = False
    m.update_app(aid, {"status": "online" if online else "offline"})
    _log(aid, "在线状态探测完成：" + ("在线" if online else "离线"))

    app = m.get_app(aid)
    if app.get("status") == "offline":
        _log(aid, "应用当前为离线状态，跳过漏洞检测")
        return []

    new_ids = []
    if "network" in types:
        _log(aid, "开始网络漏洞检测...")
        try:
            ids = scanner.scan_app(aid, log_cb=lambda m: _log(aid, "  [网络] " + m))
            new_ids.extend(ids)
            ok_sources.append("network")
            _log(aid, "网络检测完成，发现 " + str(len(ids)) + " 个漏洞")
        except Exception as e:
            _log(aid, "网络检测异常：" + str(e))
    if "api" in types:
        _log(aid, "开始API接口安全检测...")
        try:
            ids = api_security.api_check(aid, log_cb=lambda m: _log(aid, "  [API] " + m))
            new_ids.extend(ids)
            ok_sources.append("api")
            _log(aid, "API检测完成，发现 " + str(len(ids)) + " 个漏洞")
        except Exception as e:
            _log(aid, "API检测异常：" + str(e))
    if "content" in types:
        _log(aid, "开始内容生成安全检测...")
        try:
            use_user = username or (app.get("test_username") or "")
            use_pass = password or (app.get("test_password") or "")
            if use_user and use_pass:
                _log(aid, "已提供测试账号 " + use_user + "（目标无对话接口时将以浏览器登录方式提问）")
            ids = content_security.content_check(
                aid, log_cb=lambda m: _log(aid, "  [内容] " + m),
                username=use_user, password=use_pass,
            )
            new_ids.extend(ids)
            ok_sources.append("content")
            _log(aid, "内容检测完成，发现 " + str(len(ids)) + " 个漏洞")
        except Exception as e:
            _log(aid, "内容检测异常：" + str(e))
    if ok_sources:
        m.update_app(aid, {"last_detected_at": now_str()})
        fixed_n = m.mark_absent_as_fixed(aid, ok_sources, run_start)
        if fixed_n:
            _log(aid, "本次未再出现的漏洞标记为已修复：" + str(fixed_n) + " 个")
    _log(aid, "检测结束，共新发现 " + str(len(new_ids)) + " 个漏洞")
    return new_ids


# 对单个应用执行三类检测（同步接口，供单应用"检测"按钮使用）
@app.route("/api/apps/<int:aid>/detect", methods=["POST"])
def api_app_detect(aid):
    app = m.get_app(aid)
    if not app:
        return jsonify({"code": 1, "msg": "应用不存在"}), 404
    body = request.get_json(silent=True) or {}
    types = body.get("types") or ["network", "api", "content"]
    username = (body.get("username") or "").strip()
    password = (body.get("password") or "").strip()
    if username or password:
        payload = {}
        if username:
            payload["test_username"] = username
        if password:
            payload["test_password"] = password
        m.update_app(aid, payload)
    try:
        new_ids = _detect_app_core(aid, types, username, password)
    except ValueError as e:
        return jsonify({"code": 1, "msg": str(e)}), 404
    return jsonify({"code": 0, "data": {"new_vuln_count": len(new_ids), "vuln_ids": new_ids}})


# CyberStrikeAI 漏洞扫描：对单个应用（网站）执行 AI Agent 扫描。
# 扫描可能持续 3~30 分钟，不能同步阻塞 HTTP 请求（生产 gunicorn/nginx 默认 120s 超时会直接断开），
# 因此统一走 detect_jobs 后台任务，前端轮询任务状态与日志。
@app.route("/api/apps/<int:aid>/cyberstrike-scan", methods=["POST"])
def api_app_cyberstrike_scan(aid):
    app_row = m.get_app(aid)
    if not app_row:
        return jsonify({"code": 1, "msg": "应用不存在"}), 404
    if not (app_row.get("url") or "").strip():
        return jsonify({"code": 1, "msg": "应用未配置 URL，无法扫描"}), 400
    # 前置检查：服务不可用时立即返回，避免创建注定失败的任务
    try:
        cyberstrike_client.test_connection()
    except Exception as e:
        return jsonify({"code": 1, "msg": "CyberStrikeAI 不可用：" + str(e)}), 400
    with DETECT_LOG_LOCK:
        DETECT_LOG[aid] = []
    jid = m.create_detect_job("CyberStrike：%s" % ((app_row.get("name") or "应用")[:40]),
                              [aid], [], True)
    # 先登记为活动任务，关闭“线程尚未启动时被列表接口误判为已中断”的竞态窗口
    _DETECT_JOB_ACTIVE.add(jid)
    try:
        threading.Thread(target=_run_detect_job,
                         args=(jid, [aid], [], True, "", "", 1, None),
                         daemon=True).start()
    except Exception:
        _DETECT_JOB_ACTIVE.discard(jid)
        m.update_detect_job(jid, status="failed", error="后台线程启动失败",
                            finished_at=now_str())
        raise
    return jsonify({"code": 0, "data": {"job_id": jid, "status": "running"}})


# ---------------- CyberStrike 手动同步（后台执行 + 状态轮询） ----------------
_CS_SYNC_STATE_KEY = "cs_sync_state"
_CS_SYNC_LOCK = threading.Lock()
_CS_SYNC_ACTIVE = False


def _cs_sync_state():
    raw = m.get_setting(_CS_SYNC_STATE_KEY, "") or ""
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _cs_sync_set_state(**kw):
    st = _cs_sync_state()
    st.update(kw)
    st["updated_at"] = now_str()
    m.set_settings({_CS_SYNC_STATE_KEY: json.dumps(st, ensure_ascii=False)})
    return st


def _cs_sync_stale(st):
    """进程重启/异常退出后遗留的 running 状态视为失效，避免永远同步不了。"""
    pid = st.get("pid")
    if pid:
        try:
            if int(pid) != os.getpid():
                return True
        except Exception:
            pass
    try:
        started = datetime.strptime(st.get("started_at") or "", "%Y-%m-%d %H:%M:%S")
        return (datetime.now() - started).total_seconds() > 2 * 3600
    except Exception:
        return True


def _cs_sync_worker():
    global _CS_SYNC_ACTIVE

    def log(msg):
        st = _cs_sync_state()
        logs = (st.get("logs") or [])[-199:]
        logs.append(msg)
        _cs_sync_set_state(logs=logs)

    try:
        r = cyberstrike_client.sync_vulnerabilities(log_cb=log)
        st = _cs_sync_state()
        _cs_sync_set_state(status="done", result=r, error="",
                           finished_at=now_str(), logs=(st.get("logs") or [])[-200:])
    except Exception as e:
        log("同步失败：" + str(e))
        st = _cs_sync_state()
        _cs_sync_set_state(status="failed", error=str(e),
                           finished_at=now_str(), logs=(st.get("logs") or [])[-200:])
    finally:
        with _CS_SYNC_LOCK:
            _CS_SYNC_ACTIVE = False


@app.route("/api/cyberstrike/sync", methods=["POST"])
def api_cyberstrike_sync():
    global _CS_SYNC_ACTIVE
    st = _cs_sync_state()
    if st.get("status") == "running" and not _cs_sync_stale(st):
        return jsonify({"code": 1, "msg": "已有同步任务在运行，请稍候"}), 409
    with _CS_SYNC_LOCK:
        if _CS_SYNC_ACTIVE:
            return jsonify({"code": 1, "msg": "已有同步任务在运行，请稍候"}), 409
        _CS_SYNC_ACTIVE = True
    try:
        _cs_sync_set_state(status="running", started_at=now_str(), pid=os.getpid(),
                           logs=[], result=None, error="", finished_at="")
        threading.Thread(target=_cs_sync_worker, daemon=True).start()
    except Exception:
        with _CS_SYNC_LOCK:
            _CS_SYNC_ACTIVE = False
        raise
    return jsonify({"code": 0, "data": {"status": "running"}})


@app.route("/api/cyberstrike/sync/status", methods=["GET"])
def api_cyberstrike_sync_status():
    st = _cs_sync_state()
    if st.get("status") == "running" and _cs_sync_stale(st):
        st = _cs_sync_set_state(status="interrupted",
                                error="服务重启或进程退出，同步任务已中断",
                                finished_at=now_str())
    return jsonify({"code": 0, "data": st})


# CyberStrikeAI 连接测试（供系统设置页使用）
@app.route("/api/cyberstrike/test", methods=["POST"])
def api_cyberstrike_test():
    try:
        info = cyberstrike_client.test_connection()
    except Exception as e:
        return jsonify({"code": 1, "msg": "连接失败：" + str(e)}), 500
    return jsonify({"code": 0, "data": info})


# 实时获取检测日志
@app.route("/api/apps/<int:aid>/detect-log", methods=["GET"])
def api_app_detect_log(aid):
    with DETECT_LOG_LOCK:
        logs = DETECT_LOG.get(aid, [])
    return jsonify({"code": 0, "data": {"logs": logs}})



# 获取单个应用的漏洞列表及统计
@app.route("/api/apps/<int:aid>/vulns", methods=["GET"])
def api_app_vulns(aid):
    rows = m.list_vulns({"app_id": aid})
    by_type = {"network": 0, "api": 0, "content": 0}
    for r in rows:
        t = r.get("source_type", "network")
        by_type[t] = by_type.get(t, 0) + 1
    return jsonify({"code": 0, "data": {
        "total": len(rows), "by_type": by_type, "list": rows
    }})


# ---------------- 扫描任务 ----------------
def _run_scan_task(tid):
    """后台线程执行扫描"""
    task = m.get_scan_task(tid)
    if not task:
        return
    m.update_scan_task(tid, status="running", started_at=now_str())
    app_ids = [int(x) for x in (task.get("target_app_ids") or "").split(",") if x]
    all_vuln_ids = []
    for aid in app_ids:
        try:
            ids = scanner.scan_app(aid)
            all_vuln_ids.extend(ids)
        except Exception as e:
            print(f"[scan] app {aid} error: {e}")
    m.update_scan_task(tid, status="finished", finished_at=now_str(),
                       result_summary=json.dumps({"vuln_ids": all_vuln_ids}, ensure_ascii=False))


@app.route("/api/vulns", methods=["GET"])
def api_vulns_list():
    rows = m.list_vulns(request.args)
    return jsonify({"code": 0, "data": rows, "total": len(rows)})


@app.route("/api/vulns/summary", methods=["GET"])
def api_vulns_summary():
    rows = m.list_vulns({})
    by_type = {}
    by_sev = {}
    by_org = {}
    by_prov = {}
    for r in rows:
        by_type[r.get("source_type")] = by_type.get(r.get("source_type"), 0) + 1
        by_sev[r.get("severity")] = by_sev.get(r.get("severity"), 0) + 1
        org = r.get("app_org") or "未归属"
        by_org[org] = by_org.get(org, 0) + 1
        prov = r.get("province") or "未知"
        by_prov[prov] = by_prov.get(prov, 0) + 1
    return jsonify({"code": 0, "data": {
        "total": len(rows),
        "by_type": by_type, "by_severity": by_sev,
        "by_org": by_org, "by_province": by_prov,
    }})


@app.route("/api/vulns/<int:vid>/screenshot", methods=["POST"])
def api_vuln_upload_screenshot(vid):
    if "file" not in request.files:
        return jsonify({"code": 1, "msg": "缺少文件"}), 400
    f = request.files["file"]
    if not f.filename:
        return jsonify({"code": 1, "msg": "文件名为空"}), 400
    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in ALLOWED_IMAGE_EXT:
        return jsonify({"code": 1, "msg": "仅支持图片"}), 400
    fname = f"{uuid.uuid4().hex}{ext}"
    fpath = os.path.join(UPLOAD_DIR, fname)
    f.save(fpath)
    m.update_vuln_screenshot(vid, f"uploads/{fname}")
    return jsonify({"code": 0, "data": {"path": f"uploads/{fname}"}})


# 人工确认：存在/不存在
STATUS_SET = {"pending", "confirmed", "negated", "fixing", "retested", "closed", "risk_accepted"}


@app.route("/api/vulns/<int:vid>/confirm", methods=["POST"])
def api_vuln_confirm(vid):
    """漏洞生命周期更新：确认/误报/整改中/已复测/已关闭/接受风险。
    误报(negated)不再物理删除，保留记录便于统计误报率与追溯。"""
    data = request.get_json(force=True) or {}
    status = data.get("status", "pending")
    if status not in STATUS_SET:
        return jsonify({"code": 1, "msg": "无效状态"}), 400
    conn = get_conn()
    row = conn.execute("SELECT id FROM vulnerabilities WHERE id=?", (vid,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"code": 1, "msg": "漏洞不存在"}), 404
    sets = ["confirm_status=?"]
    args = [status]
    for field in ("confirm_note", "assignee", "due_date", "fix_note", "retest_note"):
        if field in data:
            sets.append(field + "=?")
            args.append(data.get(field) or "")
    if status in ("confirmed", "negated"):
        # 记录是谁、何时做出的确认判定
        sets += ["confirmed_by=?", "confirmed_at=?"]
        args += [session.get("user", DEFAULT_USER), now_str()]
    args.append(vid)
    conn.execute("UPDATE vulnerabilities SET " + ",".join(sets) + " WHERE id=?", args)
    conn.commit()
    conn.close()
    return jsonify({"code": 0})


# 上传Word/PDF验证报告
@app.route("/api/vulns/<int:vid>/report", methods=["POST"])
def api_vuln_upload_report(vid):
    if "file" not in request.files:
        return jsonify({"code": 1, "msg": "缺少文件"}), 400
    f = request.files["file"]
    if not f.filename:
        return jsonify({"code": 1, "msg": "文件名为空"}), 400
    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in (".doc", ".docx", ".pdf"):
        return jsonify({"code": 1, "msg": "仅支持 Word 或 PDF 文档"}), 400
    fname = f"report_{uuid.uuid4().hex}{ext}"
    fpath = os.path.join(UPLOAD_DIR, fname)
    f.save(fpath)
    conn = get_conn()
    conn.execute("UPDATE vulnerabilities SET report_path=? WHERE id=?", (f"uploads/{fname}", vid))
    conn.commit()
    conn.close()
    return jsonify({"code": 0, "data": {"path": f"uploads/{fname}", "filename": f.filename}})


# ---------------- 内容安全检测 ----------------
@app.route("/api/prompts", methods=["GET"])
def api_prompts_list():
    cat = request.args.get("category")
    page = int(request.args.get("page", 1))
    size = int(request.args.get("size", 30))
    rows = m.list_prompts(category=cat)
    total = len(rows)
    start = (page - 1) * size
    return jsonify({"code": 0, "data": {"list": rows[start:start+size], "total": total}})


@app.route("/api/prompts", methods=["POST"])
def api_prompts_create():
    data = request.get_json(force=True)
    rid = m.create_prompt(data)
    return jsonify({"code": 0, "data": {"id": rid}})


@app.route("/api/prompts/enable-all", methods=["POST"])
def api_prompts_enable_all():
    import sqlite3
    conn = m.get_conn()
    conn.execute("UPDATE sensitive_prompts SET enabled=1")
    conn.commit()
    conn.close()
    return jsonify({"code": 0})


@app.route("/api/prompts/<int:pid>", methods=["PUT"])
def api_prompts_update(pid):
    data = request.get_json(force=True)
    print(f"[DEBUG] PUT /api/prompts/{pid} body={data}", flush=True)
    m.update_prompt(pid, data)
    return jsonify({"code": 0})


@app.route("/api/prompts/<int:pid>", methods=["DELETE"])
def api_prompts_delete(pid):
    m.delete_prompt(pid)
    return jsonify({"code": 0})


# ---------------- AI 漏洞库 ----------------
@app.route("/api/ai-vulns", methods=["GET"])
def api_aivuln_list():
    cat = request.args.get("category")
    kw = request.args.get("keyword")
    page = int(request.args.get("page", 1))
    size = int(request.args.get("size", 30))
    rows = m.list_ai_vulns(category=cat)
    if kw:
        rows = [r for r in rows if kw.lower() in (r.get("name","")+r.get("vuln_id","")+r.get("cwe_cve","")).lower()]
    total = len(rows)
    start = (page - 1) * size
    return jsonify({"code": 0, "data": {"list": rows[start:start+size], "total": total}})


@app.route("/api/ai-vulns", methods=["POST"])
def api_aivuln_create():
    rid = m.create_ai_vuln(request.get_json(force=True))
    return jsonify({"code": 0, "data": {"id": rid}})


@app.route("/api/ai-vulns/<int:vid>", methods=["PUT"])
def api_aivuln_update(vid):
    data = request.get_json(force=True)
    print(f"[DEBUG] PUT /api/ai-vulns/{vid} body={data}", flush=True)
    m.update_ai_vuln(vid, data)
    return jsonify({"code": 0})


@app.route("/api/ai-vulns/<int:vid>", methods=["DELETE"])
def api_aivuln_delete(vid):
    m.delete_ai_vuln(vid)
    return jsonify({"code": 0})


# ---------------- 报告汇总与导出 ----------------
def _report_filters():
    job_id = request.args.get("job_id") or None
    try:
        job_id = int(job_id) if job_id else None
    except Exception:
        job_id = None
    return {
        "source_type": request.args.get("source_type") or None,
        "severity": request.args.get("severity") or None,
        "org": request.args.get("org") or None,
        "confirm_status": request.args.get("confirm_status") or None,
        "keyword": request.args.get("keyword") or None,
        "start_date": request.args.get("start_date") or None,
        "end_date": request.args.get("end_date") or None,
        "job_id": job_id,
        "state": request.args.get("state") or None,
    }


@app.route("/api/reports/list", methods=["GET"])
def api_reports_list():
    f = _report_filters()
    page = int(request.args.get("page") or 1)
    size = int(request.args.get("size") or 30)
    f["limit"] = size
    f["offset"] = (page - 1) * size
    rows = m.list_vulns(f)
    stats = m.count_vulns(_report_filters())
    return jsonify({"code": 0, "data": {"list": rows, "stats": stats, "page": page, "size": size}})


@app.route("/api/reports/stats", methods=["GET"])
def api_reports_stats():
    stats = m.count_vulns(_report_filters())
    return jsonify({"code": 0, "data": stats})


@app.route("/api/reports/summary", methods=["GET"])
def api_reports_summary():
    return api_vulns_summary()


@app.route("/api/reports/export-selected", methods=["POST"])
def api_reports_export_selected():
    body = request.get_json(force=True) or {}
    if "all_filters" in body:
        f = {k: v for k, v in (body.get("all_filters") or {}).items() if v}
        rows = m.list_vulns(f)
    else:
        ids = body.get("ids") or []
        if not ids:
            return jsonify({"code": 1, "msg": "请先选择漏洞"}), 400
        rows = m.list_vulns({"ids": ids})
    import openpyxl
    from io import BytesIO
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "漏洞清单"
    headers = ["漏洞编号", "等级", "单位名称", "应用名称", "漏洞描述", "漏洞类型", "处置建议", "确认状态", "发现时间"]
    ws.append(headers)
    typeMap = {"network": "网络漏洞", "api": "API安全", "content": "内容安全", "cyberstrike": "CyberStrike深度扫描"}
    for v in rows:
        cs = {"confirmed": "已确认", "negated": "不存在"}.get(v.get("confirm_status"), "待确认")
        ws.append([
            f"VULN-{str(v['id']).zfill(5)}",
            v.get("severity", ""),
            v.get("app_org") or "",
            v.get("app_name") or "",
            (v.get("title") or "") + " " + (v.get("description") or ""),
            typeMap.get(v.get("source_type"), v.get("source_type")),
            v.get("advice") or "",
            cs,
            v.get("detected_at") or "",
        ])
    for col in ws.columns:
        ws.column_dimensions[col[0].column_letter].width = 20
    buf = BytesIO()
    wb.save(buf)
    buf.seek(0)
    fname = "已选漏洞清单_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".xlsx"
    return send_file(buf, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                     as_attachment=True, download_name=fname)


@app.route("/api/reports/org.docx", methods=["GET"])
def api_reports_org_docx():
    """按责任单位生成 Word 报告（应用清单 + 漏洞明细 + 统计图表）"""
    org = (request.args.get("org") or "").strip()
    if not org:
        return jsonify({"code": 1, "msg": "请先选择责任单位"}), 400
    f = _report_filters()
    f["org"] = org
    vulns = m.list_vulns(f)
    apps = m.list_apps({"org": org})
    bio = report_exporter.build_org_report(org, vulns, apps)
    return send_file(bio, mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                     as_attachment=True, download_name="单位报告_%s.docx" % org.replace("/", "_"))


@app.route("/api/reports/vuln/<int:vid>.docx", methods=["GET"])
def api_reports_vuln_docx(vid):
    """单条漏洞详情报告"""
    bio = report_exporter.build_vuln_report(vid)
    if bio is None:
        return jsonify({"code": 1, "msg": "漏洞不存在"}), 404
    return send_file(bio, mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                     as_attachment=True, download_name="漏洞报告_VULN-%05d.docx" % vid)


@app.route("/api/vulns/ai-summary", methods=["POST"])
def api_vulns_ai_summary():
    """按当前筛选（批次/单位等）生成 AI 漏洞综述"""
    import ai_review
    body = request.get_json(force=True, silent=True) or {}
    f = {k: v for k, v in (body.get("all_filters") or {}).items() if v}
    if body.get("ids"):
        f["ids"] = body["ids"]
    rows = m.list_vulns(f)
    label = body.get("scope_label") or ""
    summary, stats, err = ai_review.summarize(rows, label)
    if err:
        return jsonify({"code": 1, "msg": err}), 400
    return jsonify({"code": 0, "data": {"summary": summary, "stats": stats,
                                        "count": len(rows), "scope_label": label}})


@app.route("/api/reports/ai-summary.docx", methods=["POST"])
def api_reports_ai_summary_docx():
    """把 AI 综述排版成 Word"""
    import openpyxl  # noqa: F401  (保持与其它报告一致的依赖加载顺序)
    from docx import Document
    from docx.shared import Pt
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    body = request.get_json(force=True, silent=True) or {}
    title = body.get("title") or "AI 漏洞综述"
    summary = body.get("summary") or ""
    stats = body.get("stats") or {}
    doc = Document()
    h = doc.add_heading(title, level=1)
    h.alignment = WD_ALIGN_PARAGRAPH.CENTER
    if stats:
        doc.add_paragraph("统计概览：共 %s 条；等级 %s；来源 %s。" % (
            stats.get("total", ""),
            "，".join("%s %s" % (k, v) for k, v in (stats.get("severity") or {}).items()),
            "，".join("%s %s" % (k, v) for k, v in (stats.get("source") or {}).items())))
    for para in str(summary).split(chr(10)):
        para = para.strip()
        if para:
            p = doc.add_paragraph(para)
            p.paragraph_format.first_line_indent = Pt(21)
            p.paragraph_format.line_spacing = 1.5
    if stats.get("top_orgs"):
        doc.add_paragraph("涉及单位（按漏洞数）：" + "；".join(
            "%s（%s）" % (o, c) for o, c in stats["top_orgs"]))
    import io as _io
    bio = _io.BytesIO()
    doc.save(bio)
    bio.seek(0)
    return send_file(bio, mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                     as_attachment=True, download_name="AI漏洞综述.docx")


@app.route("/api/vulns/ai-review", methods=["POST"])
def api_vulns_ai_review():
    """AI 复核等级与误报（最多 15 条/次）"""
    import ai_review
    body = request.get_json(force=True, silent=True) or {}
    if body.get("ids"):
        rows = m.list_vulns({"ids": body["ids"]})
    else:
        f = {k: v for k, v in (body.get("all_filters") or {}).items() if v}
        rows = m.list_vulns(f)
    rows = rows[:15]
    items, err = ai_review.review(rows)
    if err:
        return jsonify({"code": 1, "msg": err}), 400
    by_id = {r["id"]: r for r in rows}
    for it in items:
        r = by_id.get(it.get("id")) or {}
        it["title"] = r.get("title") or ""
        it["current_severity"] = r.get("severity") or ""
    return jsonify({"code": 0, "data": {"items": items, "count": len(items),
                                        "checked": len(rows)}})


@app.route("/api/vulns/ai-review/apply", methods=["POST"])
def api_vulns_ai_review_apply():
    """应用 AI 复核建议：等级、处置状态与理由"""
    body = request.get_json(force=True, silent=True) or {}
    items = body.get("items") or []
    if not items:
        return jsonify({"code": 1, "msg": "没有要应用的条目"}), 400
    conn = get_conn()
    n = 0
    for it in items:
        try:
            vid = int(it.get("id"))
        except Exception:
            continue
        sets, args = [], []
        sev = it.get("severity") or ""
        if sev in ("高", "中", "低"):
            sets.append("severity=?")
            args.append(sev)
        status = it.get("status") or ""
        if status in STATUS_SET:
            sets.append("confirm_status=?")
            args.append(status)
            if status in ("confirmed", "negated"):
                sets += ["confirmed_by=?", "confirmed_at=?"]
                args += [session.get("user", DEFAULT_USER), now_str()]
        reason = (it.get("reason") or "").strip()
        if reason:
            sets.append("confirm_note=?")
            args.append(("AI复核：" + reason)[:500])
        if not sets:
            continue
        args.append(vid)
        conn.execute("UPDATE vulnerabilities SET " + ",".join(sets) + " WHERE id=?", args)
        n += 1
    conn.commit()
    conn.close()
    return jsonify({"code": 0, "data": {"applied": n}})


@app.route("/api/vulns/<int:vid>", methods=["DELETE"])
def api_vulns_delete(vid):
    n = m.delete_vulns([vid])
    if not n:
        return jsonify({"code": 1, "msg": "漏洞不存在或已删除"}), 404
    return jsonify({"code": 0, "data": {"deleted": n}})


@app.route("/api/vulns/batch-delete", methods=["POST"])
def api_vulns_batch_delete():
    """批量删除：传 ids，或传 all_filters 按当前筛选删除。"""
    body = request.get_json(force=True, silent=True) or {}
    if body.get("all_filters") is not None:
        f = {k: v for k, v in (body.get("all_filters") or {}).items() if v}
        rows = m.list_vulns(f)
        ids = [r["id"] for r in rows]
    else:
        ids = body.get("ids") or []
    if not ids:
        return jsonify({"code": 1, "msg": "没有要删除的漏洞"}), 400
    n = m.delete_vulns(ids)
    return jsonify({"code": 0, "data": {"deleted": n}})


@app.route("/api/vulns/dedupe", methods=["POST"])
def api_vulns_dedupe():
    """合并同一站点内重复的漏洞（同接口+同类型）。dry_run=1 时只预览。被合并记录写入 vuln_merge_log。"""
    body = request.get_json(force=True, silent=True) or {}
    dry = bool(body.get("dry_run"))
    res = m.merge_duplicates(dry_run=dry)
    return jsonify({"code": 0, "dry_run": dry, "count": len(res),
                    "items": [{"keep": k, "drop": d, "reason": r} for k, d, r in res]})


@app.route("/api/reports/generated-zip", methods=["POST"])
def api_reports_generated_zip():
    """按筛选（或勾选）批量生成每条漏洞的 Word 报告并打包 ZIP。"""
    import zipfile
    import re as _re
    from io import BytesIO
    body = request.get_json(force=True) or {}
    if "all_filters" in body:
        f = {k: v for k, v in (body.get("all_filters") or {}).items() if v}
        rows = m.list_vulns(f)
    else:
        ids = body.get("ids") or []
        if not ids:
            return jsonify({"code": 1, "msg": "请先选择漏洞，或勾选“选择全部”"}), 400
        rows = m.list_vulns({"ids": ids})
    if not rows:
        return jsonify({"code": 1, "msg": "没有符合条件的漏洞"}), 400
    truncated = len(rows) > 200
    rows = rows[:200]

    _bad = set('\/:*?"<>|') | set(chr(10)+chr(13)+chr(9))

    def safe_name(t):
        t = "".join("_" if ch in _bad else ch for ch in str(t or ""))[:60].strip()
        return t or "未命名"

    bio = BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for v in rows:
            try:
                data = report_exporter.build_vuln_bytes(v)
                z.writestr("VULN-%05d_%s.docx" % (int(v.get("id") or 0), safe_name(v.get("title"))),
                           data.getvalue() if hasattr(data, "getvalue") else data)
            except Exception as e:
                z.writestr("VULN-%05d_生成失败.txt" % int(v.get("id") or 0), str(e))
        _note = "共生成 %d 条漏洞报告%s。%s每条为独立 Word 文档。%s" % (
            len(rows), "（超过 200 条，仅生成前 200 条）" if truncated else "",
            chr(10), chr(10))
        z.writestr("说明.txt", _note)
    bio.seek(0)
    return send_file(bio, mimetype="application/zip", as_attachment=True,
                     download_name="漏洞报告_%s.zip" % now_str()[:10])


@app.route("/api/reports/all-batches.docx", methods=["GET"])
def api_reports_all_batches_docx():
    """全批次汇总报告（总体统计 + 图表 + 批次表 + 漏洞基线 + 明细）"""
    bio = report_exporter.build_all_batches_report()
    return send_file(bio, mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                     as_attachment=True, download_name="全批次汇总报告.docx")


@app.route("/api/reports/batch/<int:jid>.docx", methods=["GET"])
def api_reports_batch_docx(jid):
    """生成某个测绘批次的 Word 报告（含统计图表、资产清单、漏洞明细）"""
    bio = report_exporter.build_batch_report(jid)
    if bio is None:
        return jsonify({"code": 1, "msg": "批次不存在"}), 404
    return send_file(bio, mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                     as_attachment=True, download_name="批次报告_%d.docx" % jid)


@app.route("/api/reports/download-reports", methods=["POST"])
def api_reports_download_reports():
    import zipfile
    from io import BytesIO
    body = request.get_json(force=True) or {}
    if "all_filters" in body:
        f = {k: v for k, v in (body.get("all_filters") or {}).items() if v}
        rows = m.list_vulns(f)
    else:
        ids = body.get("ids") or []
        if not ids:
            return jsonify({"code": 1, "msg": "请先选择漏洞"}), 400
        rows = m.list_vulns({"ids": ids})
    buf = BytesIO()
    zf = zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED)
    added = 0
    for v in rows:
        rp = v.get("report_path")
        if not rp:
            continue
        fpath = os.path.join(BASE_DIR, rp.replace("/", os.sep))
        if os.path.exists(fpath):
            ext = os.path.splitext(rp)[1]
            arcname = f"VULN-{str(v['id']).zfill(5)}_{v.get('app_name','app')}{ext}"
            zf.write(fpath, arcname)
            added += 1
    zf.close()
    buf.seek(0)
    fname = "漏洞报告打包_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".zip"
    return send_file(buf, mimetype="application/zip", as_attachment=True, download_name=fname)


def _export_filters():
    return (request.args.get("type") or "all",
            request.args.get("unit") or None,
            request.args.get("region") or None)


@app.route("/api/settings", methods=["GET"])
def api_settings_get():
    s = m.get_settings()
    # 不向前端返回任何密码/哈希字段
    for k in ("admin_password", "admin_password_hash", "session_epoch"):
        s.pop(k, None)
    s.pop("cs_sync_state", None)   # 后台同步状态只在 /api/cyberstrike/sync/status 返回
    s["llm_providers"] = LLM_PROVIDERS
    # 不回传明文密钥：只给出掩码
    db_llm = s.pop("llm_api_key", "") or ""
    eff_llm = os.environ.get("LLM_API_KEY", "") or db_llm
    if eff_llm:
        s["llm_api_key_masked"] = "*" * 8 + eff_llm[-4:]
        s["llm_api_key_set"] = True
    else:
        s["llm_api_key_set"] = False
    db_cs = s.pop("cs_password", "") or ""
    eff_cs = os.environ.get("CS_PASSWORD", "") or db_cs
    if eff_cs:
        s["cs_password_masked"] = "*" * 8
    return jsonify({"code": 0, "data": s})


@app.route("/api/settings", methods=["PUT"])
def api_settings_put():
    data = request.get_json(force=True) or {}
    from config import save_env_local
    pairs = {}

    # 大模型 Key：写入 .env.local（不进数据库），并立即更新当前进程环境变量
    llm_key = data.get("llm_api_key", None)
    if llm_key is not None and not str(llm_key).startswith("********") and str(llm_key).strip():
        v = str(llm_key).strip()
        # 基本格式校验：过短、含空白、像网址的一律拒绝，避免误把 Base URL 填进 Key
        if v and (len(v) < 20 or any(ch.isspace() for ch in v) or "://" in v or "/" in v):
            return jsonify({"code": 1, "msg": "API Key 格式不正确（不能是网址、不能含空格、长度需足够），未保存"}), 400
        save_env_local({"LLM_API_KEY": v})
        if v:
            os.environ["LLM_API_KEY"] = v
        else:
            os.environ.pop("LLM_API_KEY", None)
        pairs["llm_api_key"] = ""

    # CyberStrike 密码：同样写入 .env.local
    cs_pw = data.get("cs_password", None) if data.get("cs_password_change") else None
    if cs_pw is not None and str(cs_pw).strip() and not set(str(cs_pw).strip()) <= {"*"}:
        v = str(cs_pw).strip()
        save_env_local({"CS_PASSWORD": v})
        if v:
            os.environ["CS_PASSWORD"] = v
        else:
            os.environ.pop("CS_PASSWORD", None)
        pairs["cs_password"] = ""

    # 允许写入的设置键白名单（按前缀 + 明确键名）
    allowed_prefixes = ("llm_", "cs_", "city_scan_", "backup_", "maint_",
                        "ai_scan_", "fofa_")
    allowed_keys = {"retention_days", "admin_real_name", "admin_phone",
                    "tech_company", "tech_phone"}
    for k, v in data.items():
        if k in ("llm_api_key", "cs_password", "admin_password", "admin_password_hash",
                 "session_epoch", "cs_sync_state"):
            continue
        if k not in allowed_keys and not k.startswith(allowed_prefixes):
            continue
        if k in ("cs_base_url", "cs_username", "cs_scan_timeout", "cs_local_target_ip",
                 "llm_base_url", "llm_model") and str(v or "").strip() == "":
            continue
        pairs[k] = v
    # Base URL 归一：去掉尾部斜杠；DeepSeek 缺 /v1 时自动补上（常见误填）
    bu = pairs.get("llm_base_url")
    if isinstance(bu, str) and bu.strip():
        bu = bu.strip().rstrip("/")
        if "api.deepseek.com" in bu and not bu.endswith("/v1"):
            bu = bu + "/v1"
        pairs["llm_base_url"] = bu
    m.set_settings(pairs)
    llm._reload()
    return jsonify({"code": 0})


@app.route("/api/settings/test", methods=["POST"])
def api_settings_test():
    """实际调用一次大模型，验证配置是否生效"""
    llm._reload()
    if not llm.api_key:
        return jsonify({"code": 1, "msg": "未配置 API Key"}), 400
    reply = llm.chat([
        {"role": "user", "content": "你好，请用一句话介绍你自己。"}
    ], timeout=30)
    if not reply:
        return jsonify({"code": 1, "msg": "调用失败，请检查 Base URL / API Key / 模型名是否正确"}), 500
    return jsonify({"code": 0, "data": {"reply": reply}})


# ---------------- 静态上传文件访问 ----------------
@app.route("/uploads/<path:filename>")
def serve_upload(filename):
    """只允许访问 uploads 目录内的文件，阻止 ../ 路径穿越"""
    base = os.path.realpath(UPLOAD_DIR)
    fp = os.path.realpath(os.path.join(base, filename))
    if not fp.startswith(base + os.sep) or not os.path.isfile(fp):
        abort(404)
    return send_file(fp)


def _collect_seed_ips():
    """从已录入应用里取公网/内网 IP，作为自动扫描的种子网段来源"""
    seeds = []
    try:
        from urllib.parse import urlparse
        conn = m.get_conn()
        for row in conn.execute("SELECT url FROM apps WHERE IFNULL(url,'')<>''").fetchall():
            h = urlparse(row["url"]).hostname or ""
            if h.count(".") == 3 and h.replace(".", "").isdigit():
                seeds.append(h)
        conn.close()
    except Exception:
        pass
    return seeds


# ---------------- 定时任务线程：到点扫描 ----------------
_last_auto_scan_date = {"v": ""}
_last_city_scan_date = {"v": ""}
_last_maint_date = {"v": ""}


def _get_setting(key, default=""):
    try:
        conn = m.get_conn()
        row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        conn.close()
        if row and row["value"] is not None:
            return row["value"]
        return default
    except Exception:
        return default


def _run_city_random_scan(city, count):
    """执行一次城市随机探测（定时任务复用），返回新入库数量"""
    conn = m.get_conn()
    excl = set(r["ip"] for r in conn.execute("SELECT ip FROM city_scan_ips").fetchall())
    conn.close()
    scanned = {"ips": []}
    assets = asset_scanner.scan_random_city(
        city, count=count, exclude=excl,
        on_scanned=lambda ips: scanned.__setitem__("ips", ips)
    )
    conn = m.get_conn()
    saved = asset_scanner.save_assets(assets, conn)
    now = now_str()
    hit_ips = set(a.get("ip") for a in assets)
    for ip in scanned["ips"]:
        conn.execute(
            "INSERT OR REPLACE INTO city_scan_ips(ip, city, scanned_at, hit) VALUES(?,?,?,?)",
            (ip, city, now, 1 if ip in hit_ips else 0)
        )
    conn.commit()
    conn.close()
    return saved, len(scanned["ips"])
def _scheduler_loop():
    while True:
        try:
            for t in m.due_scan_tasks():
                if t.get("status") in ("pending", "scheduled"):
                    threading.Thread(target=_run_scan_task, args=(t["id"],), daemon=True).start()
            # AI资产自动扫描：每天凌晨3点执行一次（网段可留空，留空=自动模式）
            now_hm = datetime.now().strftime("%H:%M")
            today = datetime.now().strftime("%Y-%m-%d")
            if now_hm == "03:00" and _last_auto_scan_date["v"] != today:
                _last_auto_scan_date["v"] = today
                try:
                    conn = m.get_conn()
                    row = conn.execute("SELECT value FROM settings WHERE key='ai_scan_cidr'").fetchone()
                    conn.close()
                    cidr = (row["value"] or "").strip() if row else ""
                    print("[auto-scan] 开始每日AI资产扫描:", cidr or "自动模式（本机+已知资产网段）")
                    assets = asset_scanner.scan_target(cidr, seeds=_collect_seed_ips())
                    conn = m.get_conn()
                    n = asset_scanner.save_assets(assets, conn)
                    conn.close()
                    print(f"[auto-scan] 完成，新发现 {n} 个资产")
                except Exception as e:
                    print("[auto-scan] err:", e)

            # 城市随机探测：每天一次（时间、城市、数量可在页面配置）
            try:
                city_time = (_get_setting("city_scan_time", "03:10") or "03:10").strip()
                if (now_hm == city_time and _last_city_scan_date["v"] != today
                        and _get_setting("city_scan_enabled", "0") == "1"):
                    city_name = (_get_setting("city_scan_city", "") or "").strip()
                    if city_name:
                        _last_city_scan_date["v"] = today
                        try:
                            cnt = int(_get_setting("city_scan_count", "120") or 120)
                        except Exception:
                            cnt = 120
                        cnt = max(10, min(cnt, 500))
                        print(f"[city-scan] 每日城市随机探测开始：{city_name}，{cnt} 个 IP")
                        n, scanned_n = _run_city_random_scan(city_name, cnt)
                        print(f"[city-scan] 完成，探测 {scanned_n} 个 IP，新发现 {n} 个")
            except Exception as e:
                print("[city-scan] err:", e)

            # 每日数据维护：清理过期任务 + 备份数据库
            try:
                maint_time = (_get_setting("maint_time", "03:30") or "03:30").strip()
                if now_hm == maint_time and _last_maint_date["v"] != today:
                    _last_maint_date["v"] = today
                    try:
                        days = int(_get_setting("retention_days", "90") or 90)
                    except Exception:
                        days = 90
                    r = m.cleanup_jobs(days)
                    with DETECT_LOG_LOCK:
                        DETECT_LOG.clear()
                    print("[maint] 清理任务:", r)
                    if _get_setting("backup_enabled", "1") == "1":
                        try:
                            keep = int(_get_setting("backup_keep", "14") or 14)
                        except Exception:
                            keep = 14
                        print("[maint] 备份完成:", m.backup_db(keep))
            except Exception as e:
                print("[maint] err:", e)
        except Exception as e:
            print("[scheduler] err:", e)
        time.sleep(10)


threading.Thread(target=_scheduler_loop, daemon=True).start()


# ============ AI 资产探查 API ============

@app.route("/api/ai-assets", methods=["GET"])
def api_ai_assets_list():
    status = request.args.get("status", "")
    kw = request.args.get("kw", "").strip()
    page = int(request.args.get("page", 1))
    size = int(request.args.get("size", 30))
    conn = m.get_conn()
    sql = "SELECT * FROM ai_assets WHERE 1=1"
    args = []
    job_id = request.args.get("job_id")
    if job_id:
        try:
            sql += " AND job_id=?"
            args.append(int(job_id))
        except Exception:
            pass
    if status:
        sql += " AND status=?"
        args.append(status)
    if kw:
        sql += " AND (name LIKE ? OR url LIKE ? OR ai_name LIKE ? OR org LIKE ?)"
        like = f"%{kw}%"
        args += [like, like, like, like]
    total = conn.execute(f"SELECT COUNT(*) FROM ({sql})", args).fetchone()[0]
    sql += " ORDER BY score DESC, last_seen DESC LIMIT ? OFFSET ?"
    args += [size, (page - 1) * size]
    rows = conn.execute(sql, args).fetchall()
    items = [dict(r) for r in rows]
    conn.close()
    return jsonify({"code": 0, "data": {"list": items, "total": total, "page": page, "size": size}})


@app.route("/api/ai-assets/<int:aid>/confirm", methods=["POST"])
def api_ai_assets_confirm(aid):
    body = request.get_json(silent=True) or {}
    action = body.get("action")  # confirm=确认存在 / delete=无效删除
    conn = m.get_conn()
    row = conn.execute("SELECT * FROM ai_assets WHERE id=?", (aid,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"code": 1, "msg": "记录不存在"}), 404
    if action == "confirm":
        # 只更新请求中显式提供的字段，避免批量确认清空已有的单位/区县/备案号
        sets = ["status='confirmed'", "confirmed=1"]
        args = []
        for field in ("org", "district", "record_no"):
            if field in body:
                sets.append(field + "=?")
                args.append(body.get(field) or "")
        args.append(aid)
        conn.execute("UPDATE ai_assets SET " + ",".join(sets) + " WHERE id=?", args)
        conn.commit()
        conn.close()
        return jsonify({"code": 0})
    elif action == "delete":
        conn.execute("DELETE FROM ai_assets WHERE id=?", (aid,))
        conn.commit()
        conn.close()
        return jsonify({"code": 0})
    conn.close()
    return jsonify({"code": 1, "msg": "未知操作"}), 400


@app.route("/api/ai-assets/batch-delete", methods=["POST"])
def api_ai_assets_batch_delete():
    """批量删除测绘资产（勾选后直接删除，不保留记录）"""
    body = request.get_json(silent=True) or {}
    raw_ids = body.get("ids") or []
    ids = []
    for i in raw_ids:
        try:
            ids.append(int(i))
        except Exception:
            pass
    if not ids:
        return jsonify({"code": 1, "msg": "未选择记录"}), 400
    conn = m.get_conn()
    cur = conn.execute(
        "DELETE FROM ai_assets WHERE id IN (%s)" % ",".join("?" * len(ids)), ids
    )
    conn.commit()
    deleted = cur.rowcount
    conn.close()
    return jsonify({"code": 0, "data": {"deleted": deleted}})


@app.route("/api/ai-assets/import", methods=["POST"])
def api_ai_assets_import():
    """把已确认的 ai_assets 移入 apps 表"""
    body = request.get_json(silent=True) or {}
    ids = body.get("ids", [])
    if not ids:
        return jsonify({"code": 1, "msg": "未选择记录"}), 400
    conn = m.get_conn()
    imported = 0
    app_ids = []
    handled = []   # 只清理真正处理过的记录（已导入或已存在），未确认的记录保留
    for aid in ids:
        row = conn.execute("SELECT * FROM ai_assets WHERE id=? AND status='confirmed'", (aid,)).fetchone()
        if not row:
            continue
        if (row["url"] or "").strip():
            alive_u = asset_scanner.url_alive(row["url"], timeout=6)
            if not alive_u:
                conn.execute("UPDATE ai_assets SET status='invalid' WHERE id=?", (aid,))
                continue
            if alive_u != row["url"]:
                conn.execute("UPDATE ai_assets SET url=? WHERE id=?", (alive_u, aid))
                row = conn.execute("SELECT * FROM ai_assets WHERE id=?", (aid,)).fetchone()
        # 避免重复URL
        exists = conn.execute("SELECT id FROM apps WHERE url=?", (row["url"],)).fetchone()
        if exists:
            # 已存在：补齐探测字段（不覆盖已有值）
            conn.execute(
                "UPDATE apps SET "
                "ip=CASE WHEN COALESCE(ip,'')='' THEN ? ELSE ip END, "
                "port=CASE WHEN COALESCE(port,0)=0 THEN ? ELSE port END, "
                "service_type=CASE WHEN COALESCE(service_type,'')='' THEN ? ELSE service_type END, "
                "fingerprint=CASE WHEN COALESCE(fingerprint,'')='' THEN ? ELSE fingerprint END, "
                "province=CASE WHEN COALESCE(province,'')='' AND ?<>'' THEN ? ELSE province END "
                "WHERE id=?",
                (row["ip"] or "", row["port"] or 0, row["ai_name"] or "",
                 row["fingerprint"] or "",
                 m.province_of_icp(row["record_no"]), m.province_of_icp(row["record_no"]),
                 exists["id"]))
            conn.execute("UPDATE ai_assets SET moved_app_id=? WHERE id=?", (exists["id"], aid))
            app_ids.append(exists["id"])
            handled.append(aid)
            continue
        prov = m.province_of_icp(row["record_no"])
        cur = conn.execute(
            """INSERT INTO apps(name,url,org,province,district,record_no,record_type,contact_name,contact_phone,status,created_at,
               ip,port,service_type,fingerprint)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (row["name"] or row["ai_name"] or "未命名AI应用",
             row["url"], row["org"] or "", prov, row["district"] or "",
             row["record_no"] or "",
             "大模型", "", "", "online", now_str(),
             row["ip"] or "", row["port"] or 0, row["ai_name"] or "", row["fingerprint"] or "")
        )
        new_id = cur.lastrowid
        conn.execute("UPDATE ai_assets SET moved_app_id=? WHERE id=?", (new_id, aid))
        app_ids.append(new_id)
        handled.append(aid)
        imported += 1
    # 只删除真正处理过的记录；未确认/未处理的保留，避免误删
    if handled:
        conn.execute(f"DELETE FROM ai_assets WHERE id IN ({','.join('?'*len(handled))})", handled)
    conn.commit()
    conn.close()
    return jsonify({"code": 0, "data": {"imported": imported, "handled": len(handled),
                                        "app_ids": app_ids}})


@app.route("/api/ai-assets/export", methods=["GET"])
def api_ai_assets_export():
    """导出测绘发现的资产为 Excel（按当前筛选条件）"""
    import openpyxl
    from io import BytesIO
    status = request.args.get("status", "")
    kw = request.args.get("kw", "").strip()
    conn = m.get_conn()
    sql = "SELECT * FROM ai_assets WHERE 1=1"
    args = []
    if status:
        sql += " AND status=?"
        args.append(status)
    if kw:
        like = f"%{kw}%"
        sql += " AND (name LIKE ? OR url LIKE ? OR ai_name LIKE ? OR org LIKE ?)"
        args += [like, like, like, like]
    sql += " ORDER BY score DESC, last_seen DESC"
    rows = conn.execute(sql, args).fetchall()
    conn.close()
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "AI资产"
    ws.append(["编号", "应用名称", "URL", "IP", "端口", "识别产品", "置信度",
               "责任单位", "区县", "备案号", "状态", "证据", "首次发现", "最近发现"])
    status_label = {"pending": "待确认", "confirmed": "已确认"}
    for r in rows:
        ws.append([
            r["id"], r["name"], r["url"], r["ip"], r["port"], r["ai_name"],
            r["score"] or 0, r["org"], r["district"], r["record_no"],
            status_label.get(r["status"], r["status"]),
            r["fingerprint"], r["first_seen"], r["last_seen"],
        ])
    for i, w in enumerate([8, 26, 34, 15, 8, 20, 8, 18, 12, 16, 10, 50, 20, 20], start=1):
        ws.column_dimensions[openpyxl.utils.get_column_letter(i)].width = w
    bio = BytesIO()
    wb.save(bio)
    bio.seek(0)
    return send_file(bio, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                     as_attachment=True, download_name="AI资产测绘结果.xlsx")


# 扫描任务状态
SCAN_LOG = {"running": False, "logs": [], "found": 0}

@app.route("/api/scan-jobs/template", methods=["GET"])
def api_scan_jobs_template():
    """批量测绘 Excel 模板"""
    import openpyxl
    from io import BytesIO
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "测绘目标"
    ws.append(["目标（域名/网址/IP/网段）", "责任单位", "省", "市", "区县", "备案号", "应用类型（APP/小程序/留空）", "应用名称"])
    ws.append(["example.com", "某某科技有限公司", "湖南省", "长沙市", "岳麓区", "湘ICP备00000000号-1", "", ""])
    ws.append(["", "某小程序开发公司", "湖南省", "长沙市", "", "", "小程序", "某某服务小程序"])
    for i, w in enumerate([30, 30, 10, 12, 12, 24, 26, 24], start=1):
        ws.column_dimensions[openpyxl.utils.get_column_letter(i)].width = w
    bio = BytesIO()
    wb.save(bio)
    bio.seek(0)
    return send_file(bio, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                     as_attachment=True, download_name="批量测绘目标模板.xlsx")


@app.route("/api/nominate/to-lines", methods=["POST"])
def api_nominate_to_lines():
    """把备案库记录转成批量测绘文本行；resolve=true 时按单位查询 ICP 备案域名，
    有官网的生成带 URL 的目标行，可直接被 CyberStrike 扫描。"""
    import nominate
    import ownership
    body = request.get_json(force=True, silent=True) or {}
    ids = body.get("ids") or []
    resolve = bool(body.get("resolve"))
    conn = get_conn()
    if ids:
        ph = ",".join("?" * len(ids))
        rows = conn.execute("SELECT * FROM filing_records WHERE id IN (%s)" % ph, [int(x) for x in ids]).fetchall()
    else:
        rows = conn.execute("SELECT * FROM filing_records ORDER BY id DESC LIMIT 200").fetchall()
    conn.close()
    lines, seen = [], set()

    def add(line):
        line = (line or "").rstrip(",")
        if line and line not in seen:
            seen.add(line)
            lines.append(line)

    resolved = unresolved = 0
    missing = []
    for r in rows:
        org = r["org"] or ""
        product = r["product"] or ""
        rec = r["record_no"] or ""
        prov, city, dist = ownership.detect_place(org, product)
        doms = []
        if resolve and org:
            try:
                doms = ownership.company_domains(org)
            except Exception:
                doms = []
        if doms:
            resolved += 1
            for it in doms[:5]:
                add("%s,%s,%s,%s,%s,%s" % (it["domain"], org, prov, city, dist, rec))
            # APP/小程序 记录：除官网 URL 外，同时登记应用本身（无 URL，不参与扫描）
            marker = (product or "") + (r["role"] or "")
            if "APP" in marker.upper() or "小程序" in marker:
                for line in nominate.rows_to_lines([{"org": org, "product": product,
                                                     "algo": r["algo_name"], "record_no": rec}]):
                    if line.startswith("APP:") or line.startswith("小程序:"):
                        add(line)
        else:
            unresolved += 1
            if org and len(missing) < 20:
                missing.append(org)
            for line in nominate.rows_to_lines([{"org": org, "product": product,
                                                 "algo": r["algo_name"], "record_no": rec}]):
                add(line)
    return jsonify({"code": 0, "data": {"lines": lines, "count": len(lines),
                                        "resolved": resolved, "unresolved": unresolved,
                                        "missing_orgs": missing}})


@app.route("/api/nominate/expand", methods=["POST"])
def api_nominate_expand():
    """采集历史备案公告（生成式AI/深度合成/区块链等），扩充备案库。"""
    import nominate
    body = request.get_json(force=True, silent=True) or {}
    try:
        limit = max(1, min(int(body.get("limit") or 3), 6))
    except Exception:
        limit = 3
    arts = []
    for _pg in (1, 2, 3):
        try:
            arts.extend(nominate.cac_articles(page=_pg, page_size=30))
        except Exception:
            pass
    conn = get_conn()
    sources = {r["source"] for r in conn.execute("SELECT DISTINCT source FROM filing_records").fetchall()}
    conn.close()
    cand = []
    for a in arts:
        title = (a.get("title") or "").strip()
        url = (a.get("content") or "").strip()
        if not url:
            continue
        if not any(k in title for k in ("备案信息", "备案编号", "备案清单")):
            continue
        if "注销" in title:
            continue
        if title in sources:
            continue
        if url.startswith("/"):
            url = "https://www.cac.gov.cn" + url
        # 中文路径需要百分号编码，否则 urllib 报 ascii 错
        try:
            from urllib.parse import urlsplit, urlunsplit, quote as _q
            sp = urlsplit(url)
            url = urlunsplit((sp.scheme, sp.netloc, _q(sp.path), _q(sp.query, safe="=&"), sp.fragment))
        except Exception:
            pass
        cand.append({"title": title, "url": url})
    results = []
    ok_count = 0
    attempts = 0
    for item in cand:
        if ok_count >= limit or attempts >= 12:
            break
        attempts += 1
        try:
            url = item["url"]
            if url.lower().endswith((".pdf", ".docx", ".xlsx")):
                raw = b""
                try:
                    raw = nominate._open(url, timeout=90).read(nominate.MAX_BYTES)
                except Exception as he:
                    # 部分公告返回 404 但正文仍是 PDF
                    try:
                        raw = he.read()
                    except Exception:
                        raw = b""
                if raw[:4] != b"%PDF" and not url.lower().endswith((".docx", ".xlsx")):
                    results.append({"title": item["title"], "error": "附件不可下载"})
                    continue
                name = nominate._filename(url, {})
                rows = nominate.parse_generic_tables(raw, name, [])
            else:
                res = nominate.crawl(url, [], max_attach=2)
                rows = res.get("rows") or []
            saved = m.save_filing_records(rows, source=item["title"])
            results.append({"title": item["title"], "rows": len(rows), "saved": saved})
            if rows:
                ok_count += 1
        except Exception as e:
            results.append({"title": item["title"], "error": str(e)[:120]})
    return jsonify({"code": 0, "data": {"items": results, "stats": m.filing_stats()}})


def _parse_roster_xlsx(data):
    """解析名录 Excel → (rows, header)。rows: org/name/app_type/links/input_record/store_hint"""
    import openpyxl
    from io import BytesIO as _BIO
    wb = openpyxl.load_workbook(_BIO(data), read_only=True, data_only=True)
    ws = wb.active
    it = ws.iter_rows(values_only=True)
    hdr = [str(c or "").strip() for c in next(it)]
    def ci(*keys):
        for i, h in enumerate(hdr):
            if any(k in h for k in keys):
                return i
        return -1
    i_org = ci("公司名", "单位", "主体")
    i_name = ci("大模型备案名", "模型名称", "应用名称")
    i_type = ci("应用类型", "类型")
    i_link = ci("对应链接", "链接", "网址", "URL")
    i_rec = ci("备案号", "备案编号")
    if i_org < 0 and i_name < 0:
        return [], hdr
    rows = []
    for r in it:
        cells = ["" if c is None else str(c).strip() for c in r]
        def g(i):
            return cells[i] if 0 <= i < len(cells) else ""
        org, name = g(i_org), g(i_name)
        if not org and not name:
            continue
        raw_link = g(i_link)
        links = _split_links(raw_link)
        hint = ""
        mh = re.search(r"应用商店搜索\s*[：:]?\s*[“\"'（(]?([^”\"'）)，,|\s]+)", raw_link)
        if mh:
            hint = mh.group(1).strip()
        rows.append({"org": org, "name": name, "app_type": g(i_type),
                     "links": links, "input_record": g(i_rec), "store_hint": hint})
    return rows, hdr


def _start_enrich_job(rows):
    conn = get_conn()
    cur = conn.execute(
        "INSERT INTO enrich_jobs(status,total,done,rows,created_at) VALUES('running',?,0,'[]',?)",
        (len(rows), now_str()))
    jid = cur.lastrowid
    conn.commit()
    conn.close()
    threading.Thread(target=_enrich_worker, args=(jid, rows), daemon=True).start()
    return jid


def _enrich_row(r):
    """单行名录增强：找备案官网、核对备案号、按应用名搜商店"""
    import osint
    import ownership
    org = (r.get("org") or "").strip()
    name = (r.get("name") or "").strip()
    typ = (r.get("app_type") or "").strip()
    urls = r.get("links") or []
    out = dict(r)
    domains, icp_rec, province, city = [], "", "", ""
    # 名录里自带的链接本身就是可测绘目标，优先保留
    for u in urls:
        try:
            h = u.split("//", 1)[-1].split("/")[0].split("?")[0].lower()
            h = h[4:] if h.startswith("www.") else h
            if h and h not in domains:
                domains.append(h)
        except Exception:
            pass
    if org:
        try:
            for d0 in ownership.company_domains(org) or []:
                dm = d0.get("domain")
                if dm and dm not in domains and len(domains) < 8:
                    domains.append(dm)
        except Exception:
            pass
        province, city, _ = ownership.detect_place(org, name)
    # 用已有链接核对备案主体/备案号
    if urls:
        host = urls[0].replace("https://", "").replace("http://", "").split("/")[0]
        try:
            info = ownership.icp_lookup(host) or {}
            icp_rec = info.get("record_no") or ""
            if not org and info.get("org"):
                out["org"] = info["org"]
        except Exception:
            pass
    # 备案库补备案号
    if not icp_rec and org:
        try:
            conn = m.get_conn()
            row = conn.execute(
                "SELECT record_no FROM filing_records WHERE org=? AND COALESCE(record_no,'')<>'' "
                "ORDER BY id DESC LIMIT 1", (org,)).fetchone()
            conn.close()
            if row and row["record_no"]:
                icp_rec = row["record_no"]
        except Exception:
            pass
    apps = []
    if "APP" in typ.upper() or "小程序" in typ:
        q = (r.get("store_hint") or "").strip()
        if not q and name:
            q = re.sub(r"(算法|生成|智能体|大模型|多模态|合成|文本|图像|视频|推荐|问答|对话|服务|平台)+", "", name).strip()
        if q:
            try:
                res = osint.appstore_search(q, limit=5)
                cand = res.get("results") or []
                # 只保留应用名互相包含的候选，宁可没有也不要无关结果
                picked = []
                for a in cand:
                    an = a.get("name") or ""
                    if not an:
                        continue
                    if (q and (q in an or an in q)) or (name and an in name):
                        picked.append(a)
                apps = picked[:3]
            except Exception:
                apps = []
    out.update({
        "domains": domains,
        "appstore": [{"name": a.get("name"), "seller": a.get("seller"),
                      "url": a.get("url")} for a in apps],
        "record_no": icp_rec,
        "province": province,
        "city": city,
        "status": "可测绘" if domains else ("仅登记" if (name or org) else "无信息"),
    })
    return out


def _enrich_worker(jid, rows):
    from concurrent.futures import ThreadPoolExecutor
    results = [None] * len(rows)

    def update(status=None, error=None, rows_json=None):
        try:
            conn = get_conn()
            sets = ["done=?"]
            args = [sum(1 for x in results if x is not None)]
            if status:
                sets.append("status=?")
                args.append(status)
            if error is not None:
                sets.append("error=?")
                args.append(error)
            if rows_json is not None:
                sets.append("rows=?")
                args.append(rows_json)
            args.append(jid)
            conn.execute("UPDATE enrich_jobs SET " + ",".join(sets) + " WHERE id=?", args)
            conn.commit()
            conn.close()
        except Exception:
            pass

    def work(i):
        try:
            results[i] = _enrich_row(rows[i])
        except Exception as e:
            item = dict(rows[i]); item["status"] = "失败"; item["error"] = str(e)[:120]
            results[i] = item
        if i % 5 == 0:
            update()
    try:
        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(work, range(len(rows))))
        import json as _json
        update(status="done", rows_json=_json.dumps([x for x in results if x], ensure_ascii=False))
    except Exception as e:
        update(status="failed", error=str(e)[:200])


@app.route("/api/roster/enrich", methods=["POST"])
def api_roster_enrich():
    """上传名录 Excel，后台逐行补全：备案官网、备案号、应用商店候选。"""
    if "file" not in request.files:
        return jsonify({"code": 1, "msg": "缺少文件"}), 400
    f = request.files["file"]
    if not (f.filename or "").lower().endswith(".xlsx"):
        return jsonify({"code": 1, "msg": "请上传 .xlsx 名录文件"}), 400
    try:
        import openpyxl
        from io import BytesIO as _BIO
        wb = openpyxl.load_workbook(_BIO(f.read()), read_only=True, data_only=True)
        ws = wb.active
        it = ws.iter_rows(values_only=True)
        hdr = [str(c or "").strip() for c in next(it)]
        def ci(*keys):
            for i, h in enumerate(hdr):
                if any(k in h for k in keys):
                    return i
            return -1
        i_org = ci("公司名", "单位", "主体")
        i_name = ci("大模型备案名", "模型名称", "应用名称")
        i_type = ci("应用类型", "类型")
        i_link = ci("对应链接", "链接", "网址", "URL")
        i_rec = ci("备案号", "备案编号")
        if i_org < 0 and i_name < 0:
            return jsonify({"code": 1, "msg": "未识别到公司名/大模型备案名列"}), 400
        rows = []
        for r in it:
            cells = ["" if c is None else str(c).strip() for c in r]
            def g(i):
                return cells[i] if 0 <= i < len(cells) else ""
            org, name = g(i_org), g(i_name)
            if not org and not name:
                continue
            links = _split_links(g(i_link))
            raw_link = g(i_link)
            hint = ""
            mh = re.search(r"应用商店搜索\s*[：:]?\s*[“\"'（(]?([^”\"'）)，,|\s]+)", raw_link)
            if mh:
                hint = mh.group(1).strip()
            rows.append({"org": org, "name": name, "app_type": g(i_type),
                         "links": links, "input_record": g(i_rec), "store_hint": hint})
    except Exception as e:
        return jsonify({"code": 1, "msg": "解析失败：" + str(e)}), 400
    if not rows:
        return jsonify({"code": 1, "msg": "没有解析到记录"}), 400
    if len(rows) > 500:
        rows = rows[:500]
    jid = _start_enrich_job(rows)
    return jsonify({"code": 0, "data": {"job_id": jid, "total": len(rows)}})


@app.route("/api/scan-jobs/import-smart", methods=["POST"])
def api_scan_jobs_import_smart():
    """统一导入：自动判断“名录”与“目标清单”。
    名录 → 启动增强任务（返回 job_id）；目标清单 → 直接返回测绘文本行。"""
    if "file" not in request.files:
        return jsonify({"code": 1, "msg": "缺少文件"}), 400
    f = request.files["file"]
    name = (f.filename or "").lower()
    data = f.read()
    try:
        if name.endswith((".txt", ".csv")):
            text = data.decode("utf-8-sig", "replace")
            lines = [x.strip() for x in text.replace(chr(13), "").split(chr(10)) if x.strip()]
            return jsonify({"code": 0, "data": {"mode": "targets", "lines": lines}})
        if not name.endswith(".xlsx"):
            return jsonify({"code": 1, "msg": "仅支持 .xlsx / .csv / .txt"}), 400
        # 先看表头像不像“名录”：必须出现 公司名 或 备案名/链接 这类列
        import openpyxl as _ox
        from io import BytesIO as _BIO0
        _wb0 = _ox.load_workbook(_BIO0(data), read_only=True, data_only=True)
        _ws0 = _wb0.active
        _hdr0 = [str(c or "").strip() for c in next(_ws0.iter_rows(values_only=True))]
        roster_like = any("公司名" in h for h in _hdr0) or any(
            ("大模型备案名" in h or "模型名称" in h or "对应链接" in h) for h in _hdr0)
        if roster_like:
            rows, hdr = _parse_roster_xlsx(data)
            if rows:
                jid = _start_enrich_job(rows[:500])
                return jsonify({"code": 0, "data": {"mode": "roster", "job_id": jid, "total": len(rows)}})
        # 目标清单：按表头识别列
        import openpyxl
        from io import BytesIO as _BIO
        wb = openpyxl.load_workbook(_BIO(data), read_only=True, data_only=True)
        ws = wb.active
        it = ws.iter_rows(values_only=True)
        header = [str(c or "").strip() for c in next(it)]
        def ci(*keys, exclude=()):
            for i, h in enumerate(header):
                if any(x in h for x in exclude):
                    continue
                if any(k in h for k in keys):
                    return i
            return -1
        c_t = ci("域名", "网址", "url", "URL", "链接", "目标", "站点", "IP")
        c_o = ci("责任单位", "单位", "公司", "企业", "主体")
        c_p = ci("省")
        c_c = ci("市", exclude=("城市",))
        c_d = ci("区县", "区/县", "县", "区")
        c_r = ci("备案号", "ICP")
        c_ty = ci("应用类型", "类型")
        c_n = ci("应用名称", "名称", "模型")
        lines, seen = [], set()
        for r in it:
            cells = ["" if c is None else str(c).strip() for c in r]
            def g(i):
                return cells[i] if 0 <= i < len(cells) else ""
            tgt, org = g(c_t), g(c_o)
            typ, nm = g(c_ty).upper(), g(c_n)
            if typ and nm and not tgt and ("APP" in typ or "小程序" in typ):
                prefix = "小程序" if "小程序" in typ else "APP"
                line = "%s:%s,%s,%s,%s,%s,%s" % (prefix, nm, org, g(c_p), g(c_c), g(c_d), g(c_r))
            elif tgt:
                line = "%s,%s,%s,%s,%s,%s" % (tgt, org, g(c_p), g(c_c), g(c_d), g(c_r))
            else:
                continue
            line = line.rstrip(",")
            if line not in seen:
                seen.add(line); lines.append(line)
        if not lines:
            return jsonify({"code": 1, "msg": "没有识别到目标或名录记录"}), 400
        return jsonify({"code": 0, "data": {"mode": "targets", "lines": lines}})
    except Exception as e:
        return jsonify({"code": 1, "msg": "解析失败：" + str(e)}), 400


@app.route("/api/roster/enrich/<int:jid>", methods=["GET"])
def api_roster_enrich_status(jid):
    conn = get_conn()
    row = conn.execute("SELECT * FROM enrich_jobs WHERE id=?", (jid,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"code": 1, "msg": "任务不存在"}), 404
    import json as _json
    try:
        rows = _json.loads(row["rows"] or "[]")
    except Exception:
        rows = []
    return jsonify({"code": 0, "data": {
        "status": row["status"], "total": row["total"], "done": row["done"],
        "rows": rows, "error": row["error"] or ""}})


@app.route("/api/roster/enrich/<int:jid>/export", methods=["GET"])
def api_roster_enrich_export(jid):
    conn = get_conn()
    row = conn.execute("SELECT * FROM enrich_jobs WHERE id=?", (jid,)).fetchone()
    conn.close()
    if not row or row["status"] != "done":
        return jsonify({"code": 1, "msg": "任务未完成"}), 400
    import json as _json
    try:
        job_rows = _json.loads(row["rows"] or "[]")
    except Exception:
        job_rows = []
    import openpyxl
    from io import BytesIO as _BIO
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "名录增强结果"
    ws.append(["公司名", "大模型备案名", "应用类型", "原链接", "发现官网", "应用商店候选", "备案号", "省", "市", "状态"])
    for r in job_rows:
        ws.append([r.get("org"), r.get("name"), r.get("app_type"),
                   " | ".join(r.get("links") or []),
                   " | ".join(r.get("domains") or []),
                   " | ".join("%s(%s)" % (a.get("name"), a.get("seller")) for a in (r.get("appstore") or [])),
                   r.get("record_no"), r.get("province"), r.get("city"), r.get("status")])
    for i, w in enumerate([30, 28, 16, 36, 36, 36, 24, 10, 12, 10], start=1):
        ws.column_dimensions[openpyxl.utils.get_column_letter(i)].width = w
    bio = _BIO(); wb.save(bio); bio.seek(0)
    return send_file(bio, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                     as_attachment=True, download_name="名录增强结果.xlsx")


@app.route("/api/nominate/search", methods=["GET"])
def api_nominate_search():
    """检索本地备案名录库（公告附件/上传清单导入后自动入库）"""
    kw = request.args.get("kw", "")
    page = request.args.get("page", 1)
    size = request.args.get("size", 20)
    res = m.search_filings(kw, page, size)
    res["stats"] = m.filing_stats()
    return jsonify({"code": 0, "data": res})


@app.route("/api/nominate/import", methods=["POST"])
def api_nominate_import():
    """上传备案清单（PDF / Word / Excel 名录），解析并写入备案库"""
    import nominate
    if "file" not in request.files:
        return jsonify({"code": 1, "msg": "缺少文件"}), 400
    f = request.files["file"]
    name = (f.filename or "").lower()
    raw_kw = (request.form.get("keywords") or "").strip()
    kws = [] if raw_kw in ("", "全部", "all", "*") else _kw_list(raw_kw)
    data = f.read()
    rows = []
    try:
        if name.endswith(".pdf"):
            rows = nominate.parse_filing_pdf(data, kws)
        elif name.endswith(".docx"):
            rows = nominate.parse_filing_docx(data, kws)
        elif name.endswith(".xlsx"):
            import openpyxl
            from io import BytesIO as _BIO
            wb = openpyxl.load_workbook(_BIO(data), read_only=True, data_only=True)
            ws = wb.active
            hdr = [str(c or "").strip() for c in next(ws.iter_rows(values_only=True))]
            def ci(*keys):
                for i, h in enumerate(hdr):
                    if any(k in h for k in keys):
                        return i
                return -1
            i_org = ci("公司名", "单位", "主体")
            i_name = ci("大模型备案名", "模型名称", "算法名称", "应用名称")
            i_type = ci("应用类型", "类型")
            i_rec = ci("备案号", "备案编号")
            for r in ws.iter_rows(values_only=True):
                cells = ["" if c is None else str(c).strip() for c in r]
                def g(i):
                    return cells[i] if 0 <= i < len(cells) else ""
                org, nm = g(i_org), g(i_name)
                if not org and not nm:
                    continue
                if kws and not any(k in (org + nm) for k in kws):
                    continue
                rows.append({"org": org, "product": nm, "algo": nm,
                             "role": g(i_type), "record_no": g(i_rec)})
        else:
            return jsonify({"code": 1, "msg": "仅支持 .pdf / .docx / .xlsx"}), 400
    except Exception as e:
        return jsonify({"code": 1, "msg": "解析失败：" + str(e)}), 400
    if not rows:
        return jsonify({"code": 1, "msg": "没有解析到记录"}), 400
    saved = m.save_filing_records(rows, source=f.filename or "")
    return jsonify({"code": 0, "data": {"parsed": len(rows), "saved": saved,
                                        "stats": m.filing_stats()}})


@app.route("/api/nominate/crawl", methods=["POST"])
def api_nominate_crawl():
    """采集备案公告/新闻页附件：传 url 抓指定页；不传则取中央网信办最新算法备案公告。"""
    import nominate
    body = request.get_json(force=True, silent=True) or {}
    raw_kw = str(body.get("keywords") or "长沙,湖南").strip()
    kws = [] if raw_kw.lower() in ("全部", "all", "*") else (_kw_list(raw_kw) or ["长沙", "湖南"])
    url = (body.get("url") or "").strip()
    try:
        if url:
            res = nominate.crawl(url, kws)
            res["source"] = url
            return jsonify({"code": 0, "data": res})
        arts = nominate.cac_articles(page_size=8)
        target = None
        for a in arts:
            title = a.get("title") or ""
            if "算法备案" in title and a.get("content"):
                target = a
                break
        if not target:
            return jsonify({"code": 1, "msg": "未取到最新备案公告"}), 404
        res = nominate.crawl(target["content"], kws)
        res["title"] = target.get("title") or res.get("title")
        res["source"] = target.get("content")
        res["publish_time"] = target.get("publishTime")
        return jsonify({"code": 0, "data": res})
    except Exception as e:
        return jsonify({"code": 1, "msg": "采集失败：" + str(e)}), 500


@app.route("/api/scan-jobs", methods=["POST"])
def api_scan_jobs_create():
    body = request.get_json(force=True) or {}
    raw = (body.get("targets") or "").strip()
    if not raw:
        return jsonify({"code": 1, "msg": "请输入目标（公司名需同时提供域名）"}), 400
    items, errors = _parse_job_targets(raw)
    if not items:
        return jsonify({"code": 1, "msg": "没有可识别的目标", "errors": errors}), 400
    # 公司名目标：先反查 ICP 备案官网，查到则转为可扫描的域名目标；查不到则登记为资产
    import ownership
    expanded = []
    company_n = 0
    for it in items:
        if it.get("kind") != "company":
            expanded.append(it)
            continue
        company_n += 1
        doms = []
        if company_n <= 10:
            try:
                doms = ownership.company_domains(it["org"]) or []
            except Exception:
                doms = []
        if doms:
            prov, city, dist = ownership.detect_place(it["org"])
            for d in doms[:5]:
                expanded.append({
                    "kind": "target", "target": d["domain"], "org": it["org"],
                    "province": it.get("province") or prov, "city": it.get("city") or city,
                    "district": it.get("district") or dist, "record_no": it.get("record_no") or "",
                })
        else:
            it2 = dict(it)
            it2["kind"] = "website"
            expanded.append(it2)
            errors.append("公司「%s」未查到备案官网，已登记为无链接资产" % it["org"])
    # 可选：同 IP 旁站扩展（免费，反向 IP 查询）
    if body.get("expand_ip"):
        import osint as _osint
        import socket as _socket
        seen_dom = {x.get("target") for x in items if x.get("kind") == "target"}
        base_items = [x for x in items if x.get("kind") == "target"][:10]
        for it in base_items:
            tgt = str(it.get("target") or "").split("/")[0].split(":")[0]
            try:
                ip0 = _socket.gethostbyname(tgt)
            except Exception:
                continue
            try:
                cached = m.cache_get("reverse_ip", ip0, ttl_hours=24)
                if cached is None:
                    cached = _osint.reverse_ip(ip0)
                    m.cache_put("reverse_ip", ip0, cached)
            except Exception:
                cached = {}
            for dm in (cached.get("domains") or [])[:5]:
                if not dm or dm in seen_dom:
                    continue
                seen_dom.add(dm)
                expanded.append({"kind": "target", "target": dm, "org": it.get("org", ""),
                                 "province": it.get("province", ""), "city": it.get("city", ""),
                                 "district": it.get("district", ""), "record_no": ""})
        items = expanded

    # 可选：按责任单位扩展同备案主体的其他域名
    if body.get("expand_org"):
        seen_t = {(x.get("target"), x.get("org")) for x in items if x.get("kind") == "target"}
        for it in list(items):
            if it.get("kind") != "target" or not it.get("org"):
                continue
            try:
                doms = ownership.company_domains(it["org"])[:5]
            except Exception:
                doms = []
            for d in doms:
                dm = d.get("domain")
                if not dm or (dm, it["org"]) in seen_t:
                    continue
                seen_t.add((dm, it["org"]))
                expanded.append({"kind": "target", "target": dm, "org": it["org"],
                                 "province": it.get("province", ""), "city": it.get("city", ""),
                                 "district": it.get("district", ""),
                                 "record_no": d.get("record_no") or it.get("record_no", "")})
        items = expanded
    items = expanded
    if len(items) > 80:
        return jsonify({"code": 1, "msg": "单次最多 50 个目标"}), 400
    auto_import = bool(body.get("auto_import"))
    auto_scan = bool(body.get("auto_scan"))
    try:
        scan_limit = int(body.get("scan_limit") or 5)
    except Exception:
        scan_limit = 5
    scan_limit = max(1, min(scan_limit, CS_BATCH_LIMIT))
    fast_mode = body.get("fast_mode")
    fast_mode = None if fast_mode is None else bool(fast_mode)
    jid = m.create_job(body.get("name") or "", raw)
    threading.Thread(target=_run_job, args=(jid, items, auto_import, auto_scan, scan_limit, fast_mode,
                                            bool(body.get("register_site"))),
                     daemon=True).start()
    return jsonify({"code": 0, "data": {"job_id": jid, "targets": len(items), "errors": errors}})


@app.route("/api/scan-jobs", methods=["GET"])
def api_scan_jobs_list():
    include_archived = request.args.get("all") in ("1", "true", "yes")
    try:
        limit = int(request.args.get("limit") or 50)
    except Exception:
        limit = 50
    return jsonify({"code": 0, "data": m.list_jobs(max(1, min(limit, 200)), include_archived)})


@app.route("/api/scan-jobs/<int:jid>", methods=["GET"])
def api_scan_jobs_get(jid):
    job = m.get_job(jid)
    if not job:
        return jsonify({"code": 1, "msg": "任务不存在"}), 404
    return jsonify({"code": 0, "data": job})


@app.route("/api/scan-jobs/<int:jid>/stop", methods=["POST"])
def api_scan_jobs_stop(jid):
    _JOB_STOP.add(jid)
    return jsonify({"code": 0})


@app.route("/api/scan-jobs/<int:jid>", methods=["DELETE"])
def api_scan_jobs_delete(jid):
    """删除测绘任务记录：保留已发现的资产与漏洞，仅解除批次归属。"""
    job = m.get_job(jid)
    if not job:
        return jsonify({"code": 1, "msg": "任务不存在"}), 404
    if job.get("status") in ("running", "pending"):
        return jsonify({"code": 1, "msg": "任务正在运行，请先停止"}), 400
    conn = get_conn()
    conn.execute("UPDATE ai_assets SET job_id=0 WHERE job_id=?", (jid,))
    conn.execute("UPDATE vulnerabilities SET job_id=0 WHERE job_id=?", (jid,))
    conn.execute("DELETE FROM scan_jobs WHERE id=?", (jid,))
    conn.commit()
    conn.close()
    return jsonify({"code": 0})


@app.route("/api/scan-jobs/<int:jid>/archive", methods=["POST"])
def api_scan_jobs_archive(jid):
    """归档测绘任务：从任务列表隐藏（数据与批次报告仍保留）。
    delete_pending=true 时同时删除该批次尚未确认的资产，避免无效数据堆积。"""
    job = m.get_job(jid)
    if not job:
        return jsonify({"code": 1, "msg": "任务不存在"}), 404
    body = request.get_json(silent=True) or {}
    deleted = 0
    if body.get("delete_pending"):
        conn = m.get_conn()
        cur = conn.execute("DELETE FROM ai_assets WHERE job_id=? AND status!='confirmed'", (jid,))
        deleted = cur.rowcount
        conn.commit()
        conn.close()
    m.update_job(jid, archived=1)
    return jsonify({"code": 0, "data": {"archived": 1, "deleted_pending": deleted}})


def _run_job(jid, items, auto_import, auto_scan, scan_limit, fast_mode=None, register_site=False):
    logs = []
    cs_timeout = _cs_scan_timeout_value()

    def log(msg):
        logs.append(msg)
        if len(logs) > 300:
            del logs[:-300]
        try:
            m.update_job(jid, log="\n".join(logs[-120:]))
        except Exception:
            pass

    asset_count = app_count = vuln_count = scanned = 0
    try:
        m.update_job(jid, status="running")
        log("任务开始：%d 个目标；自动收纳=%s，自动扫描=%s（上限 %d）" %
            (len(items), auto_import, auto_scan, scan_limit))
        for i, it in enumerate(items, start=1):
            if jid in _JOB_STOP:
                log("收到停止请求，终止任务")
                m.update_job(jid, status="stopped", finished_at=now_str(),
                             asset_count=asset_count, app_count=app_count,
                             vuln_count=vuln_count, scanned_count=scanned)
                return
            target, org = it["target"], it["org"]
            kind = it.get("kind") or "target"
            if kind in ("app", "miniprogram", "website"):
                atype = "APP" if kind == "app" else ("小程序" if kind == "miniprogram" else "网站")
                log("【%d/%d】登记%s：%s%s" % (i, len(items), atype, target, ("（单位：%s）" % org) if org else ""))
                try:
                    conn0 = m.get_conn()
                    ex0 = conn0.execute(
                        "SELECT id FROM apps WHERE app_type=? AND name=? AND COALESCE(url,'')=''",
                        (atype, target)).fetchone()
                    conn0.close()
                    if ex0:
                        log("  已登记过，跳过")
                    else:
                        m.create_app({
                            "name": target, "url": "", "org": org or "未归属",
                            "province": it.get("province", ""), "city": it.get("city", ""),
                            "district": it.get("district", ""), "record_no": it.get("record_no", ""),
                            "record_type": "大模型", "app_type": atype, "app_type_raw": atype,
                            "status": "no_url",
                        })
                        asset_count += 1
                        app_count += 1
                        log("  已登记到应用资产清单（无链接，需人工核验）")
                except Exception as e:
                    log("  登记失败：" + str(e))
                m.update_job(jid, asset_count=asset_count, app_count=app_count)
                continue
            log("【%d/%d】测绘目标：%s%s" % (i, len(items), target, ("（单位：%s）" % org) if org else ""))
            try:
                assets = asset_scanner.scan_target(target, log_cb=log, seeds=[])
            except Exception as e:
                log("  测绘异常：%s" % e)
                continue
            for a in assets:
                a["job_id"] = jid
                if org and not a.get("org"):
                    a["org"] = org
            # 入库前统一校验可访问性，死链不计数、不收纳
            clean = []
            for a0 in assets:
                u0 = asset_scanner.normalize_url(a0.get("url"))
                alive0 = asset_scanner.url_alive(u0, timeout=5) if u0 else ""
                if alive0:
                    a0["url"] = alive0
                    clean.append(a0)
                else:
                    log("  跳过不可访问资产：%s" % (u0 or a0.get("url")))
            assets = clean
            if assets:
                conn = m.get_conn()
                try:
                    asset_scanner.save_assets(assets, conn)
                finally:
                    conn.close()
            asset_count += len(assets)
            log("  发现 %d 个 AI 资产" % len(assets))
            if auto_import and not assets and register_site:
                # 仅在用户显式勾选时，才把无 AI 特征的域名登记为网站资产
                try:
                    tgt = target.strip()
                    if tgt and not tgt.startswith(("APP:", "小程序:", "网站:")):
                        url0 = tgt if "://" in tgt else ("https://" + tgt.split(",")[0].strip() + "/")
                        host0 = url0.split("//", 1)[-1].split("/")[0]
                        alive0 = asset_scanner.url_alive(url0, timeout=6)
                        if not alive0:
                            log("  目标不可访问，跳过网站登记：%s" % url0)
                            alive0 = ""
                        url0 = alive0
                        conn0 = m.get_conn()
                        ex0 = conn0.execute("SELECT id FROM apps WHERE url=?", (url0,)).fetchone() if url0 else True
                        conn0.close()
                        if url0 and not ex0:
                            m.create_app({
                                "name": org or host0, "url": url0, "org": org or "未归属",
                                "record_no": it.get("record_no", ""), "province": it.get("province", ""),
                                "city": it.get("city", ""), "district": it.get("district", ""),
                                "record_type": "大模型", "job_id": jid, "service_type": "网站",
                                "fingerprint": "未识别到 AI 特征（按网站登记）",
                            })
                            app_count += 1
                            log("  未发现 AI 特征，已按网站登记：%s" % url0)
                except Exception as e:
                    log("  网站登记失败：%s" % e)
            m.update_job(jid, asset_count=asset_count, app_count=app_count)

            if auto_import:
                for a in assets:
                    try:
                        existing = None
                        conn = m.get_conn()
                        existing = conn.execute("SELECT * FROM apps WHERE url=?", (a["url"],)).fetchone()
                        conn.close()
                        if existing:
                            # 已存在则复用该应用（供自动扫描使用），并补记任务归属
                            a["_app_id"] = existing["id"]
                            continue
                        row = m.create_app({
                            "name": a.get("name") or a.get("ai_name") or "AI应用",
                            "url": a["url"],
                            "org": a.get("org") or org or "未归属",
                            "record_no": a.get("record_no", "") or it.get("record_no", ""),
                            "province": it.get("province", ""),
                            "city": it.get("city", ""),
                            "district": it.get("district", ""),
                            "record_type": "大模型",
                            "job_id": jid,
                            "ip": a.get("ip", ""),
                            "port": a.get("port", 0),
                            "service_type": a.get("ai_name", ""),
                            "fingerprint": a.get("reason", "") or a.get("fingerprint", ""),
                        })
                        a["_app_id"] = row["id"]
                        app_count += 1
                    except Exception as e:
                        log("  收纳失败 %s：%s" % (a.get("url"), e))
                m.update_job(jid, app_count=app_count)
                log("  已收纳 %d 个应用（累计 %d）" % (sum(1 for x in assets if x.get("_app_id")), app_count))

            if auto_scan:
                for a in assets:
                    if jid in _JOB_STOP or scanned >= scan_limit:
                        break
                    app_row = None
                    if a.get("_app_id"):
                        app_row = m.get_app(a["_app_id"])
                    else:
                        # 未自动收纳时，也尝试复用已存在的同 URL 应用进行扫描
                        conn = m.get_conn()
                        row = conn.execute("SELECT * FROM apps WHERE url=?", (a["url"],)).fetchone()
                        conn.close()
                        if row:
                            app_row = dict(row)
                    if not app_row:
                        continue
                    if not _quick_reachable(app_row.get("url")):
                        log("  目标不可达，跳过 CyberStrike 扫描")
                        continue
                    log("  CyberStrike 扫描：%s" % app_row["url"])
                    try:
                        n = cyberstrike_client.run_website_scan(
                            app_row, log_cb=log, job_id=jid,
                            agent_timeout=cs_timeout, fast=fast_mode,
                            stop_check=lambda: jid in _JOB_STOP)
                        vuln_count += n
                        scanned += 1
                        log("  扫描完成，新增漏洞 %d 个" % n)
                    except cyberstrike_client.ScanIncompleteError as e:
                        vuln_count += getattr(e, "imported", 0)
                        scanned += 1
                        log("  扫描未完成：%s" % e)
                    except Exception as e:
                        scanned += 1
                        log("  扫描失败：%s" % e)
                    m.update_job(jid, vuln_count=vuln_count, scanned_count=scanned)

        # 测绘完成后自动补全归属信息（单位/省市区县/应用类别），只补空值
        if auto_import:
            try:
                import ownership
                conn0 = m.get_conn()
                jids = [r["id"] for r in conn0.execute("SELECT id FROM apps WHERE job_id=?", (jid,)).fetchall()]
                conn0.close()
                if jids:
                    filled = 0
                    for r in ownership.backfill(ownership.pick_candidates(ids=jids, limit=50),
                                                dry_run=False, timeout=4):
                        if r.get("changes") and not r.get("error"):
                            filled += 1
                    if filled:
                        log("  已自动补全 %d 个应用的归属信息" % filled)
            except Exception as e:
                log("  归属信息补全跳过：%s" % e)
        m.update_job(jid, status="done", finished_at=now_str(),
                     asset_count=asset_count, app_count=app_count,
                     vuln_count=vuln_count, scanned_count=scanned)
        log("任务完成：资产 %d，入库应用 %d，扫描 %d 个，新漏洞 %d" %
            (asset_count, app_count, scanned, vuln_count))
    except Exception as e:
        log("任务异常：%s" % e)
        m.update_job(jid, status="failed", error=str(e), finished_at=now_str())
    finally:
        _JOB_STOP.discard(jid)


# ============ 异步检测任务（服务端后台执行，关闭页面不中断） ============
_DETECT_JOB_STOP = set()
# 当前进程内真正在跑的任务（用于识别服务重启后遗留的“假运行”任务）
_DETECT_JOB_ACTIVE = set()
# 批量检测中单次 CyberStrike Agent 的最长等待（秒），可用设置项 cs_scan_timeout 覆盖
CS_SCAN_TIMEOUT = 900
# 单次任务中 CyberStrike 深度扫描的应用数上限
CS_BATCH_LIMIT = 7


def _cs_scan_timeout_value():
    """读取 CyberStrike 单次扫描超时；每个任务独立取值。"""
    try:
        return max(60, min(int(m.get_setting("cs_scan_timeout", "900")), 1800))
    except Exception:
        return CS_SCAN_TIMEOUT


@app.route("/api/detect-jobs", methods=["POST"])
def api_detect_jobs_create():
    body = request.get_json(force=True) or {}
    raw_ids = body.get("app_ids") or []
    app_ids = []
    for i in raw_ids:
        try:
            app_ids.append(int(i))
        except Exception:
            pass
    if not app_ids:
        return jsonify({"code": 1, "msg": "未选择应用"}), 400
    if len(app_ids) > 200:
        return jsonify({"code": 1, "msg": "单次最多 200 个应用"}), 400
    types = [t for t in (body.get("types") or []) if t in ("network", "api", "content")]
    use_cs = bool(body.get("use_cyberstrike"))
    if not types and not use_cs:
        return jsonify({"code": 1, "msg": "请至少选择一种检测类型"}), 400
    # CyberStrike 前置检查：服务不可用直接拒绝，避免逐个超时
    if use_cs:
        try:
            cyberstrike_client.test_connection()
        except Exception as e:
            return jsonify({"code": 1, "msg": "CyberStrikeAI 不可用：" + str(e)}), 400
    username = (body.get("username") or "").strip()
    password = (body.get("password") or "").strip()
    try:
        cs_limit = int(body.get("cs_limit") or CS_BATCH_LIMIT)
    except Exception:
        cs_limit = CS_BATCH_LIMIT
    cs_limit = max(1, min(cs_limit, CS_BATCH_LIMIT))
    fast_mode = body.get("fast_mode")
    fast_mode = None if fast_mode is None else bool(fast_mode)
    # 允许通过设置项调整单次 CyberStrike 等待时长（默认 900s，范围 60~1800）
    jid = m.create_detect_job(body.get("name") or "", app_ids, types, use_cs)
    _DETECT_JOB_ACTIVE.add(jid)   # 关闭“线程尚未启动时被误判为已中断”的竞态窗口
    try:
        threading.Thread(target=_run_detect_job,
                         args=(jid, app_ids, types, use_cs, username, password, cs_limit, fast_mode),
                         daemon=True).start()
    except Exception:
        _DETECT_JOB_ACTIVE.discard(jid)
        m.update_detect_job(jid, status="failed", error="后台线程启动失败",
                            finished_at=now_str())
        raise
    return jsonify({"code": 0, "data": {"job_id": jid, "total": len(app_ids)}})


@app.route("/api/detect-jobs", methods=["GET"])
def api_detect_jobs_list():
    jobs = m.list_detect_jobs(20)
    for j in jobs:
        if j.get("status") in ("running", "pending") and j.get("id") not in _DETECT_JOB_ACTIVE:
            # 进程重启/线程已退出，但数据库仍是运行中：标记为已中断，避免一直“假运行”
            m.update_detect_job(j["id"], status="interrupted",
                                error="服务重启或进程退出，任务已中断",
                                finished_at=now_str())
            j["status"] = "interrupted"
            j["error"] = "服务重启或进程退出，任务已中断"
        j["alive"] = j.get("id") in _DETECT_JOB_ACTIVE
    return jsonify({"code": 0, "data": jobs})


@app.route("/api/detect-jobs/<int:jid>", methods=["GET"])
def api_detect_jobs_get(jid):
    job = m.get_detect_job(jid)
    if not job:
        return jsonify({"code": 1, "msg": "任务不存在"}), 404
    return jsonify({"code": 0, "data": job})


@app.route("/api/detect-jobs/<int:jid>/stop", methods=["POST"])
def api_detect_jobs_stop(jid):
    _DETECT_JOB_STOP.add(jid)
    return jsonify({"code": 0})


@app.route("/api/detect-jobs/<int:jid>", methods=["DELETE"])
def api_detect_jobs_delete(jid):
    """清除任务记录；运行中的任务必须先停止。"""
    if jid in _DETECT_JOB_ACTIVE:
        return jsonify({"code": 1, "msg": "任务运行中，请先停止再清除"}), 400
    conn = m.get_conn()
    conn.execute("DELETE FROM detect_jobs WHERE id=?", (jid,))
    conn.commit()
    conn.close()
    return jsonify({"code": 0})


def _quick_reachable(url, timeout=5):
    """快速判断目标是否有 HTTP 响应（有响应或返回错误码都算可达），用于跳过死目标的长扫描"""
    u = re.sub(r"\s+", "", (url or "").strip())
    if not u:
        return False
    if not u.lower().startswith(("http://", "https://")):
        u = "http://" + u
    try:
        import urllib.request, ssl
        from url_safety import blocked_url
        if blocked_url(u):
            return False
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(u, headers={"User-Agent": "AISecChecker/1.0"})
        try:
            urllib.request.urlopen(req, timeout=timeout, context=ctx).close()
        except urllib.error.HTTPError:
            pass
        return True
    except Exception:
        return False


def _run_detect_job(jid, app_ids, types, use_cs, username, password, cs_limit=CS_BATCH_LIMIT, fast_mode=None):
    logs = []
    cs_timeout = _cs_scan_timeout_value()

    def log(msg):
        logs.append(msg)
        if len(logs) > 400:
            del logs[:-400]
        try:
            m.update_detect_job(jid, log="\n".join(logs[-150:]))
        except Exception:
            pass

    _DETECT_JOB_ACTIVE.add(jid)
    m.set_current_detect_job(jid)   # 本线程新建的漏洞归属该检测任务
    vuln_total = 0
    cs_done = 0
    try:
        m.update_detect_job(jid, status="running")
        log("任务开始：%d 个应用，类型：%s%s%s" % (
            len(app_ids), ",".join(types) or "仅CyberStrike",
            "，含 CyberStrike" if use_cs else "",
            ("（本批上限 %d 个）" % cs_limit) if use_cs else ""))
        for i, aid in enumerate(app_ids, start=1):
            if jid in _DETECT_JOB_STOP:
                log("收到停止请求，终止任务")
                m.update_detect_job(jid, status="stopped", finished_at=now_str(),
                                    done=i - 1, vuln_count=vuln_total)
                return
            app = m.get_app(aid)
            nm = app["name"] if app else ("ID:" + str(aid))
            log("【%d/%d】%s" % (i, len(app_ids), nm))
            n = 0
            if types:
                try:
                    n += len(_detect_app_core(aid, types, username, password))
                except Exception as e:
                    log("  常规检测异常：" + str(e))
            if use_cs and cs_done >= cs_limit:
                log("  本批 CyberStrike 已达上限 %d 个，跳过该应用的深度扫描" % cs_limit)
            elif use_cs:
                app_row = m.get_app(aid)
                # 死目标直接跳过，避免 CyberStrike Agent 空等到超时
                if not _quick_reachable(app_row.get("url") if app_row else ""):
                    log("  目标不可达，跳过 CyberStrike 扫描")
                else:
                    try:
                        cs_start = now_str()
                        n += cyberstrike_client.run_website_scan(
                            app_row, log_cb=log, agent_timeout=cs_timeout, fast=fast_mode,
                            stop_check=lambda: jid in _DETECT_JOB_STOP)
                        m.update_app(aid, {"last_detected_at": now_str()})
                        # 只有扫描完整成功才做“本次未再出现＝已修复”判定
                        m.mark_absent_as_fixed(aid, ["cyberstrike"], cs_start)
                    except cyberstrike_client.ScanIncompleteError as e:
                        # 未完成（超时/Agent 未 finalize）：保留已导入的部分结果，但不做基线判定
                        n += getattr(e, "imported", 0)
                        log("  CyberStrike 扫描未完成：" + str(e))
                    except Exception as e:
                        log("  CyberStrike 扫描异常：" + str(e))
                    finally:
                        cs_done += 1
            vuln_total += n
            m.update_detect_job(jid, done=i, vuln_count=vuln_total)
            log("  完成，本应用新发现 %d 个漏洞（累计 %d）" % (n, vuln_total))
        m.update_detect_job(jid, status="done", finished_at=now_str(), vuln_count=vuln_total)
        log("任务完成：%d 个应用，共新发现 %d 个漏洞" % (len(app_ids), vuln_total))
    except Exception as e:
        log("任务异常：" + str(e))
        m.update_detect_job(jid, status="failed", error=str(e), finished_at=now_str())
    finally:
        m.set_current_detect_job(0)
        _DETECT_JOB_STOP.discard(jid)
        _DETECT_JOB_ACTIVE.discard(jid)


@app.route("/api/apps/batch-delete", methods=["POST"])
def api_apps_batch_delete():
    body = request.get_json(silent=True) or {}
    ids = []
    for i in body.get("ids") or []:
        try:
            ids.append(int(i))
        except Exception:
            pass
    if not ids:
        return jsonify({"code": 1, "msg": "未选择应用"}), 400
    conn = get_conn()
    ph = ",".join("?" * len(ids))
    # 先删除这些应用的漏洞，避免外键置空后成为无法归属的孤儿记录
    conn.execute("DELETE FROM vulnerabilities WHERE app_id IN (%s)" % ph, ids)
    cur = conn.execute("DELETE FROM apps WHERE id IN (%s)" % ph, ids)
    deleted = cur.rowcount
    conn.commit()
    conn.close()
    return jsonify({"code": 0, "data": {"deleted": deleted}})


@app.route("/api/dashboard/today", methods=["GET"])
def api_dashboard_today():
    return jsonify({"code": 0, "data": m.today_stats()})


@app.route("/api/dashboard/batch", methods=["GET"])
def api_dashboard_batch():
    return jsonify({"code": 0, "data": m.batch_overview()})


@app.route("/api/vulns/states", methods=["GET"])
def api_vuln_states():
    return jsonify({"code": 0, "data": m.vuln_state_stats()})


# ============ 数据维护：保留策略 / 清理 / 备份 ============
@app.route("/api/maintenance/info", methods=["GET"])
def api_maint_info():
    import os as _os
    from config import DB_PATH
    try:
        days = int(_get_setting("retention_days", "90") or 90)
    except Exception:
        days = 90
    try:
        keep = int(_get_setting("backup_keep", "14") or 14)
    except Exception:
        keep = 14
    return jsonify({"code": 0, "data": {
        "retention_days": days,
        "backup_enabled": _get_setting("backup_enabled", "1") == "1",
        "backup_encrypt": _get_setting("backup_encrypt", "0") == "1",
        "backup_keep": keep,
        "maint_time": _get_setting("maint_time", "03:30"),
        "db_size": _os.path.getsize(DB_PATH) if _os.path.exists(DB_PATH) else 0,
        "last_backup": m.last_backup(),
        "detect_log_apps": len(DETECT_LOG),
    }})


@app.route("/api/maintenance/settings", methods=["PUT"])
def api_maint_settings():
    data = request.get_json(force=True) or {}
    pairs = {}
    for k in ("retention_days", "backup_keep", "maint_time"):
        if k in data:
            pairs[k] = str(data[k])
    if "backup_enabled" in data:
        pairs["backup_enabled"] = "1" if data["backup_enabled"] else "0"
    if "backup_encrypt" in data:
        pairs["backup_encrypt"] = "1" if data["backup_encrypt"] else "0"
    m.set_settings(pairs)
    return jsonify({"code": 0})


@app.route("/api/maintenance/cleanup", methods=["POST"])
def api_maint_cleanup():
    body = request.get_json(silent=True) or {}
    try:
        days = int(body.get("days") or _get_setting("retention_days", "90") or 90)
    except Exception:
        days = 90
    r = m.cleanup_jobs(days)
    with DETECT_LOG_LOCK:
        DETECT_LOG.clear()
    return jsonify({"code": 0, "data": r})


@app.route("/api/maintenance/backup", methods=["POST"])
def api_maint_backup():
    try:
        keep = int(_get_setting("backup_keep", "14") or 14)
    except Exception:
        keep = 14
    path = m.backup_db(keep)
    return jsonify({"code": 0, "data": {"file": path}})


# ============ OSINT：域名关联发现 / 覆盖率 ============
@app.route("/api/osint/subdomains", methods=["POST"])
def api_osint_subdomains():
    body = request.get_json(force=True) or {}
    domain = (body.get("domain") or "").strip()
    if not domain:
        return jsonify({"code": 1, "msg": "请输入根域名"}), 400
    root = osint.normalize_domain(domain)
    refresh = bool(body.get("refresh"))
    if not refresh:
        cached = m.cache_get("sub", root)
        if cached:
            d = dict(cached); d["cached"] = True
            return jsonify({"code": 0, "data": d})
    try:
        data = osint.subdomains(root)
    except Exception as e:
        return jsonify({"code": 1, "msg": str(e)}), 400
    m.cache_put("sub", root, data)
    d = dict(data); d["cached"] = False
    return jsonify({"code": 0, "data": d})


def _dns_records(q):
    """域名 DNS 记录（免费，缓存 24h）"""
    q = str(q or "").strip().lower()
    q = re.sub(r"^https?://", "", q).split("/")[0].split(":")[0]
    if not q or "." not in q:
        return {}
    cached = m.cache_get("dns", q, ttl_hours=24)
    if cached is not None:
        return cached
    try:
        import dns.resolver
    except Exception:
        return {}
    out = {"domain": q}
    for rt in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
        vals = []
        try:
            ans = dns.resolver.resolve(q, rt, lifetime=6)
            for x in ans:
                vals.append(str(x).strip().strip('"'))
        except Exception:
            pass
        out[rt] = vals[:20]
    m.cache_put("dns", q, out)
    return out


@app.route("/api/osint/city-assets", methods=["GET"])
def api_osint_city_assets():
    """按城市检索备案库中的单位及其备案应用/模型（只做查询展示）。"""
    city = (request.args.get("city") or "").strip()
    if not city:
        return jsonify({"code": 1, "msg": "请输入城市，如 长沙"}), 400
    try:
        limit = max(5, min(int(request.args.get("limit") or 20), 50))
    except Exception:
        limit = 20
    core = city[:-1] if city.endswith(("市", "省")) and len(city) > 2 else city
    cache_key = core + "|" + str(limit)
    cached = m.cache_get("city_orgs", cache_key, ttl_hours=6)
    if cached is not None:
        return jsonify({"code": 0, "data": cached})
    like = "%" + core + "%"
    conn = get_conn()
    rows = conn.execute(
        "SELECT id, org, product, province, role, source FROM filing_records "
        "WHERE org LIKE ? OR province LIKE ? OR role LIKE ? OR source LIKE ? ORDER BY id DESC LIMIT 20000",
        (like, like, like, like)).fetchall()
    conn.close()
    company_re = re.compile(r"(公司|集团|中心|研究院|大学|学院|局|委员会|医院|银行|工作室|企业)")

    def _score(r):
        txt = (r["product"] or "") + (r["role"] or "") + (r["source"] or "")
        sc = 0
        if any(k in txt for k in ("大模型", "生成式", "AIGC", "算法", "智能体", "AI")):
            sc += 3
        if "区块链" in txt or "NFT" in txt or "数字藏品" in txt:
            sc -= 3
        if "名录" in (r["source"] or ""):
            sc += 2
        if company_re.search(r["org"] or ""):
            sc += 1
        return sc
    ordered = sorted(rows, key=lambda r: (_score(r), r["id"]), reverse=True)
    orgs, prods = [], {}
    for r in ordered:
        org = (r["org"] or "").strip()
        if not org or org in prods:
            continue
        prods[org] = []
        orgs.append(org)
    for r in ordered:
        org = (r["org"] or "").strip()
        pr = (r["product"] or "").strip()
        if org in prods and pr and pr not in prods[org] and len(prods[org]) < 5:
            prods[org].append(pr)
    items = [{"org": o, "products": prods.get(o, [])} for o in orgs[:limit]]
    data = {"city": city, "checked": len(items), "orgs": items}
    m.cache_put("city_orgs", cache_key, data)
    return jsonify({"code": 0, "data": data})


@app.route("/api/osint/dns", methods=["GET"])
def api_osint_dns():
    """域名 DNS 记录（A/AAAA/CNAME/MX/NS/TXT），免费无需 Key"""
    q = (request.args.get("q") or "").strip().lower()
    if not q:
        return jsonify({"code": 1, "msg": "请输入有效域名"}), 400
    data = _dns_records(q)
    if not data:
        return jsonify({"code": 1, "msg": "请输入有效域名（或服务器缺少 dnspython）"}), 400
    return jsonify({"code": 0, "data": data})


@app.route("/api/osint/reverse-ip", methods=["GET"])
def api_osint_reverse_ip():
    """反查同一 IP 上的其他域名"""
    import osint
    ip = (request.args.get("ip") or "").strip()
    if not ip:
        return jsonify({"code": 1, "msg": "请输入 IP"}), 400
    cached = m.cache_get("reverse_ip", ip, ttl_hours=24)
    if cached is not None:
        return jsonify({"code": 0, "data": cached})
    try:
        data = osint.reverse_ip(ip)
    except Exception as e:
        return jsonify({"code": 1, "msg": "查询失败：" + str(e)}), 500
    m.cache_put("reverse_ip", ip, data)
    return jsonify({"code": 0, "data": data})


@app.route("/api/osint/icp", methods=["GET"])
def api_osint_icp():
    """ICP 反查：单位名→官网域名，或域名→备案主体/备案号"""
    import ownership
    q = (request.args.get("q") or "").strip()
    if not q:
        return jsonify({"code": 1, "msg": "请输入单位名称或域名"}), 400
    try:
        data = ownership.icp_query(q)
    except Exception as e:
        return jsonify({"code": 1, "msg": "查询失败：" + str(e)}), 500
    # 输入是域名时，顺带返回 DNS 解析记录（嵌套在 ICP 反查里）
    host0 = q.split(",")[0].strip()
    if re.match(r"^([a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}$", host0):
        try:
            data["dns"] = _dns_records(host0)
        except Exception:
            data["dns"] = {}
    return jsonify({"code": 0, "data": data})


@app.route("/api/osint/appstore", methods=["GET"])
def api_osint_appstore():
    term = (request.args.get("term") or "").strip()
    try:
        limit = int(request.args.get("limit") or 20)
    except Exception:
        limit = 20
    try:
        data = osint.appstore_search(term, request.args.get("country") or "cn", limit)
    except Exception as e:
        return jsonify({"code": 1, "msg": str(e)}), 400
    return jsonify({"code": 0, "data": data})


@app.route("/api/osint/status", methods=["GET"])
def api_osint_status():
    today = now_str()[:10]
    try:
        limit = int(_get_setting("fofa_daily_limit", "20") or 20)
    except Exception:
        limit = 20
    try:
        used = int(_get_setting("fofa_used_" + today, "0") or 0)
    except Exception:
        used = 0
    return jsonify({"code": 0, "data": {
        "fofa_configured": osint.fofa_configured(),
        "fofa_email_configured": bool(os.environ.get("FOFA_EMAIL", "").strip()),
        "daily_limit": limit,
        "used_today": used,
    }})


@app.route("/api/osint/settings", methods=["PUT"])
def api_osint_settings():
    data = request.get_json(force=True) or {}
    if "fofa_daily_limit" in data:
        try:
            v = max(0, min(int(data["fofa_daily_limit"]), 1000))
        except Exception:
            v = 20
        m.set_settings({"fofa_daily_limit": str(v)})
    return jsonify({"code": 0})


@app.route("/api/osint/fofa", methods=["POST"])
def api_osint_fofa():
    if not osint.fofa_configured():
        return jsonify({"code": 1, "msg": "未配置 FOFA_KEY：请在项目根目录 .env.local 添加 FOFA_KEY=你的key 后重启服务"}), 400
    body = request.get_json(force=True) or {}
    query = (body.get("query") or "").strip()
    if not query:
        return jsonify({"code": 1, "msg": "请输入 FOFA 查询语句，如 app\"某某公司\""}), 400
    try:
        size = int(body.get("size") or 100)
    except Exception:
        size = 100
    size = max(1, min(size, 500))
    ck = "fofa:%s:%d" % (query, size)
    if not bool(body.get("refresh")):
        cached = m.cache_get("fofa", ck)
        if cached:
            d = dict(cached); d["cached"] = True
            return jsonify({"code": 0, "data": d})
    today = now_str()[:10]
    try:
        limit = int(_get_setting("fofa_daily_limit", "20") or 20)
    except Exception:
        limit = 20
    try:
        used = int(_get_setting("fofa_used_" + today, "0") or 0)
    except Exception:
        used = 0
    if used >= limit:
        return jsonify({"code": 1, "msg": "今日 FOFA 查询已达上限（%d 次），可在设置中调整" % limit}), 429
    try:
        data = osint.fofa_search(query, size)
    except Exception as e:
        return jsonify({"code": 1, "msg": str(e)}), 400
    m.set_settings({"fofa_used_" + today: str(used + 1)})
    m.cache_put("fofa", ck, data)
    d = dict(data); d["cached"] = False
    return jsonify({"code": 0, "data": d})


@app.route("/api/coverage", methods=["GET"])
def api_coverage():
    return jsonify({"code": 0, "data": m.coverage_stats()})


@app.route("/api/orgs", methods=["GET"])
def api_orgs():
    return jsonify({"code": 0, "data": m.orgs_stats()})


# ---------------- 操作审计 ----------------
_AUDIT_SKIP = {"/api/settings/test"}


def _audit_detail():
    try:
        if request.is_json:
            body = request.get_json(silent=True) or {}
            red = {}
            for k, v in (body.items() if isinstance(body, dict) else []):
                if any(x in str(k).lower() for x in ("password", "api_key", "token", "secret")):
                    red[k] = "***"
                else:
                    red[k] = v
            import json as _json
            return _json.dumps(red, ensure_ascii=False)[:1500]
        if request.files:
            return "文件：" + "、".join([f.filename or "" for f in request.files.values()])[:300]
    except Exception:
        pass
    return ""


@app.after_request
def _write_audit_log(resp):
    try:
        if request.method not in ("POST", "PUT", "DELETE", "PATCH"):
            return resp
        path = request.path
        if not path.startswith("/api/") or path in _AUDIT_SKIP:
            return resp
        conn = get_conn()
        conn.execute(
            "INSERT INTO audit_logs(user,method,path,status,detail,ip,created_at) VALUES(?,?,?,?,?,?,?)",
            (session.get("user", "") or "", request.method, path, resp.status_code,
             _audit_detail(), request.remote_addr or "", now_str()))
        conn.commit()
        conn.close()
    except Exception:
        pass
    return resp


def _mask_detail(text):
    """审计详情展示脱敏：手机号/邮箱/身份证/长密钥，保留可读性"""
    text = str(text or "")
    text = re.sub(r"(?<!\d)(1[3-9]\d)\d{4}(\d{4})(?!\d)",
                  lambda m: m.group(1) + "****" + m.group(2), text)
    text = re.sub(r"([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
                  lambda m: m.group(1) + "***" + m.group(2), text)
    text = re.sub(r"(?<!\d)(\d{6})\d{8}(\d{3}[0-9Xx])(?!\d)",
                  lambda m: m.group(1) + "********" + m.group(2), text)
    text = re.sub(r"[A-Za-z0-9_\-]{24,}",
                  lambda m: m.group(0)[:6] + "..." + m.group(0)[-4:], text)
    return text


@app.route("/api/audit/logs", methods=["GET"])
def api_audit_logs():
    try:
        page = max(1, int(request.args.get("page") or 1))
    except Exception:
        page = 1
    try:
        size = max(5, min(int(request.args.get("size") or 30), 200))
    except Exception:
        size = 30
    kw = (request.args.get("q") or "").strip()
    user = (request.args.get("user") or "").strip()
    where, args = " WHERE 1=1", []
    if user:
        where += " AND user=?"
        args.append(user)
    if kw:
        where += " AND (path LIKE ? OR detail LIKE ?)"
        args += ["%" + kw + "%", "%" + kw + "%"]
    conn = get_conn()
    total = conn.execute("SELECT COUNT(*) FROM audit_logs" + where, args).fetchone()[0]
    rows = conn.execute(
        "SELECT * FROM audit_logs" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
        args + [size, (page - 1) * size]).fetchall()
    conn.close()
    out = []
    for r in rows:
        d = dict(r)
        d["detail"] = _mask_detail(d.get("detail"))
        out.append(d)
    return jsonify({"code": 0, "data": {"list": out, "total": total,
                                        "page": page, "size": size}})


if __name__ == "__main__":
    print(f"[启动] AI安全检测系统 -> http://{HOST}:{PORT}")
    # threaded=True：扫描/检测在后台线程执行时，页面轮询与其它请求不会被阻塞
    app.run(host=HOST, port=PORT, debug=False, threaded=True)
