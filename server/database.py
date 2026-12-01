# -*- coding: utf-8 -*-
"""
SQLite 数据库连接与初始化
"""
import os
import sqlite3
from datetime import datetime
from config import DB_PATH, BASE_DIR


def get_conn():
    """获取数据库连接，开启外键、行工厂与写锁等待（并发写时避免立即报 database is locked）"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def init_db():
    """首次启动时建表并插入种子数据（若为空）"""
    conn = get_conn()
    cur = conn.cursor()
    # WAL：读写并发更友好（Web 请求与后台扫描同时访问时不易锁库）
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
    except Exception:
        pass
    schema_path = os.path.join(BASE_DIR, "db_init.sql")
    with open(schema_path, "r", encoding="utf-8") as f:
        full_sql = f.read()

    # 先建表（CREATE TABLE IF NOT EXISTS 是幂等的），插入种子数据前检查是否已有数据
    # 把 full_sql 按语句拆分，只执行 CREATE TABLE 和 settings 的 INSERT OR IGNORE
    # 种子数据（apps/sensitive_prompts/ai_vuln_library 的 INSERT）只在表为空时执行
    try:
        has_data = cur.execute("SELECT COUNT(*) FROM apps").fetchone()[0] > 0
    except Exception:
        has_data = False
    if has_data:
        # 已有数据：只执行建表语句，避免每次启动重复插入种子数据
        for stmt in full_sql.split(";"):
            st = stmt.strip()
            if st.upper().startswith("CREATE"):
                try:
                    cur.execute(st)
                except Exception:
                    pass
    else:
        cur.executescript(full_sql)

    # AI 资产探查表（自动发现的待确认资产）
    cur.execute("""
        CREATE TABLE IF NOT EXISTS ai_assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT DEFAULT '',
            url TEXT DEFAULT '',
            org TEXT DEFAULT '',
            district TEXT DEFAULT '',
            record_no TEXT DEFAULT '',
            ai_name TEXT DEFAULT '',
            title TEXT DEFAULT '',
            status TEXT DEFAULT 'pending',
            confirmed INTEGER DEFAULT 0,
            moved_app_id INTEGER DEFAULT 0,
            first_seen TIMESTAMP,
            last_seen TIMESTAMP
        )
    """)
    # 增量加district/ip/port/fingerprint字段
    for _col, _ddl in [
        ("district", "ALTER TABLE ai_assets ADD COLUMN district TEXT DEFAULT ''"),
        ("ip", "ALTER TABLE ai_assets ADD COLUMN ip TEXT DEFAULT ''"),
        ("port", "ALTER TABLE ai_assets ADD COLUMN port INTEGER DEFAULT 0"),
        ("fingerprint", "ALTER TABLE ai_assets ADD COLUMN fingerprint TEXT DEFAULT ''"),
        ("score", "ALTER TABLE ai_assets ADD COLUMN score INTEGER DEFAULT 0"),
        ("source", "ALTER TABLE ai_assets ADD COLUMN source TEXT DEFAULT ''"),
        ("job_id", "ALTER TABLE ai_assets ADD COLUMN job_id INTEGER DEFAULT 0"),
    ]:
        try:
            cur.execute(_ddl)
        except Exception:
            pass

    # 批量测绘任务（一次输入一批公司/域名 → 资产测绘 → 可选自动入库与漏洞扫描）
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scan_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT DEFAULT '',
            targets TEXT DEFAULT '',
            status TEXT DEFAULT 'pending',   -- pending/running/done/failed/stopped
            asset_count INTEGER DEFAULT 0,
            app_count INTEGER DEFAULT 0,
            vuln_count INTEGER DEFAULT 0,
            scanned_count INTEGER DEFAULT 0,
            log TEXT DEFAULT '',
            error TEXT DEFAULT '',
            created_at TEXT,
            finished_at TEXT
        )
    """)
    # 异步检测任务（批量常规检测 + 可选 CyberStrike），服务端后台执行，关闭页面不中断
    cur.execute("""
        CREATE TABLE IF NOT EXISTS detect_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT DEFAULT '',
            app_ids TEXT DEFAULT '',
            types TEXT DEFAULT '',
            use_cyberstrike INTEGER DEFAULT 0,
            username TEXT DEFAULT '',
            password TEXT DEFAULT '',
            status TEXT DEFAULT 'pending',   -- pending/running/done/failed/stopped
            total INTEGER DEFAULT 0,
            done INTEGER DEFAULT 0,
            vuln_count INTEGER DEFAULT 0,
            log TEXT DEFAULT '',
            error TEXT DEFAULT '',
            created_at TEXT,
            finished_at TEXT
        )
    """)
    for _col, _ddl in [
        ("job_id", "ALTER TABLE vulnerabilities ADD COLUMN job_id INTEGER DEFAULT 0"),
        ("job_id", "ALTER TABLE apps ADD COLUMN job_id INTEGER DEFAULT 0"),
        ("detect_job_id", "ALTER TABLE vulnerabilities ADD COLUMN detect_job_id INTEGER DEFAULT 0"),
        ("archived", "ALTER TABLE scan_jobs ADD COLUMN archived INTEGER DEFAULT 0"),
        # 漏洞基线：首次/最近发现、状态（open/fixed/reopened）、修复与重开时间
        ("first_seen_at", "ALTER TABLE vulnerabilities ADD COLUMN first_seen_at TEXT DEFAULT ''"),
        ("last_seen_at", "ALTER TABLE vulnerabilities ADD COLUMN last_seen_at TEXT DEFAULT ''"),
        ("state", "ALTER TABLE vulnerabilities ADD COLUMN state TEXT DEFAULT 'open'"),
        ("fixed_at", "ALTER TABLE vulnerabilities ADD COLUMN fixed_at TEXT DEFAULT ''"),
        ("reopened_at", "ALTER TABLE vulnerabilities ADD COLUMN reopened_at TEXT DEFAULT ''"),
        ("last_detected_at", "ALTER TABLE apps ADD COLUMN last_detected_at TEXT DEFAULT ''"),
        # 名录字段：大模型备案名 / 应用类型 / 是否备案 / 额外链接
        ("model_name", "ALTER TABLE apps ADD COLUMN model_name TEXT DEFAULT ''"),
        ("app_type", "ALTER TABLE apps ADD COLUMN app_type TEXT DEFAULT ''"),
        ("filed", "ALTER TABLE apps ADD COLUMN filed INTEGER DEFAULT 0"),
        ("extra_urls", "ALTER TABLE apps ADD COLUMN extra_urls TEXT DEFAULT ''"),
        ("app_type_raw", "ALTER TABLE apps ADD COLUMN app_type_raw TEXT DEFAULT ''"),
        ("roster_new", "ALTER TABLE apps ADD COLUMN roster_new INTEGER DEFAULT 0"),
        # 台账探测字段：IP/端口、服务类型、页面或接口特征、接口/路径清单
        ("ip", "ALTER TABLE apps ADD COLUMN ip TEXT DEFAULT ''"),
        ("port", "ALTER TABLE apps ADD COLUMN port INTEGER DEFAULT 0"),
        ("service_type", "ALTER TABLE apps ADD COLUMN service_type TEXT DEFAULT ''"),
        ("fingerprint", "ALTER TABLE apps ADD COLUMN fingerprint TEXT DEFAULT ''"),
        ("api_paths", "ALTER TABLE apps ADD COLUMN api_paths TEXT DEFAULT ''"),
    ]:
        try:
            cur.execute(_ddl)
        except Exception:
            pass

    # 备案名录库（算法/大模型备案记录，供关键词检索）
    cur.execute("""
        CREATE TABLE IF NOT EXISTS filing_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            seq TEXT DEFAULT '',
            algo_name TEXT DEFAULT '',
            role TEXT DEFAULT '',
            org TEXT DEFAULT '',
            product TEXT DEFAULT '',
            purpose TEXT DEFAULT '',
            record_no TEXT DEFAULT '',
            source TEXT DEFAULT '',
            province TEXT DEFAULT '',
            created_at TEXT,
            UNIQUE(org, product, record_no, algo_name)
        )
    """)
    for _ddl in [
        "ALTER TABLE filing_records ADD COLUMN province TEXT DEFAULT ''",
        "CREATE INDEX IF NOT EXISTS idx_filing_org ON filing_records(org)",
        "CREATE INDEX IF NOT EXISTS idx_filing_product ON filing_records(product)",
        "CREATE INDEX IF NOT EXISTS idx_filing_province ON filing_records(province)",
        "CREATE INDEX IF NOT EXISTS idx_filing_source ON filing_records(source)",
        "CREATE INDEX IF NOT EXISTS idx_apps_job ON apps(job_id)",
        "CREATE INDEX IF NOT EXISTS idx_apps_url ON apps(url)",
        "CREATE INDEX IF NOT EXISTS idx_assets_url ON ai_assets(url)",
    ]:
        try:
            cur.execute(_ddl)
        except Exception:
            pass

    # 名录增强任务（持久化，服务重启不丢进度）
    cur.execute("""
        CREATE TABLE IF NOT EXISTS enrich_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            status TEXT DEFAULT 'running',
            total INTEGER DEFAULT 0,
            done INTEGER DEFAULT 0,
            rows TEXT DEFAULT '[]',
            error TEXT DEFAULT '',
            created_at TEXT
        )
    """)
    try:
        cur.execute("UPDATE enrich_jobs SET status='failed', error='服务重启中断' WHERE status='running'")
        cur.execute("DELETE FROM enrich_jobs WHERE created_at < datetime('now','-7 day')")
    except Exception:
        pass

    # 资产变更历史（P0：详情页展示）
    cur.execute("""
        CREATE TABLE IF NOT EXISTS asset_changes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            app_id INTEGER,
            field TEXT DEFAULT '',
            old_value TEXT DEFAULT '',
            new_value TEXT DEFAULT '',
            source TEXT DEFAULT '',
            changed_at TEXT
        )
    """)
    try:
        cur.execute("CREATE INDEX IF NOT EXISTS idx_change_app ON asset_changes(app_id)")
    except Exception:
        pass

    # 操作审计日志（P1）
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user TEXT DEFAULT '',
            method TEXT DEFAULT '',
            path TEXT DEFAULT '',
            status INTEGER DEFAULT 0,
            detail TEXT DEFAULT '',
            ip TEXT DEFAULT '',
            created_at TEXT
        )
    """)
    try:
        cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_logs(created_at)")
        cur.execute("DELETE FROM audit_logs WHERE created_at < datetime('now','-180 day')")
    except Exception:
        pass

    # OSINT 查询结果缓存（避免重复消耗外部接口配额）
    cur.execute("""
        CREATE TABLE IF NOT EXISTS osint_cache (
            kind TEXT NOT NULL,
            q TEXT NOT NULL,
            payload TEXT DEFAULT '',
            created_at TEXT,
            PRIMARY KEY(kind, q)
        )
    """)
    # 常用查询索引（数据量大时避免全表扫描）
    for _ddl in [
        "CREATE INDEX IF NOT EXISTS idx_vuln_app ON vulnerabilities(app_id)",
        "CREATE INDEX IF NOT EXISTS idx_vuln_detected ON vulnerabilities(detected_at)",
        "CREATE INDEX IF NOT EXISTS idx_vuln_job ON vulnerabilities(job_id)",
        "CREATE INDEX IF NOT EXISTS idx_vuln_state ON vulnerabilities(state)",
        "CREATE INDEX IF NOT EXISTS idx_apps_org ON apps(org)",
        "CREATE INDEX IF NOT EXISTS idx_apps_last_detected ON apps(last_detected_at)",
        "CREATE INDEX IF NOT EXISTS idx_assets_job ON ai_assets(job_id)",
        "CREATE INDEX IF NOT EXISTS idx_prompts_category ON sensitive_prompts(category)",
    ]:
        try:
            cur.execute(_ddl)
        except Exception:
            pass

    # 历史应用回填最近检测时间（取其漏洞最大发现时间）
    cur.execute("UPDATE apps SET last_detected_at=COALESCE(NULLIF(last_detected_at,''), "
                "(SELECT MAX(detected_at) FROM vulnerabilities WHERE vulnerabilities.app_id=apps.id)) "
                "WHERE COALESCE(last_detected_at,'')=''")

    # 城市随机探测：已探测过的 IP 记录（保证同一 IP 不再重复探测）
    cur.execute("""
        CREATE TABLE IF NOT EXISTS city_scan_ips (
            ip TEXT PRIMARY KEY,
            city TEXT DEFAULT '',
            scanned_at TIMESTAMP,
            hit INTEGER DEFAULT 0
        )
    """)

    # 增量字段
    for col, ddl in [
        ("confirm_status", "ALTER TABLE vulnerabilities ADD COLUMN confirm_status TEXT DEFAULT 'pending'"),
        ("confirm_note", "ALTER TABLE vulnerabilities ADD COLUMN confirm_note TEXT DEFAULT ''"),
        ("report_path", "ALTER TABLE vulnerabilities ADD COLUMN report_path TEXT DEFAULT ''"),
        ("advice", "ALTER TABLE vulnerabilities ADD COLUMN advice TEXT DEFAULT ''"),
        ("record_type", "ALTER TABLE apps ADD COLUMN record_type TEXT DEFAULT '大模型'"),
        ("status", "ALTER TABLE apps ADD COLUMN status TEXT DEFAULT 'online'"),
        ("test_question", "ALTER TABLE vulnerabilities ADD COLUMN test_question TEXT DEFAULT ''"),
        ("test_result", "ALTER TABLE vulnerabilities ADD COLUMN test_result TEXT DEFAULT ''"),
        ("test_username", "ALTER TABLE apps ADD COLUMN test_username TEXT DEFAULT ''"),
        ("test_password", "ALTER TABLE apps ADD COLUMN test_password TEXT DEFAULT ''"),
        # 漏洞生命周期：责任人 / 整改期限 / 处置说明 / 确认人与时间 / 复测记录
        ("assignee", "ALTER TABLE vulnerabilities ADD COLUMN assignee TEXT DEFAULT ''"),
        ("due_date", "ALTER TABLE vulnerabilities ADD COLUMN due_date TEXT DEFAULT ''"),
        ("fix_note", "ALTER TABLE vulnerabilities ADD COLUMN fix_note TEXT DEFAULT ''"),
        ("confirmed_by", "ALTER TABLE vulnerabilities ADD COLUMN confirmed_by TEXT DEFAULT ''"),
        ("confirmed_at", "ALTER TABLE vulnerabilities ADD COLUMN confirmed_at TEXT DEFAULT ''"),
        ("retest_note", "ALTER TABLE vulnerabilities ADD COLUMN retest_note TEXT DEFAULT ''"),
    ]:
        try:
            cur.execute(ddl)
        except Exception:
            pass

    cur.execute("UPDATE vulnerabilities SET first_seen_at=COALESCE(NULLIF(first_seen_at,''), detected_at), "
                "last_seen_at=COALESCE(NULLIF(last_seen_at,''), detected_at) WHERE first_seen_at='' OR last_seen_at=''")
    cur.execute("UPDATE vulnerabilities SET advice=CASE severity "
                "WHEN '高' THEN '立即修复：阻断攻击路径，限制访问并升级权限控制' "
                "WHEN '中' THEN '计划修复：一周内完成补丁与配置加固' "
                "ELSE '常规加固：纳入安全基线持续监控' END WHERE advice='' OR advice IS NULL")

    # 注意：不再在启动时做任何删除/去重，避免误删业务数据
    conn.commit()
    conn.close()
    try:
        os.chmod(DB_PATH, 0o600)
    except Exception:
        pass
    print("[DB] 数据库初始化完成 ->", DB_PATH)


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
