# -*- coding: utf-8 -*-
"""
CyberStrikeAI 接入层离线测试（不需要启动 CyberStrike / 不访问真实数据库）。

覆盖：
  * Prompt 字段与 CS 漏洞记录工具必填项一致；
  * 目标地址改写只替换 hostname；
  * 证据/描述脱敏；
  * 分页按 total 拉全量且使用 conversation_id；
  * 扫描结果按会话拉取、状态过滤、质量过滤 touch、地址还原；
  * Agent 未 finalize / 超时：抛 ScanIncompleteError 并保留部分结果；
  * 数据库层：touch_vuln_seen 刷新 last_seen_at、keep_severity 不覆盖人工等级。
"""
import http.server
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.abspath(os.path.join(HERE, "..", "server"))
if SERVER not in sys.path:
    sys.path.insert(0, SERVER)

import cyberstrike_client as cs   # noqa: E402
import models as m                # noqa: E402
import asset_scanner              # noqa: E402
import database                   # noqa: E402

CFG = {"base_url": "https://127.0.0.1:8080", "username": "admin", "password": "pw"}


def _settings(mapping):
    def _get(key, default=None):
        return mapping.get(key, default)
    return _get


def _vuln(**kw):
    base = {
        "title": "示例漏洞",
        "description": "这是一个描述，说明触发点与可被利用的原因。" * 2,
        "severity": "high",
        "status": "open",
        "target": "https://example.com/x?id=1",
        "evidence": "curl -i https://example.com/x?id=1 -> 500",
        "reproduction_steps": "1. 访问 https://example.com/x?id=1\n2. 观察报错",
        "impact": "可读取数据库内容",
        "recommendation": "参数化查询",
    }
    base.update(kw)
    return base


class PromptAndTextTests(unittest.TestCase):
    def test_prompt_contains_all_required_tool_fields(self):
        prompt = cs._build_prompt("http://127.0.0.1:5000/", "demo", fast=True)
        for field in ("title", "description", "severity", "vulnerability_type",
                      "target", "reproduction_steps", "evidence", "impact",
                      "recommendation"):
            self.assertIn(field, prompt)

    def test_rewrite_target_only_replaces_hostname(self):
        with mock.patch.object(cs.m, "get_setting",
                               side_effect=_settings({"cs_local_target_ip": "192.168.98.1"})):
            self.assertEqual(cs._rewrite_target("http://127.0.0.1:5000/demo?a=localhost"),
                             "http://192.168.98.1:5000/demo?a=localhost")
            self.assertEqual(cs._rewrite_target("https://localhost:8443/x"),
                             "https://192.168.98.1:8443/x")
            # 普通域名里恰好包含 localhost 字样时不能被误改
            self.assertEqual(cs._rewrite_target("http://mylocalhost.com/a"),
                             "http://mylocalhost.com/a")

    def test_redact_text_masks_secrets(self):
        fake_pwd = "Super" + "Secret" + "123"
        fake_key = "sk-" + "x" * 20
        raw = ("login with password=" + fake_pwd + " and token " + fake_key
               + ", phone 13812345678")
        out = cs._redact_text(raw)
        self.assertNotIn(fake_pwd, out)
        self.assertNotIn(fake_key, out)
        self.assertNotIn("13812345678", out)

    def test_quality_filter(self):
        ok, why = cs._quality_ok(_vuln(severity="low", title="缺少 X-Frame-Options"))
        self.assertFalse(ok)
        self.assertIn("低价值", why)
        ok, _ = cs._quality_ok(_vuln(severity="high"))
        self.assertTrue(ok)

    def test_endpoint_and_loopback(self):
        self.assertEqual(cs._endpoint_of("http://a.com/x"), ("a.com", 80))
        self.assertEqual(cs._endpoint_of("https://a.com"), ("a.com", 443))
        self.assertTrue(cs._is_loopback_host("127.0.0.1"))
        self.assertFalse(cs._is_loopback_host("192.168.98.1"))

    def test_public_cs_private_target_guard(self):
        public = {"base_url": "https://124.71.82.38:8080"}
        private = {"base_url": "https://192.168.98.134:8080"}
        with mock.patch.object(cs.m, "get_setting",
                               side_effect=_settings({"cs_allow_private_target": "0"})):
            self.assertIn("公网", cs._public_cs_private_target_warning(
                public, "http://192.168.98.1:5000/"))
            self.assertEqual(cs._public_cs_private_target_warning(
                private, "http://192.168.98.1:5000/"), "")
            self.assertEqual(cs._public_cs_private_target_warning(
                public, "https://example.com/"), "")
        with mock.patch.object(cs.m, "get_setting",
                               side_effect=_settings({"cs_allow_private_target": "1"})):
            self.assertEqual(cs._public_cs_private_target_warning(
                public, "http://192.168.98.1:5000/"), "")


class FetchTests(unittest.TestCase):
    def test_fetch_vulns_uses_conversation_and_total(self):
        calls = []

        def fake(cfg, path, method="GET", data=None, timeout=None, log_cb=None):
            calls.append(path)
            qs = cs.urllib.parse.parse_qs(cs.urllib.parse.urlparse(path).query)
            offset = int(qs.get("offset", ["0"])[0])
            count = 100 if offset == 0 else 50
            page = [{"title": "v%d" % (offset + i)} for i in range(count)]
            return {"vulnerabilities": page, "total": 150}

        with mock.patch.object(cs, "_authed_json", side_effect=fake):
            vulns = cs._fetch_vulns(CFG, "conversation_id=conv-1", limit_total=1000)
        self.assertEqual(len(vulns), 150)
        self.assertEqual(len(calls), 2)
        self.assertIn("conversation_id=conv-1", calls[0])

    def test_token_cache_and_401_retry(self):
        cs._TOKEN_CACHE.clear()
        seen = []
        login_tokens = iter(["tok1", "tok2"])

        def fake_login(cfg, log_cb=None):
            return next(login_tokens)

        def fake_http(url, method="GET", data=None, token=None, timeout=None, ca_file=None):
            seen.append(token)
            if token == "tok1":
                raise RuntimeError("HTTP 401 unauthorized")
            return {"ok": 1}

        try:
            with mock.patch.object(cs, "login", side_effect=fake_login), \
                    mock.patch.object(cs, "_http_json", side_effect=fake_http):
                self.assertEqual(cs._authed_json(CFG, "/x"), {"ok": 1})
                self.assertEqual(cs._authed_json(CFG, "/x"), {"ok": 1})
        finally:
            cs._TOKEN_CACHE.clear()
        # 第一次 401 后重新登录；第二次直接命中缓存
        self.assertEqual(seen, ["tok1", "tok2", "tok2"])


class RunScanTests(unittest.TestCase):
    APP = {"id": 7, "url": "http://127.0.0.1:5000/demo", "name": "demo"}
    SETTINGS = {"cs_local_target_ip": "192.168.98.1", "cs_fast_mode": "1"}

    def _run(self, agent_resp=None, agent_error=None, vulns=None, expect_raise=False,
             extra_settings=None):
        calls = []
        created = []
        touched = []
        settings = dict(self.SETTINGS)
        settings.update(extra_settings or {})

        def router(cfg, path, method="GET", data=None, timeout=None, log_cb=None):
            calls.append((method, path, data))
            if path.startswith("/api/conversations"):
                return {"id": "conv-1"}
            if path.startswith("/api/eino-agent"):
                if agent_error:
                    raise agent_error
                return agent_resp
            if path.startswith("/api/vulnerabilities"):
                return {"vulnerabilities": vulns or [], "total": len(vulns or [])}
            raise AssertionError("unexpected path: " + path)

        def create_vuln(data):
            created.append(data)
            return (100 + len(created), True)

        def touch(*args, **kwargs):
            touched.append(args)
            return 1

        logs = []
        with mock.patch.object(cs, "_get_cfg", return_value=CFG), \
                mock.patch.object(cs, "_authed_json", side_effect=router), \
                mock.patch.object(cs.m, "get_setting", side_effect=_settings(settings)), \
                mock.patch.object(cs.m, "create_vuln_ex", side_effect=create_vuln), \
                mock.patch.object(cs.m, "touch_vuln_seen", side_effect=touch):
            if expect_raise:
                with self.assertRaises(cs.ScanIncompleteError):
                    cs.run_website_scan(self.APP, log_cb=logs.append)
            else:
                cs.run_website_scan(self.APP, log_cb=logs.append)
        return calls, created, touched, logs

    def test_scan_uses_conversation_status_filter_and_restores_target(self):
        vulns = [
            _vuln(title="SQL 注入", evidence="password=SuperSecret123",
                  target="http://192.168.98.1:5000/demo?id=1"),
            _vuln(title="已修复漏洞", status="fixed"),
            _vuln(title="缺少 X-Frame-Options", severity="low",
                  evidence="HTTP/1.1 200 missing X-Frame-Options header"),
        ]
        calls, created, touched, _logs = self._run(
            agent_resp={"response": "done", "conversationId": "conv-1",
                        "finalized": True, "finalizable": True, "status": "completed"},
            vulns=vulns)
        self.assertEqual(len(created), 1)
        data = created[0]
        self.assertIn("127.0.0.1", data["target"])
        self.assertNotIn("192.168.98.1", data["target"])
        self.assertNotIn("SuperSecret123", data["detail"])
        self.assertEqual(len(touched), 1)  # 低价值条目只 touch，不导入
        list_urls = [p for (_m, p, _d) in calls if p.startswith("/api/vulnerabilities")]
        self.assertTrue(list_urls)
        self.assertIn("conversation_id=conv-1", list_urls[0])

    def test_cleanup_conversation_when_enabled(self):
        calls, _created, _touched, _logs = self._run(
            agent_resp={"response": "done", "conversationId": "conv-1",
                        "finalized": True, "finalizable": True, "status": "completed"},
            vulns=[], extra_settings={"cs_cleanup_conversation": "1"})
        deletes = [(method, path) for (method, path, _data) in calls
                   if method == "DELETE" and path.startswith("/api/conversations/")]
        self.assertEqual(len(deletes), 1)

    def test_unfinalized_agent_raises_and_does_not_import(self):
        calls, created, _touched, _logs = self._run(
            agent_resp={"response": "任务尚未达到最终回复条件",
                        "conversationId": "conv-1",
                        "finalized": False, "finalizable": False,
                        "status": "blocked", "completionReason": "missing_evidence"},
            vulns=[], expect_raise=True)
        self.assertEqual(created, [])
        agent_call = [(method, path, data) for (method, path, data) in calls
                      if path.startswith("/api/eino-agent")]
        self.assertEqual(len(agent_call), 1)
        self.assertEqual(agent_call[0][2].get("conversationId"), "conv-1")

    def test_public_cs_blocks_local_target_before_agent(self):
        calls = []

        def router(*args, **kwargs):
            calls.append(args)
            return {}

        public_cfg = {"base_url": "https://124.71.82.38:8080",
                      "username": "admin", "password": "pw"}
        with mock.patch.object(cs, "_get_cfg", return_value=public_cfg), \
                mock.patch.object(cs, "_authed_json", side_effect=router), \
                mock.patch.object(cs.m, "get_setting", side_effect=_settings({})):
            with self.assertRaises(RuntimeError) as ctx:
                cs.run_website_scan({"id": 1, "url": "http://127.0.0.1:5000/demo",
                                     "name": "local"})
        self.assertIn("公网", str(ctx.exception))
        self.assertEqual(calls, [])

    def test_agent_error_body_raises(self):
        _calls, created, _touched, _logs = self._run(
            agent_resp={"error": "模型不可用"}, vulns=[], expect_raise=True)
        self.assertEqual(created, [])

    def test_timeout_imports_partial_results(self):
        vulns = [_vuln(title="RCE", target="http://192.168.98.1:5000/demo")]
        calls, created, _touched, _logs = self._run(
            agent_error=RuntimeError("请求超时/网络异常"),
            vulns=vulns, expect_raise=True)
        self.assertEqual(len(created), 1)
        self.assertIn("127.0.0.1", created[0]["target"])


class HttpEndToEndTests(unittest.TestCase):
    """真实 HTTP 往返（本地假 CyberStrike），验证登录/token 缓存/会话请求/结果拉取。"""

    class Handler(http.server.BaseHTTPRequestHandler):
        logins = 0
        paths = []
        auth_headers = []

        def log_message(self, *args):
            pass

        def _send(self, obj):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
            type(self).paths.append(self.path)
            type(self).auth_headers.append(self.headers.get("Authorization"))
            if self.path == "/api/auth/login":
                type(self).logins += 1
                self._send({"token": "tok-http", "user": {"username": "admin"}})
            elif self.path == "/api/conversations":
                self._send({"id": "conv-http"})
            elif self.path == "/api/eino-agent":
                if body.get("conversationId") != "conv-http":
                    self.send_error(400, "missing conversationId")
                    return
                self._send({"response": "done", "conversationId": "conv-http",
                            "finalized": True, "finalizable": True,
                            "status": "completed"})
            else:
                self.send_error(404)

        def do_GET(self):
            type(self).paths.append(self.path)
            type(self).auth_headers.append(self.headers.get("Authorization"))
            if self.path.startswith("/api/vulnerabilities"):
                if "conversation_id=conv-http" not in self.path:
                    self.send_error(400, "missing conversation filter")
                    return
                self._send({"total": 1, "vulnerabilities": [_vuln(
                    title="HTTP 端到端漏洞", severity="high",
                    target="https://example.com/a")]})
            else:
                self.send_error(404)

    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), cls.Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cs._TOKEN_CACHE.clear()

    def setUp(self):
        type(self).Handler.logins = 0
        type(self).Handler.paths = []
        type(self).Handler.auth_headers = []
        cs._TOKEN_CACHE.clear()

    def test_two_scans_share_token_and_use_conversation_filter(self):
        cfg = {"base_url": "http://127.0.0.1:%d" % self.port,
               "username": "admin", "password": "pw"}
        created = []

        def create_vuln(data):
            created.append(data)
            return (len(created), True)

        with mock.patch.object(cs, "_get_cfg", return_value=cfg), \
                mock.patch.object(cs.m, "get_setting", side_effect=_settings({})), \
                mock.patch.object(cs.m, "create_vuln_ex", side_effect=create_vuln):
            n1 = cs.run_website_scan({"id": 1, "url": "https://example.com/a", "name": "e2e"})
            n2 = cs.run_website_scan({"id": 1, "url": "https://example.com/a", "name": "e2e"})
        self.assertEqual((n1, n2), (1, 1))
        self.assertEqual(len(created), 2)
        # token 只登录一次（第二次命中进程内缓存）
        self.assertEqual(type(self).Handler.logins, 1)
        # 漏洞列表必须带 conversation_id 过滤
        vuln_reqs = [p for p in type(self).Handler.paths if p.startswith("/api/vulnerabilities")]
        self.assertEqual(len(vuln_reqs), 2)
        for p in vuln_reqs:
            self.assertIn("conversation_id=conv-http", p)
        # 除登录外的业务请求都带 Bearer token
        for path, header in zip(type(self).Handler.paths, type(self).Handler.auth_headers):
            if path != "/api/auth/login":
                self.assertEqual(header, "Bearer tok-http")


class SyncMappingTests(unittest.TestCase):
    """手动同步：镜像地址映射回本机应用、跳过对端本机地址、默认不为内网目标建站。"""

    class FakeCursor:
        def __init__(self, rows=None):
            self._rows = rows or []
            self.rowcount = 1

        def fetchall(self):
            return self._rows

        def fetchone(self):
            return self._rows[0] if self._rows else None

    class FakeConn:
        def __init__(self, apps):
            self.apps = apps

        def execute(self, sql, params=()):
            if "FROM apps" in sql:
                return SyncMappingTests.FakeCursor([dict(a) for a in self.apps])
            return SyncMappingTests.FakeCursor([])

        def commit(self):
            pass

        def close(self):
            pass

    def test_sync_maps_vm_mirror_and_avoids_phantom_apps(self):
        apps = [{"id": 1, "name": "demo", "url": "http://127.0.0.1:5000/",
                 "ip": "", "port": 0}]
        vulns = [
            _vuln(title="SQL 注入", target="http://192.168.98.1:5000/demo?id=1"),
            _vuln(title="对端本机漏洞", target="http://127.0.0.1:8080/x"),
            _vuln(title="内网漏洞", target="http://10.0.0.5/x"),
            _vuln(title="公网漏洞", target="http://public.example.com/x"),
        ]
        created = []
        created_apps = []

        def create_vuln(data):
            created.append(data)
            return (200 + len(created), True)

        settings = {
            "cs_local_target_ip": "192.168.98.1",
            "cs_sync_auto_create": "1",
            "cs_sync_auto_private": "0",
            "cs_sync_max_create": "50",
        }

        def create_app(data):
            created_apps.append(data)
            return {"id": 2, "name": data["name"], "url": data["url"]}

        remote_cfg = {"base_url": "https://192.168.98.134:8080",
                      "username": "admin", "password": "pw"}
        with mock.patch.object(cs, "_get_cfg", return_value=remote_cfg), \
                mock.patch.object(cs, "_fetch_vulns", return_value=vulns), \
                mock.patch.object(cs.m, "get_setting", side_effect=_settings(settings)), \
                mock.patch.object(cs.m, "get_conn", side_effect=lambda: self.FakeConn(apps)), \
                mock.patch.object(cs.m, "create_vuln_ex", side_effect=create_vuln), \
                mock.patch.object(cs.m, "touch_vuln_seen", return_value=1), \
                mock.patch.object(cs.m, "create_app", side_effect=create_app), \
                mock.patch.object(cs.m, "create_job", return_value=0), \
                mock.patch.object(cs.m, "update_job"), \
                mock.patch.object(cs.m, "province_of_icp", return_value=""), \
                mock.patch.object(asset_scanner, "_http_get",
                                  return_value={"title": "公网站点", "body": ""}), \
                mock.patch.object(asset_scanner, "_extract_registration",
                                  return_value=("某单位", "粤ICP备00000000号")):
            result = cs.sync_vulnerabilities()
        self.assertEqual(result["imported"], 2)
        self.assertEqual(result["created_apps"], 1)
        self.assertEqual(len(created), 2)
        mirror = [d for d in created if "127.0.0.1:5000" in d["target"]]
        self.assertEqual(len(mirror), 1)
        self.assertNotIn("192.168.98.1", mirror[0]["target"])
        # 只为公网目标自动建站；对端本机地址/内网目标都不能创建幽灵应用
        self.assertEqual(len(created_apps), 1)
        self.assertIn("public.example.com", created_apps[0]["url"])


class DatabaseBaselineTests(unittest.TestCase):
    """用临时数据库验证基线/等级相关 SQL（不读取任何真实数据）。"""

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="cs-test-")
        cls.tmp_db = os.path.join(cls.tmpdir, "ai_security.db")
        cls._old_db = database.DB_PATH
        database.DB_PATH = cls.tmp_db
        database.init_db()
        cls.app_id = m.create_app({
            "name": "单元测试应用", "url": "http://127.0.0.1:5000/",
            "record_type": "大模型",
        })["id"]
        cls.title = "TEST_TOUCH_%d" % os.getpid()
        conn = m.get_conn()
        conn.execute(
            "INSERT INTO vulnerabilities(app_id,source_type,title,description,severity,target,"
            "detail,detected_at,confirm_status,test_question,first_seen_at,last_seen_at,state) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (cls.app_id, "cyberstrike", cls.title, "old", "低", "http://127.0.0.1:5000/x",
             "", "2026-01-01 00:00:00", "pending", "", "2026-01-01 00:00:00",
             "2026-01-01 00:00:00", "open"))
        conn.commit()
        conn.close()

    @classmethod
    def tearDownClass(cls):
        database.DB_PATH = cls._old_db
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def test_touch_vuln_seen_refreshes_last_seen(self):
        conn = m.get_conn()
        conn.execute("UPDATE vulnerabilities SET last_seen_at='2000-01-01 00:00:00' "
                     "WHERE app_id=? AND title=?", (self.app_id, self.title))
        conn.commit()
        conn.close()
        n = m.touch_vuln_seen(self.app_id, "cyberstrike", self.title)
        self.assertGreaterEqual(n, 1)
        conn = m.get_conn()
        new_ts = conn.execute(
            "SELECT last_seen_at FROM vulnerabilities WHERE app_id=? AND title=?",
            (self.app_id, self.title)).fetchone()["last_seen_at"]
        conn.close()
        self.assertNotEqual(new_ts, "2000-01-01 00:00:00")

    def test_create_vuln_keep_severity(self):
        vid, is_new = m.create_vuln_ex({
            "app_id": self.app_id, "source_type": "cyberstrike", "title": self.title,
            "description": "new", "severity": "高", "target": "http://127.0.0.1:5000/x",
            "keep_severity": True,
        })
        self.assertFalse(is_new)
        conn = m.get_conn()
        sev = conn.execute("SELECT severity FROM vulnerabilities WHERE id=?",
                           (vid,)).fetchone()["severity"]
        conn.close()
        self.assertEqual(sev, "低")


if __name__ == "__main__":
    unittest.main(verbosity=2)
