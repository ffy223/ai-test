# -*- coding: utf-8 -*-
"""
Flask 路由级集成冒烟测试（临时数据库，不访问真实 CyberStrike）。

覆盖：
  * 单应用扫描改为后台 detect_jobs 任务，不再同步阻塞请求；
  * CyberStrike 手动同步改为后台任务 + 状态轮询；
  * 设置页可保存 cs_local_target_ip。
"""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

# 测试环境：固定密钥/管理员密码，关闭 CSRF（单独测试），避免写入真实凭据文件
os.environ["SECRET_KEY"] = "test-secret-key-" + "x" * 40
os.environ["ADMIN_PASSWORD"] = "test-admin-pass-123"
os.environ["CSRF_DISABLED"] = "1"

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.abspath(os.path.join(HERE, "..", "server"))
if SERVER not in sys.path:
    sys.path.insert(0, SERVER)

# 必须在导入 app 之前把 database 指向临时库，避免污染真实数据
import database  # noqa: E402

_TMPDIR = tempfile.mkdtemp(prefix="cs-app-test-")
database.DB_PATH = os.path.join(_TMPDIR, "ai_security.db")

import app as app_module   # noqa: E402
import models as m         # noqa: E402


class ApiIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = app_module.app.test_client()
        with cls.client.session_transaction() as sess:
            sess["user"] = "admin"
            sess["epoch"] = app_module._sess_epoch()
        cls.app_row = m.create_app({
            "name": "冒烟测试应用",
            "url": "http://127.0.0.1:5999/",
            "org": "测试单位",
            "record_type": "大模型",
        })

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(_TMPDIR, ignore_errors=True)

    def test_single_scan_returns_background_job(self):
        ran = []

        def fake_run(*args, **kwargs):
            ran.append((args, kwargs))

        with mock.patch.object(app_module.cyberstrike_client, "test_connection",
                               return_value={"base_url": "https://cs", "total_vulns": 0}), \
                mock.patch.object(app_module, "_run_detect_job", side_effect=fake_run):
            resp = self.client.post("/api/apps/%d/cyberstrike-scan" % self.app_row["id"])
            data = resp.get_json()
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["code"], 0)
        job_id = data["data"]["job_id"]
        self.assertGreater(job_id, 0)
        job = m.get_detect_job(job_id)
        self.assertIsNotNone(job)
        self.assertEqual(str(job["app_ids"]), str(self.app_row["id"]))
        self.assertEqual(job["use_cyberstrike"], 1)
        self.assertEqual(len(ran), 1)

    def test_sync_runs_in_background_and_reports_status(self):
        def fake_sync(log_cb=None, **_kw):
            if log_cb:
                log_cb("模拟同步日志")
            return {"total": 1, "matched": 1, "imported": 0, "existing": 0,
                    "skipped": 0, "status_skipped": 0, "unmatched": 0,
                    "job_id": 0}

        with mock.patch.object(app_module.cyberstrike_client, "sync_vulnerabilities",
                               side_effect=fake_sync):
            resp = self.client.post("/api/cyberstrike/sync")
            self.assertEqual(resp.status_code, 200)
            status = None
            for _ in range(50):
                st = self.client.get("/api/cyberstrike/sync/status").get_json()["data"]
                if st.get("status") in ("done", "failed", "interrupted"):
                    status = st
                    break
                time.sleep(0.1)
        self.assertIsNotNone(status, "同步任务未在超时内结束")
        self.assertEqual(status["status"], "done")
        self.assertEqual(status["result"]["total"], 1)
        self.assertIn("模拟同步日志", status.get("logs") or [])

    def test_settings_save_local_target_ip(self):
        resp = self.client.put("/api/settings", json={"cs_local_target_ip": "192.168.98.9"})
        self.assertEqual(resp.status_code, 200)
        data = self.client.get("/api/settings").get_json()["data"]
        self.assertEqual(data.get("cs_local_target_ip"), "192.168.98.9")

    def test_settings_does_not_expose_sync_state(self):
        m.set_settings({"cs_sync_state": '{"status":"done","logs":["internal"]}'})
        data = self.client.get("/api/settings").get_json()["data"]
        self.assertNotIn("cs_sync_state", data)


class DetectJobBaselineTests(unittest.TestCase):
    """验证“扫描未完成不做已修复判定”的逻辑。"""

    APP = {"id": 1, "url": "http://127.0.0.1:5999/", "name": "x"}

    def _run(self, side_effect=None, return_value=None):
        with mock.patch.object(app_module.m, "get_app", return_value=self.APP), \
                mock.patch.object(app_module.m, "update_app"), \
                mock.patch.object(app_module.m, "mark_absent_as_fixed") as mark, \
                mock.patch.object(app_module.m, "update_detect_job") as upd, \
                mock.patch.object(app_module.m, "set_current_detect_job"), \
                mock.patch.object(app_module, "_quick_reachable", return_value=True), \
                mock.patch.object(app_module.cyberstrike_client, "run_website_scan",
                                  side_effect=side_effect, return_value=return_value):
            app_module._run_detect_job(991, [1], [], True, "", "", 1, None)
        return mark, upd

    def test_incomplete_scan_keeps_partial_count_and_skips_baseline(self):
        err = app_module.cyberstrike_client.ScanIncompleteError("Agent 超时", imported=2)
        mark, upd = self._run(side_effect=err)
        self.assertFalse(mark.called)
        done = [c for c in upd.call_args_list if c.kwargs.get("status") == "done"]
        self.assertTrue(done)
        self.assertEqual(done[-1].kwargs.get("vuln_count"), 2)

    def test_complete_scan_marks_absent_as_fixed(self):
        mark, upd = self._run(return_value=3)
        self.assertTrue(mark.called)
        done = [c for c in upd.call_args_list if c.kwargs.get("status") == "done"]
        self.assertTrue(done)
        self.assertEqual(done[-1].kwargs.get("vuln_count"), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
