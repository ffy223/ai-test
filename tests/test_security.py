# -*- coding: utf-8 -*-
"""个人版安全加固回归测试：口令哈希、设置脱敏/白名单、CSRF、限速、SSRF、备份加密。"""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["SECRET_KEY"] = "test-secret-key-" + "x" * 40
os.environ["ADMIN_PASSWORD"] = "test-admin-pass-123"
os.environ["CSRF_DISABLED"] = "1"
os.environ["BACKUP_KEY"] = "ab" * 32
os.environ["COOKIE_SECURE"] = "0"

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.abspath(os.path.join(HERE, "..", "server"))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
if SERVER not in sys.path:
    sys.path.insert(0, SERVER)

import database  # noqa: E402

if "app" not in sys.modules:
    _BOOT_TMP = tempfile.mkdtemp(prefix="sec-boot-")
    database.DB_PATH = os.path.join(_BOOT_TMP, "ai_security.db")

import app as app_module  # noqa: E402
import models as m  # noqa: E402
import url_safety  # noqa: E402
import backup_crypto  # noqa: E402

TEST_PWD = "test-admin-pass-123"


class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="sec-test-")
        cls._old_db = database.DB_PATH
        database.DB_PATH = os.path.join(cls.tmpdir, "ai_security.db")
        database.init_db()
        app_module._ensure_admin_password_hash()

    @classmethod
    def tearDownClass(cls):
        database.DB_PATH = cls._old_db
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def setUp(self):
        app_module._LOGIN_FAILS.clear()
        self.client = app_module.app.test_client()
        with self.client.session_transaction() as sess:
            sess["user"] = "admin"
            sess["epoch"] = app_module._sess_epoch()
            sess["csrf"] = "csrf-test-token"

    def tearDown(self):
        app_module.CSRF_ENABLED = os.environ.get("CSRF_DISABLED", "0") != "1"
        app_module._LOGIN_FAILS.clear()

    def test_secret_key_is_not_hardcoded_default(self):
        self.assertNotEqual(app_module.app.secret_key, "wendun-ai-sec-2024")
        self.assertGreaterEqual(len(app_module.app.secret_key), 32)

    def test_admin_password_is_hashed(self):
        app_module._ensure_admin_password_hash()
        self.assertTrue((m.get_setting("admin_password_hash", "") or "").strip())
        self.assertEqual((m.get_setting("admin_password", "") or ""), "")
        self.assertTrue(app_module._check_admin_password(TEST_PWD))
        self.assertFalse(app_module._check_admin_password("wrong-password"))

    def test_legacy_plaintext_password_migration(self):
        from werkzeug.security import generate_password_hash
        orig_env = os.environ.pop("ADMIN_PASSWORD", None)
        try:
            m.set_settings({"admin_password_hash": "", "admin_password": "legacy-pass-123"})
            app_module._ensure_admin_password_hash()
            self.assertTrue((m.get_setting("admin_password_hash", "") or "").strip())
            self.assertEqual((m.get_setting("admin_password", "") or ""), "")
            self.assertTrue(app_module._check_admin_password("legacy-pass-123"))
        finally:
            if orig_env is not None:
                os.environ["ADMIN_PASSWORD"] = orig_env
            m.set_settings({"admin_password_hash": generate_password_hash(TEST_PWD)})

    def test_settings_does_not_expose_admin_credentials(self):
        data = self.client.get("/api/settings").get_json()["data"]
        for key in ("admin_password", "admin_password_hash", "session_epoch"):
            self.assertNotIn(key, data)

    def test_profile_password_change_requires_current_password_and_length(self):
        try:
            r = self.client.put("/api/profile", json={"password": "newpass123"})
            self.assertEqual(r.status_code, 400)
            r = self.client.put("/api/profile", json={"password": "newpass123",
                                                      "current_password": "wrong"})
            self.assertEqual(r.status_code, 400)
            r = self.client.put("/api/profile", json={"password": "short",
                                                      "current_password": TEST_PWD})
            self.assertEqual(r.status_code, 400)
            r = self.client.put("/api/profile", json={"password": "newpass123",
                                                      "current_password": TEST_PWD})
            self.assertEqual(r.status_code, 200)
            self.assertTrue(app_module._check_admin_password("newpass123"))
        finally:
            from werkzeug.security import generate_password_hash
            m.set_settings({"admin_password_hash": generate_password_hash(TEST_PWD)})

    def test_login_with_correct_password(self):
        client = app_module.app.test_client()
        r = client.post("/login", json={"username": "admin", "password": TEST_PWD})
        self.assertEqual(r.status_code, 200)
        with client.session_transaction() as sess:
            self.assertEqual(sess.get("user"), "admin")
            self.assertTrue(sess.get("epoch"))

    def test_login_rate_limit(self):
        client = app_module.app.test_client()
        for _ in range(5):
            r = client.post("/login", json={"username": "admin", "password": "wrong"})
            self.assertEqual(r.status_code, 401)
        r = client.post("/login", json={"username": "admin", "password": "wrong"})
        self.assertEqual(r.status_code, 429)

    def test_csrf_protects_state_changing_api(self):
        app_module.CSRF_ENABLED = True
        r = self.client.put("/api/profile", json={})
        self.assertEqual(r.status_code, 403)
        r = self.client.put("/api/profile", json={},
                            headers={"X-CSRF-Token": "csrf-test-token"})
        self.assertEqual(r.status_code, 200)

    def test_security_headers_and_cookie_flags(self):
        r = self.client.get("/api/profile")
        self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r.headers.get("X-Frame-Options"), "SAMEORIGIN")
        self.assertIn("default-src 'self'", r.headers.get("Content-Security-Policy") or "")
        self.assertIsNone(r.headers.get("Strict-Transport-Security"))
        self.assertEqual(app_module.app.config.get("SESSION_COOKIE_HTTPONLY"), True)
        self.assertEqual(app_module.app.config.get("SESSION_COOKIE_SAMESITE"), "Strict")

    def test_settings_key_whitelist(self):
        r = self.client.put("/api/settings", json={
            "retention_days": "30", "evil_key": "should-not-save",
        })
        self.assertEqual(r.status_code, 200)
        self.assertEqual(m.get_setting("retention_days", ""), "30")
        self.assertEqual(m.get_setting("evil_key", ""), "")

    def test_maintenance_info_exposes_backup_encrypt(self):
        data = self.client.get("/api/maintenance/info").get_json()["data"]
        self.assertIn("backup_encrypt", data)

    def test_url_safety_blocks_metadata_and_link_local(self):
        self.assertTrue(url_safety.blocked_url("http://169.254.169.254/latest/meta-data/"))
        self.assertTrue(url_safety.blocked_url("http://metadata.google.internal/"))
        self.assertTrue(url_safety.blocked_url("http://[fe80::1]/"))
        self.assertFalse(url_safety.blocked_url("http://127.0.0.1:5000/"))
        self.assertFalse(url_safety.blocked_url("http://10.0.0.5/"))

    def test_backup_crypto_roundtrip(self):
        tmp = tempfile.mkdtemp(prefix="bak-test-")
        try:
            src = os.path.join(tmp, "plain.db")
            enc = src + ".enc"
            out = os.path.join(tmp, "restored.db")
            payload = b"SQLite format 3\x00" + b"secret-backup-content" * 100
            with open(src, "wb") as f:
                f.write(payload)
            backup_crypto.encrypt_file(src, enc)
            with open(enc, "rb") as f:
                self.assertNotIn(b"secret-backup-content", f.read())
            backup_crypto.decrypt_file(enc, out)
            with open(out, "rb") as f:
                self.assertEqual(f.read(), payload)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_backup_db_encrypts_and_removes_plaintext(self):
        import config
        tmp = tempfile.mkdtemp(prefix="bak-db-test-")
        try:
            m.set_settings({"backup_encrypt": "1"})
            with mock.patch.object(config, "BASE_DIR", tmp):
                path = m.backup_db(keep=2)
            self.assertTrue(path.endswith(".db.enc"))
            self.assertFalse(os.path.exists(path[:-4]))
            out = os.path.join(tmp, "restored.db")
            backup_crypto.decrypt_file(path, out)
            self.assertGreater(os.path.getsize(out), 0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_count_vulns_aggregate(self):
        data = m.count_vulns({})
        self.assertEqual(set(data.keys()), {"total", "confirmed", "units", "apps"})

    def _read(self, *parts):
        with open(os.path.join(*parts), encoding="utf-8") as fh:
            return fh.read()

    def test_requirements_and_deploy_include_runtime_deps(self):
        req = self._read(SERVER, "requirements.txt")
        for dep in ("PyMuPDF", "dnspython", "matplotlib", "python-docx", "cryptography"):
            self.assertIn(dep, req)
        deploy = self._read(ROOT, "deploy", "deploy.sh")
        self.assertIn("-r requirements.txt", deploy)

    def test_templates_escape_stored_fields(self):
        prompts = self._read(ROOT, "templates", "prompts.html")
        self.assertIn("${esc(p.content)}", prompts)
        self.assertNotIn("<small>${p.content}</small>", prompts)
        settings = self._read(ROOT, "templates", "settings.html")
        self.assertIn("function auditEsc", settings)
        self.assertIn("auditEsc(r.path)", settings)


if __name__ == "__main__":
    unittest.main(verbosity=2)
