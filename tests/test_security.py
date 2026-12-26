"""安全与可靠性回归测试。

运行：python -m unittest discover -s tests -v
测试会启动隔离的本地子进程和临时 SQLite 数据库，不会访问公网。
"""
import concurrent.futures
import gzip
import http.client
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / "tests" / "_runtime"
RUNTIME.mkdir(exist_ok=True)
ADMIN_PASS = "Review-Admin-Pass-2026!"
API_KEY = "ak-review-default-0123456789abcdef"
SECRET_KEY = "a" * 64
PASS_SECRET = "b" * 64
ADMIN_AUD = "captcha-system-admin"
PASS_AUD = "captcha-system-pass"


def totp_code(secret, at=None):
    sys.path.insert(0, str(ROOT))
    from captcha_app.totp import totp_code as code
    return code(secret, at)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Server:
    def __init__(self, testcase, **overrides):
        self.testcase = testcase
        self.port = free_port()
        self.db = RUNTIME / f"server-{self.port}.db"
        self.log_path = RUNTIME / f"server-{self.port}.log"
        for suffix in ("", "-wal", "-shm"):
            path = Path(str(self.db) + suffix)
            if path.exists():
                path.unlink()
        env = os.environ.copy()
        for key in ("PASS_TOKEN_SECRET", "REDIS_URL", "DATABASE_URL", "TRUSTED_PROXIES"):
            env.pop(key, None)
        env.update({
            "HOST": "127.0.0.1",
            "PORT": str(self.port),
            "ENV": "production",
            "SECRET_KEY": SECRET_KEY,
            "PASS_TOKEN_SECRET": PASS_SECRET,
            "ADMIN_USER": "admin",
            "ADMIN_PASS": ADMIN_PASS,
            "DEFAULT_API_KEY": API_KEY,
            "DB_PATH": str(self.db),
            "LOGIN_CAPTCHA": "0",
            "REQUEST_TIMEOUT": "3",
            "MAX_CONCURRENT_PER_IP": "64",
        })
        for key, value in overrides.items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = str(value)
        self.log = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [sys.executable, "app.py"],
            cwd=ROOT,
            env=env,
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 12
        while time.time() < deadline:
            if self.proc.poll() is not None:
                log = self.log_path.read_text(encoding="utf-8", errors="replace")
                raise RuntimeError(f"server exited {self.proc.returncode}: {log}")
            try:
                status, _, _ = self.req("GET", "/api/v1/health")
                if status == 200:
                    testcase.addCleanup(self.stop)
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.05)
        self.stop()
        raise RuntimeError("server start timeout")

    def req(self, method, path, body=None, headers=None, raw_body=None):
        h = {"Connection": "close"}
        if headers:
            h.update(headers)
        if raw_body is not None:
            payload = raw_body if isinstance(raw_body, bytes) else raw_body.encode("utf-8")
            h.setdefault("Content-Type", "application/json")
        elif body is not None:
            payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
            h.setdefault("Content-Type", "application/json")
        else:
            payload = None
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=8)
        try:
            conn.request(method, path, body=payload, headers=h)
            resp = conn.getresponse()
            data = resp.read()
            text = data.decode("utf-8", errors="replace")
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = text
            response_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, parsed, response_headers
        finally:
            conn.close()

    def stop(self):
        if getattr(self, "_stopped", False):
            return
        self._stopped = True
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        self.log.close()
        for suffix in ("", "-wal", "-shm"):
            path = Path(str(self.db) + suffix)
            if path.exists():
                path.unlink()
        if self.log_path.exists():
            self.log_path.unlink()

    def login(self, username="admin", password=ADMIN_PASS, headers=None):
        return self.req(
            "POST", "/api/v1/admin/login",
            {"username": username, "password": password}, headers,
        )

    def demo_key(self):
        status, html, _ = self.req("GET", "/")
        self.testcase.assertEqual(status, 200)
        match = re.search(r'const DEMO_API_KEY = "([^"]+)"', html)
        self.testcase.assertIsNotNone(match)
        return match.group(1)


class SecurityRegressionTests(unittest.TestCase):
    def test_config_rejects_placeholders_missing_and_reused_secret(self):
        base = os.environ.copy()
        base["PYTHONIOENCODING"] = "utf-8"
        base.update({
            "ENV": "production",
            "ADMIN_USER": "admin",
            "ADMIN_PASS": ADMIN_PASS,
            "DEFAULT_API_KEY": API_KEY,
        })
        cmd = [
            sys.executable, "-c",
            "from captcha_app import config; config.validate_config(); print('CONFIG_OK')",
        ]
        bad_cases = [
            {
                "SECRET_KEY": "change-me-please-openssl-rand-hex-32",
                "ADMIN_PASS": "change-me-please-strong-password",
                "DEFAULT_API_KEY": "change-me-please-api-key",
                "PASS_TOKEN_SECRET": "change-me-please-openssl-rand-hex-32",
            },
            {"SECRET_KEY": SECRET_KEY, "PASS_TOKEN_SECRET": None},
            {"SECRET_KEY": SECRET_KEY, "PASS_TOKEN_SECRET": SECRET_KEY},
        ]
        for case in bad_cases:
            env = base.copy()
            for key, value in case.items():
                if value is None:
                    env.pop(key, None)
                else:
                    env[key] = value
            result = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, encoding="utf-8", errors="replace")
            self.assertNotEqual(result.returncode, 0, (case, result.stdout, result.stderr))
            self.assertIn("FATAL", result.stderr)
        env = base.copy()
        env.update({"SECRET_KEY": SECRET_KEY, "PASS_TOKEN_SECRET": PASS_SECRET})
        result = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, encoding="utf-8", errors="replace")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("CONFIG_OK", result.stdout)

    def test_pre_token_cannot_authenticate_and_is_single_use(self):
        server = Server(self)
        status, body, _ = server.login()
        self.assertEqual(status, 200)
        admin_jwt = body["token"]
        status, setup, _ = server.req(
            "POST", "/api/v1/admin/2fa/setup", {},
            {"Authorization": "Bearer " + admin_jwt},
        )
        self.assertEqual(status, 200)
        secret = setup["data"]["secret"]
        status, confirm, _ = server.req(
            "POST", "/api/v1/admin/2fa/confirm",
            {"secret": secret, "code": totp_code(secret)},
            {"Authorization": "Bearer " + admin_jwt},
        )
        self.assertTrue(confirm["ok"])
        self.assertEqual(status, 200)
        self.assertTrue(confirm.get("token"), "binding 2FA should keep the current session usable")
        status, _, _ = server.req(
            "GET", "/api/v1/admin/users", headers={"Authorization": "Bearer " + admin_jwt}
        )
        self.assertEqual(status, 401, "pre-binding session must be revoked")
        status, _, _ = server.req(
            "GET", "/api/v1/admin/users", headers={"Authorization": "Bearer " + confirm["token"]}
        )
        self.assertEqual(status, 200, "rotated session returned by binding must work")
        status, body, _ = server.login()
        self.assertTrue(body["need_2fa"])
        pre = body["pre_token"]
        status, _, _ = server.req(
            "GET", "/api/v1/admin/users", headers={"Authorization": "Bearer " + pre}
        )
        self.assertEqual(status, 401)

        status, _, _ = server.req(
            "GET", "/api/v1/stats", headers={"Authorization": "Bearer " + pre}
        )
        self.assertEqual(status, 401)
        status, body, _ = server.req(
            "POST", "/api/v1/admin/login/2fa",
            {"pre_token": pre, "code": totp_code(secret)},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["role"], "admin")
        status, stats, _ = server.req(
            "GET", "/api/v1/stats", headers={"Authorization": "Bearer " + body["token"]}
        )
        self.assertEqual(status, 200)
        self.assertTrue(stats["ok"])
        status, _, _ = server.req(
            "POST", "/api/v1/admin/login/2fa",
            {"pre_token": pre, "code": totp_code(secret)},
        )
        self.assertEqual(status, 401)

    def test_admin_2fa_bind_panel_survives_stats_poll(self):
        admin = (ROOT / "templates" / "admin.html").read_text(encoding="utf-8")
        self.assertIn("const binding = !!twofaSetup;", admin)
        self.assertIn('style.display = binding ? "block" : "none"', admin)
        self.assertIn('style.display = enabled && !binding ? "block" : "none"', admin)
        self.assertIn("function adoptRefreshedToken(json)", admin)
        self.assertIn("adoptRefreshedToken(json);", admin)
        self.assertNotIn('alert("二次验证已启用，请重新登录")', admin)
        self.assertNotIn('alert("二次验证已关闭，请重新登录")', admin)

    def test_connection_test_token_is_not_business_pass(self):
        import jwt
        server = Server(self)
        demo = server.demo_key()
        status, body, _ = server.req(
            "POST", "/api/v1/captcha/test", {}, {"X-API-Key": demo}
        )
        self.assertEqual(status, 200)
        token = body["data"]["pass_token"]
        claims = jwt.decode(
            token, PASS_SECRET, algorithms=["HS256"], audience=PASS_AUD
        )
        self.assertEqual(claims["purpose"], "connection_test")
        self.assertEqual(claims["captcha"], "test_only")
        self.assertEqual(claims["type"], "test")
        status, validated, _ = server.req(
            "POST", "/api/v1/captcha/validate", {"pass_token": token},
            {"X-API-Key": demo},
        )
        self.assertEqual(status, 200)
        self.assertFalse(validated["ok"])

    def test_pass_token_never_authenticates_even_with_fallback_secret(self):
        server = Server(self, ENV="development", PASS_TOKEN_SECRET=None)
        demo = server.demo_key()
        status, body, _ = server.req(
            "POST", "/api/v1/captcha/test", {}, {"X-API-Key": demo}
        )
        self.assertEqual(status, 200)
        token = body["data"]["pass_token"]
        auth = {"Authorization": "Bearer " + token}
        for method, path, payload in (
            ("GET", "/api/v1/stats", None),
            ("GET", "/api/v1/admin/keys", None),
            ("POST", "/api/v1/admin/2fa/setup", {}),
            ("POST", "/api/v1/admin/keys", {"name": "evil"}),
        ):
            status, _, _ = server.req(method, path, payload, auth)
            self.assertEqual(status, 401, (method, path))

    def test_nan_and_missing_track_are_rejected(self):
        server = Server(self)
        status, generated, _ = server.req(
            "POST", "/api/v1/captcha/click/generate", {}, {"X-API-Key": API_KEY}
        )
        self.assertEqual(status, 200)
        count = generated["data"]["count"]
        raw = json.dumps({
            "token": generated["data"]["token"],
            "points": [{"x": float("nan"), "y": float("nan")} for _ in range(count)],
            "timings": [float("nan")] * count,
        }, allow_nan=True)
        status, body, _ = server.req(
            "POST", "/api/v1/captcha/click/verify", raw_body=raw,
            headers={"X-API-Key": API_KEY, "Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertFalse(body["ok"])
        status, generated, _ = server.req(
            "POST", "/api/v1/captcha/slider/generate", {}, {"X-API-Key": API_KEY}
        )
        self.assertEqual(status, 200)
        token = generated["data"]["token"]
        conn = sqlite3.connect(server.db)
        correct = conn.execute("SELECT secret FROM captcha_tokens WHERE id=?", (token,)).fetchone()[0]
        conn.close()
        status, body, _ = server.req(
            "POST", "/api/v1/captcha/slider/verify",
            {"token": token, "offset_x": float(correct), "duration_ms": 1000},
            {"X-API-Key": API_KEY},
        )
        self.assertEqual(status, 200)
        self.assertFalse(body["ok"])
        self.assertNotIn("pass_token", body)

    def test_captcha_token_is_atomically_single_attempt(self):
        server = Server(self, MAX_CONCURRENT="64", MAX_CONCURRENT_PER_IP="64")
        status, generated, _ = server.req(
            "POST", "/api/v1/captcha/text/generate", {}, {"X-API-Key": API_KEY}
        )
        self.assertEqual(status, 200)
        token = generated["data"]["token"]

        def attempt(_):
            return server.req(
                "POST", "/api/v1/captcha/text/verify",
                {"token": token, "code": "0000"}, {"X-API-Key": API_KEY},
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(attempt, range(20)))
        compared = [body for status, body, _ in results if status == 200 and body.get("msg") == "验证码错误"]
        consumed = [body for status, body, _ in results if status == 400 and body.get("msg") == "验证码已使用"]
        self.assertEqual(len(compared), 1, results)
        self.assertEqual(len(consumed), 19, results)

    def test_legitimate_click_and_slider_answers_still_pass(self):
        server = Server(self)
        status, generated, _ = server.req(
            "POST", "/api/v1/captcha/click/generate", {}, {"X-API-Key": API_KEY}
        )
        self.assertEqual(status, 200)
        token = generated["data"]["token"]
        conn = sqlite3.connect(server.db)
        targets = json.loads(
            conn.execute("SELECT secret FROM captcha_tokens WHERE id=?", (token,)).fetchone()[0]
        )
        conn.close()
        points = [{"x": target["x"], "y": target["y"]} for target in targets]
        timings = [0, 300, 700] if len(points) == 3 else [i * 300 for i in range(len(points))]
        status, body, _ = server.req(
            "POST", "/api/v1/captcha/click/verify",
            {"token": token, "points": points, "timings": timings},
            {"X-API-Key": API_KEY},
        )
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"], body)
        self.assertTrue(body.get("pass_token"))

        status, generated, _ = server.req(
            "POST", "/api/v1/captcha/slider/generate", {}, {"X-API-Key": API_KEY}
        )
        self.assertEqual(status, 200)
        token = generated["data"]["token"]
        conn = sqlite3.connect(server.db)
        offset = float(
            conn.execute("SELECT secret FROM captcha_tokens WHERE id=?", (token,)).fetchone()[0]
        )
        conn.close()
        track = [
            {"x": offset * 0.0, "t": 0},
            {"x": offset * 0.25, "t": 150},
            {"x": offset * 0.5, "t": 400},
            {"x": offset * 0.75, "t": 650},
            {"x": offset, "t": 900},
        ]
        status, body, _ = server.req(
            "POST", "/api/v1/captcha/slider/verify",
            {"token": token, "offset_x": offset, "duration_ms": 1000, "track": track},
            {"X-API-Key": API_KEY},
        )
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"], body)
        self.assertTrue(body.get("pass_token"))

    def test_user_revocation_disable_delete_and_password_change(self):
        server = Server(self)
        status, body, _ = server.login()
        admin = {"Authorization": "Bearer " + body["token"]}
        status, _, _ = server.req(
            "POST", "/api/v1/admin/users",
            {"username": "alice", "password": "Alice-Pass-2026!"}, admin
        )
        self.assertEqual(status, 200)
        status, body, _ = server.login("alice", "Alice-Pass-2026!")
        self.assertEqual(status, 200)
        alice = {"Authorization": "Bearer " + body["token"]}
        status, created, _ = server.req(
            "POST", "/api/v1/admin/keys", {"name": "alice-key"}, alice
        )
        self.assertEqual(status, 200)
        alice_key = created["data"]["key"]
        status, tested, _ = server.req(
            "POST", "/api/v1/captcha/test", {}, {"X-API-Key": alice_key}
        )
        self.assertEqual(status, 200)
        self.assertTrue(tested["ok"])

        status, _, _ = server.req(
            "PUT", "/api/v1/admin/users/alice", {"enabled": False}, admin
        )
        self.assertEqual(status, 200)
        status, _, _ = server.req("GET", "/api/v1/stats", headers=alice)
        self.assertEqual(status, 401)
        status, _, _ = server.req(
            "POST", "/api/v1/captcha/test", {}, {"X-API-Key": alice_key}
        )
        self.assertEqual(status, 401)
        status, _, _ = server.req(
            "DELETE", "/api/v1/admin/users/alice", headers=admin
        )
        self.assertEqual(status, 200)
        status, _, _ = server.req(
            "POST", "/api/v1/admin/keys", {"name": "resurrected"}, alice
        )
        self.assertEqual(status, 401)

        server.req(
            "POST", "/api/v1/admin/users",
            {"username": "bob", "password": "Bob-Old-Pass-2026!"}, admin
        )
        status, body, _ = server.login("bob", "Bob-Old-Pass-2026!")
        self.assertEqual(status, 200)
        bob = {"Authorization": "Bearer " + body["token"]}
        status, _, _ = server.req(
            "PUT", "/api/v1/admin/users/bob",
            {"password": "Bob-New-Pass-2026!"}, admin
        )
        self.assertEqual(status, 200)
        status, _, _ = server.req("GET", "/api/v1/stats", headers=bob)
        self.assertEqual(status, 401)
        status, _, _ = server.login("bob", "Bob-Old-Pass-2026!")
        self.assertEqual(status, 401)
        status, _, _ = server.login("bob", "Bob-New-Pass-2026!")
        self.assertEqual(status, 200)

    def test_logout_revokes_jwt_and_clears_cookie(self):
        server = Server(self)
        status, body, _ = server.login()
        token = body["token"]
        status, body, headers = server.req(
            "POST", "/api/v1/admin/logout", {},
            {"Authorization": "Bearer " + token},
        )
        self.assertEqual(status, 200)
        cookie = headers.get("set-cookie", "")
        self.assertIn("admin_token=", cookie)
        self.assertIn("Max-Age=0", cookie)
        status, _, _ = server.req(
            "GET", "/api/v1/stats", headers={"Authorization": "Bearer " + token}
        )
        self.assertEqual(status, 401)
        status, _, _ = server.req(
            "GET", "/api/v1/stats", headers={"Cookie": "admin_token=" + token}
        )
        self.assertEqual(status, 401)

    def test_legacy_schema_migrates_before_creating_dependent_index(self):
        db_path = RUNTIME / f"legacy-{free_port()}.db"
        for suffix in ("", "-wal", "-shm"):
            path = Path(str(db_path) + suffix)
            if path.exists():
                path.unlink()
        conn = sqlite3.connect(db_path)
        conn.execute(
            "CREATE TABLE captcha_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, token_id TEXT, "
            "type TEXT, success INTEGER, detail TEXT, ip TEXT, user_agent TEXT, created_at REAL NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, "
            "password_hash TEXT NOT NULL, group_id INTEGER, enabled INTEGER DEFAULT 1, created_at REAL NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE captcha_passes (jti TEXT PRIMARY KEY, created_at REAL NOT NULL)"
        )
        conn.commit()
        conn.close()
        env = os.environ.copy()
        env.update({
            "DB_PATH": str(db_path), "ENV": "development",
            "SECRET_KEY": SECRET_KEY, "PASS_TOKEN_SECRET": PASS_SECRET,
            "ADMIN_PASS": ADMIN_PASS, "DEFAULT_API_KEY": API_KEY,
            "PYTHONIOENCODING": "utf-8",
        })
        code = "from captcha_app.db import init_db; init_db(); init_db(); print('MIGRATED')"
        result = subprocess.run(
            [sys.executable, "-c", code], cwd=ROOT, env=env,
            capture_output=True, encoding="utf-8", errors="replace",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("MIGRATED", result.stdout)
        conn = sqlite3.connect(db_path)
        log_cols = {row[1] for row in conn.execute("PRAGMA table_info(captcha_logs)")}
        user_cols = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
        pass_cols = {row[1] for row in conn.execute("PRAGMA table_info(captcha_passes)")}
        revoked = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='revoked_tokens'"
        ).fetchone()
        conn.close()
        for suffix in ("", "-wal", "-shm"):
            path = Path(str(db_path) + suffix)
            if path.exists():
                path.unlink()
        self.assertIn("api_key", log_cols)
        self.assertIn("token_version", user_cols)
        self.assertIn("expires_at", pass_cols)
        self.assertIsNotNone(revoked)

    def test_api_key_quota_is_atomic_under_concurrency(self):
        server = Server(self, MAX_CONCURRENT="64", MAX_CONCURRENT_PER_IP="64")
        status, body, _ = server.login()
        admin = {"Authorization": "Bearer " + body["token"]}
        status, group, _ = server.req(
            "POST", "/api/v1/admin/groups",
            {"name": "quota-one", "key_quota": 1}, admin
        )
        self.assertEqual(status, 200)
        status, _, _ = server.req(
            "POST", "/api/v1/admin/users",
            {"username": "charlie", "password": "Charlie-Pass-2026!", "group_id": str(group["data"]["id"])},
            admin,
        )
        self.assertEqual(status, 200)
        status, body, _ = server.login("charlie", "Charlie-Pass-2026!")
        charlie = {"Authorization": "Bearer " + body["token"]}

        def create(i):
            return server.req(
                "POST", "/api/v1/admin/keys", {"name": f"key-{i}"}, charlie
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(create, range(12)))
        self.assertEqual(sum(1 for status, _, _ in results if status == 200), 1, results)
        self.assertEqual(sum(1 for status, _, _ in results if status == 403), 11, results)
        status, keys, _ = server.req("GET", "/api/v1/admin/keys", headers=admin)
        self.assertEqual(status, 200)
        self.assertEqual(sum(1 for key in keys["data"] if key["owner"] == "charlie"), 1)

    def test_xff_uses_rightmost_untrusted_address(self):
        server = Server(
            self, TRUSTED_PROXIES="127.0.0.1,10.0.0.1", LOGIN_CAPTCHA="0"
        )
        actual = "198.51.100.7"
        chain = f"203.0.113.10, {actual}, 10.0.0.1, 127.0.0.1"
        for _ in range(5):
            status, _, _ = server.login(password="wrong-password", headers={"X-Forwarded-For": chain})
            self.assertEqual(status, 401)
        status, _, _ = server.login(password="wrong-password", headers={"X-Forwarded-For": chain})
        self.assertEqual(status, 429)
        changed_left = f"203.0.113.99, {actual}, 10.0.0.1, 127.0.0.1"
        status, _, _ = server.login(password="wrong-password", headers={"X-Forwarded-For": changed_left})
        self.assertEqual(status, 429)
        other_actual = "203.0.113.99, 198.51.100.8, 10.0.0.1, 127.0.0.1"
        status, _, _ = server.login(password="wrong-password", headers={"X-Forwarded-For": other_actual})
        self.assertEqual(status, 401)

    def test_oversized_body_closes_connection_without_processing_embedded_request(self):
        server = Server(self)
        raw = (
            "POST /api/v1/admin/login HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Content-Length: 70000\r\n"
            "\r\n"
            "GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        ).encode()
        sock = socket.create_connection(("127.0.0.1", server.port), timeout=5)
        try:
            sock.sendall(raw)
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            sock.close()
        response = b"".join(chunks)
        self.assertEqual(response.count(b"HTTP/1.1 "), 1, response)
        self.assertTrue(response.startswith(b"HTTP/1.1 413"), response)
        self.assertIn(b"Connection: close", response)
        self.assertNotIn(b"\"storage\"", response)

    def test_absolute_header_timeout_and_per_ip_connection_limit(self):
        server = Server(
            self, MAX_CONCURRENT="2", MAX_CONCURRENT_PER_IP="1", REQUEST_TIMEOUT="1"
        )
        slow = socket.create_connection(("127.0.0.1", server.port), timeout=4)
        slow.sendall(
            b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
        )
        time.sleep(0.15)
        try:
            with self.assertRaises((OSError, http.client.HTTPException)):
                server.req("GET", "/api/v1/health")
        finally:
            # 继续滴流请求头；总时限而不是单次读取空闲时限必须终止该连接。
            for i in range(6):
                time.sleep(0.25)
                try:
                    slow.sendall(f"X-Drip-{i}: 1\r\n".encode())
                except OSError:
                    break
            slow.close()
        deadline = time.time() + 4
        last_error = None
        while time.time() < deadline:
            try:
                status, _, _ = server.req("GET", "/api/v1/health")
                if status == 200:
                    break
            except (OSError, http.client.HTTPException) as exc:
                last_error = exc
            time.sleep(0.1)
        else:
            self.fail(f"server did not recover after slow connection timeout: {last_error}")

    def test_username_validation_and_no_untrusted_inline_js(self):
        server = Server(self)
        status, body, _ = server.login()
        admin = {"Authorization": "Bearer " + body["token"]}
        status, _, _ = server.req(
            "PUT", "/api/v1/admin/settings", {"registration_enabled": True}, admin
        )
        self.assertEqual(status, 200)
        payload = "x');alert(1);//"
        status, body, _ = server.req(
            "POST", "/api/v1/register", {"username": payload, "password": "Attacker-Pass-2026!"}
        )
        self.assertEqual(status, 400)
        self.assertIn("用户名", body["msg"])
        status, body, _ = server.req(
            "POST", "/api/v1/admin/users",
            {"username": payload, "password": "Attacker-Pass-2026!"}, admin
        )
        self.assertEqual(status, 400)
        template = (ROOT / "templates" / "admin.html").read_text(encoding="utf-8")
        self.assertIn('onclick="deleteUser(${i})"', template)
        self.assertIn('onclick="resetUser2fa(${i})"', template)
        self.assertNotIn("deleteUser('${escAttr", template)
        self.assertNotIn("resetUser2fa('${escAttr", template)

    def test_wordpress_plugin_security_contract_and_zip(self):
        plugin = ROOT / "wordpress" / "captcha-guard"
        verify = (plugin / "includes" / "class-captcha-guard-verify.php").read_text(encoding="utf-8")
        guard = (plugin / "includes" / "class-captcha-guard.php").read_text(encoding="utf-8")
        frontend = (plugin / "includes" / "class-captcha-guard-frontend.php").read_text(encoding="utf-8")
        settings = (plugin / "includes" / "class-captcha-guard-settings.php").read_text(encoding="utf-8")
        js = (plugin / "assets" / "captcha-guard.js").read_text(encoding="utf-8")
        self.assertIn("PASS_PURPOSE", verify)
        self.assertIn("is_business_payload", verify)
        self.assertIn("INSERT IGNORE", verify)
        self.assertIn("decode_payload", verify)
        self.assertNotIn("get_transient", verify)
        self.assertNotIn("set_transient", verify)
        self.assertIn("is_connection_payload", guard)
        self.assertIn("xmlrpc_methods", guard)
        self.assertIn("wp.newComment", guard)
        self.assertNotIn("bypass_when_unavailable", frontend + settings + js)
        self.assertNotIn("bypassWhenUnavailable", frontend + js)
        zip_path = ROOT / "wordpress" / "captcha-guard-1.1.0.zip"
        self.assertTrue(zip_path.exists(), "updated plugin package must be built")
        with zipfile.ZipFile(zip_path) as zf:
            names = {name for name in zf.namelist() if not name.endswith("/")}
            expected = {
                "captcha-guard/" + str(path.relative_to(plugin)).replace("\\", "/")
                for path in plugin.rglob("*") if path.is_file()
            }
            self.assertEqual(names, expected)
            for rel in expected:
                # Git 在 Windows/Linux 的工作区换行可能分别为 CRLF/LF；文本按 LF 统一后比较。
                archive_text = zf.read(rel).replace(b"\r\n", b"\n")
                source_text = (plugin / rel.removeprefix("captcha-guard/")).read_bytes().replace(b"\r\n", b"\n")
                self.assertEqual(archive_text, source_text, rel)

    def test_homepage_cache_headers_revalidation_and_optimized_markup(self):
        server = Server(self)
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=8)
        conn.request("GET", "/", headers={"Accept-Encoding": "gzip", "Connection": "close"})
        response = conn.getresponse()
        body = response.read()
        etag = response.getheader("ETag")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Content-Encoding"), "gzip")
        self.assertEqual(response.getheader("Vary"), "Accept-Encoding")
        self.assertEqual(response.getheader("Cache-Control"), "no-cache")
        self.assertIsNotNone(etag)
        html = gzip.decompress(body).decode("utf-8")
        self.assertLess(len(body), len(html.encode("utf-8")) // 3)
        self.assertIn('name="description"', html)
        self.assertIn('id="textDemoTitle"', html)
        self.assertIn('onclick="copyDeploy(this)"', html)
        self.assertIn("PASS_TOKEN_SECRET", html)
        self.assertLess(html.index('localStorage.getItem("captcha-theme")'), html.index("<style>"))
        self.assertIn("REDUCED_MOTION", html)
        conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=8)
        conn.request("GET", "/", headers={
            "Accept-Encoding": "gzip",
            "Connection": "close",
            "If-None-Match": etag,
        })
        response = conn.getresponse()
        revalidated = response.read()
        self.assertEqual(response.status, 304)
        self.assertEqual(revalidated, b"")
        self.assertEqual(response.getheader("ETag"), etag)
        self.assertEqual(response.getheader("Vary"), "Accept-Encoding")
        conn.close()

    def test_pillow_imagemath_stays_unused_while_13_0_0_is_vulnerable(self):
        """GHSA-rr9w-vmjp-9cg9 / CVE-2026-137940 has no patched release yet.

        captcha_system only draws generated captchas and performs basic image
        filtering. If ImageMath integer division/modulo is ever introduced,
        this guard forces a Pillow upgrade and a fresh review first.
        """
        requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        match = re.search(r"^Pillow==(\d+)\.(\d+)\.(\d+)$", requirements, re.M)
        self.assertIsNotNone(match)
        version = tuple(int(part) for part in match.groups())
        if version <= (13, 0, 0):
            sources = [ROOT / "app.py"] + sorted((ROOT / "captcha_app").glob("*.py"))
            for path in sources:
                source = path.read_text(encoding="utf-8")
                self.assertNotIn("imagemath", source.lower(), f"Pillow ImageMath use requires review: {path}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
