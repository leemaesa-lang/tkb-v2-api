"""Isolated unit tests for the TKB v2 consumer, merchant, and dashboard APIs.

Run from the repository root with:
    python3 -m unittest discover -s tests -v

These tests use only the standard library and mocks. They do not bind sockets,
connect to MariaDB, modify data, or read the server's real .env files.
"""

import base64
import builtins
from contextlib import ExitStack
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import sys
import time
import types
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
TEST_SECRET = "unit-test-only-secret-not-for-deployment"
TEST_ENV = (
    "DB_HOST=127.0.0.1\n"
    "DB_PORT=3306\n"
    "DB_USER=unit_test\n"
    "DB_PASS=unit_test_only\n"
    "DB_NAME=unit_test\n"
    "APP_PORT=5102\n"
)


def _load_module(name, relative_path, *, env_path=None):
    """Execute a service module without opening its real env or serving sockets."""
    source_path = ROOT / relative_path
    source = source_path.read_text(encoding="utf-8")
    module = types.ModuleType(name)
    module.__file__ = str(source_path)
    module.__package__ = ""

    real_open = builtins.open

    def isolated_open(file, *args, **kwargs):
        if env_path is not None and os.fspath(file) == env_path:
            return io.StringIO(TEST_ENV)
        return real_open(file, *args, **kwargs)

    fake_mysql = types.ModuleType("mysql")
    fake_connector = types.ModuleType("mysql.connector")
    fake_mysql.connector = fake_connector
    with ExitStack() as stack:
        stack.enter_context(patch("builtins.open", side_effect=isolated_open))
        stack.enter_context(patch.dict(sys.modules, {"mysql": fake_mysql, "mysql.connector": fake_connector}))
        stack.enter_context(patch("http.server.HTTPServer", return_value=Mock()))
        stack.enter_context(patch("http.server.ThreadingHTTPServer", return_value=Mock()))
        exec(compile(source, str(source_path), "exec"), module.__dict__)
    return module


def _jwt(claims, secret=TEST_SECRET):
    """Make a test-only HS256 token for exercising the consumer actor()."""
    def segment(value):
        raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    header = segment({"alg": "HS256", "typ": "JWT"})
    payload = segment(claims)
    message = (header + "." + payload).encode("ascii")
    signature = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).digest()
    return header + "." + payload + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")


def _password_hash(password, salt=b"isolated-test-salt"):
    iterations = 210000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def _decode_jwt_segment(segment):
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))


def _handler(handler_class, path, headers=None, body=b""):
    """Create a request handler instance without a socket or HTTP server."""
    handler = handler_class.__new__(handler_class)
    handler.path = path
    handler.headers = dict(headers or {})
    handler.client_address = ("127.0.0.1", 12345)
    handler.rfile = io.BytesIO(body)
    handler.wfile = io.BytesIO()
    handler.responses = []
    handler.send_json = Mock(side_effect=lambda status, payload: handler.responses.append((status, payload)))
    handler._send = Mock(side_effect=lambda status, payload: handler.responses.append((status, payload)))
    return handler


class ConsumerApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _load_module("consumer_unit_under_test", "consumer/server.py")

    def test_database_uses_db_pass_from_consumer_env(self):
        expected = object()
        env = {
            "DB_HOST": "db-unit-host",
            "DB_PORT": "3307",
            "DB_USER": "unit-user",
            "DB_PASS": "unit-only-password",
            "DB_NAME": "unit-db",
        }
        with patch.dict(os.environ, env, clear=True):
            with patch.object(self.api.mysql.connector, "connect", return_value=expected, create=True) as connect:
                result = self.api.db()

        self.assertIs(result, expected)
        connect.assert_called_once_with(
            host="db-unit-host",
            port=3307,
            user="unit-user",
            password="unit-only-password",
            database="unit-db",
            autocommit=False,
        )

    def test_login_issues_short_lived_jwt_accepted_by_actor(self):
        password = "unit-test-password"
        registry = json.dumps({
            "unit-login": {
                "consumer_ref": "consumer-unit-1",
                "password_hash": _password_hash(password),
            }
        })
        body = json.dumps({"login_id": "unit-login", "password": password}).encode("utf-8")
        handler = _handler(
            self.api.Handler,
            "/api/v1/auth/login",
            {"Content-Length": str(len(body)), "X-Forwarded-Proto": "https"},
            body,
        )
        with patch.dict(os.environ, {"CONSUMER_AUTH_USERS_JSON": registry, "CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db") as db:
                handler.do_POST()
                response = handler.responses[0][1]
                self.assertEqual(self.api.actor(_handler(self.api.Handler, "/", {"Authorization": "Bearer " + response["access_token"]})), "consumer-unit-1")
        handler.send_json.assert_called_once()
        self.assertEqual(handler.responses[0][0], 200)
        self.assertEqual(response["token_type"], "Bearer")
        self.assertEqual(response["expires_in"], 900)
        claims = _decode_jwt_segment(response["access_token"].split(".")[1])
        self.assertEqual(claims["role"], "consumer")
        self.assertEqual(claims["consumer_ref"], "consumer-unit-1")
        self.assertEqual(claims["exp"] - claims["iat"], 900)
        self.assertTrue(claims["jti"])
        db.assert_not_called()

    def test_login_rejects_wrong_password_with_generic_401(self):
        registry = json.dumps({
            "unit-login": {
                "consumer_ref": "consumer-unit-1",
                "password_hash": _password_hash("correct-password"),
            }
        })
        body = json.dumps({"login_id": "unit-login", "password": "wrong-password"}).encode("utf-8")
        handler = _handler(
            self.api.Handler,
            "/api/v1/auth/login",
            {"Content-Length": str(len(body)), "X-Forwarded-Proto": "https"},
            body,
        )
        with patch.dict(os.environ, {"CONSUMER_AUTH_USERS_JSON": registry, "CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            handler.do_POST()
        handler.send_json.assert_called_once_with(401, {"error": "unauthorized"})

    def test_login_requires_local_https_proxy(self):
        body = json.dumps({"login_id": "unit-login", "password": "x"}).encode("utf-8")
        handler = _handler(self.api.Handler, "/api/v1/auth/login", {"Content-Length": str(len(body))}, body)
        handler.client_address = ("192.0.2.10", 40000)
        with patch.object(self.api, "db") as db:
            handler.do_POST()
        handler.send_json.assert_called_once_with(403, {"error": "secure_transport_required"})
        db.assert_not_called()

    def test_login_returns_503_when_auth_configuration_is_missing(self):
        body = json.dumps({"login_id": "unit-login", "password": "password"}).encode("utf-8")
        handler = _handler(
            self.api.Handler,
            "/api/v1/auth/login",
            {"Content-Length": str(len(body)), "X-Forwarded-Proto": "https"},
            body,
        )
        with patch.dict(os.environ, {"CONSUMER_AUTH_USERS_JSON": "", "CONSUMER_JWT_SECRET": "", "JWT_SECRET": ""}, clear=False):
            handler.do_POST()
        handler.send_json.assert_called_once_with(503, {"error": "auth_unavailable"})

    def test_login_rejects_malformed_request(self):
        handler = _handler(
            self.api.Handler,
            "/api/v1/auth/login",
            {"Content-Length": "2", "X-Forwarded-Proto": "https"},
            b"{}",
        )
        handler.do_POST()
        handler.send_json.assert_called_once_with(400, {"error": "invalid_request"})

    def test_health_is_public_and_does_not_open_database(self):
        handler = _handler(self.api.Handler, "/health")
        with patch.object(self.api, "db") as db:
            handler.do_GET()
        handler.send_json.assert_called_once_with(200, {"ok": True})
        db.assert_not_called()

    def test_coupon_list_rejects_missing_bearer_token(self):
        handler = _handler(self.api.Handler, "/api/v1/coupons")
        with patch.object(self.api, "db") as db:
            handler.do_GET()
        handler.send_json.assert_called_once_with(401, {"error": "unauthorized"})
        db.assert_not_called()

    def test_coupon_list_returns_published_rows_for_valid_test_token(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        handler = _handler(self.api.Handler, "/api/v1/coupons", {"Authorization": "Bearer " + token})
        cursor = Mock()
        rows = [{"id": 7, "title": "unit coupon", "status": "published", "created_at": "2026-12-30"}]
        cursor.fetchall.return_value = rows
        connection = Mock()
        connection.cursor.return_value = cursor

        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_GET()

        handler.send_json.assert_called_once_with(200, {"coupons": rows})
        self.assertIn("status='published'", cursor.execute.call_args.args[0])
        connection.commit.assert_called_once()
        connection.close.assert_called_once()

    def test_claim_inserts_once_and_reads_last_insert_id_on_same_connection(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        handler = _handler(
            self.api.Handler,
            "/api/v1/coupons/7/claims",
            {"Authorization": "Bearer " + token},
        )
        cursor = Mock()
        cursor.fetchone.side_effect = [{"id": 7}, None, {"LAST_INSERT_ID()": 42}]
        connection = Mock()
        connection.cursor.return_value = cursor

        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()

        handler.send_json.assert_called_once_with(
            201, {"id": 42, "coupon_id": "7", "status": "claimed"}
        )
        self.assertEqual(cursor.execute.call_count, 4)
        self.assertIn("INSERT INTO coupon_claims", cursor.execute.call_args_list[2].args[0])
        self.assertEqual(cursor.execute.call_args_list[3].args[0], "SELECT LAST_INSERT_ID()")
        connection.commit.assert_called_once()
        connection.close.assert_called_once()


class MerchantApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _load_module(
            "merchant_unit_under_test",
            "merchant/server.py",
            env_path="/opt/tkb-v2/merchant/.env",
        )

    def test_health(self):
        handler = _handler(self.api.Handler, "/health")
        handler.do_GET()
        handler.send_json.assert_called_once_with(200, {"ok": True})

    def test_coupon_list_requires_merchant_reference(self):
        handler = _handler(self.api.Handler, "/api/coupons")
        with patch.object(self.api, "run_sql") as run_sql:
            handler.do_GET()
        handler.send_json.assert_called_once_with(401, {"error": "merchant_ref_required"})
        run_sql.assert_not_called()

    def test_create_coupon_starts_in_draft_and_reads_last_insert_id(self):
        body = json.dumps({"title": "unit coupon"}).encode("utf-8")
        handler = _handler(
            self.api.Handler,
            "/api/coupons",
            {"X-Merchant-Ref": "merchant-unit-1", "Content-Length": str(len(body))},
            body,
        )
        with patch.object(self.api, "run_sql", return_value=["23"]) as run_sql:
            handler.do_POST()

        handler.send_json.assert_called_once_with(201, {"id": 23, "status": "draft"})
        sql = run_sql.call_args.args[0]
        self.assertIn("INSERT INTO coupons", sql)
        self.assertIn("'draft'", sql)
        self.assertIn("SELECT LAST_INSERT_ID()", sql)
        self.assertEqual(run_sql.call_count, 1)

    def test_redeem_uses_row_count_and_reports_success(self):
        handler = _handler(
            self.api.Handler,
            "/api/merchant/coupon-claims/42/redeem",
            {"X-Merchant-Ref": "merchant-unit-1", "Content-Length": "0"},
        )
        with patch.object(self.api, "run_sql", return_value=["1"]) as run_sql:
            handler.do_POST()

        handler.send_json.assert_called_once_with(200, {"updated": True})
        sql = run_sql.call_args.args[0]
        self.assertIn("UPDATE coupon_claims", sql)
        self.assertIn("SELECT ROW_COUNT()", sql)
        self.assertEqual(run_sql.call_count, 1)

    def test_publish_transitions_owned_draft_to_published(self):
        handler = _handler(
            self.api.Handler,
            "/api/coupons/23/publish",
            {"X-Merchant-Ref": "merchant-unit-1", "Content-Length": "0"},
        )
        with patch.object(self.api, "run_sql", side_effect=[["draft"], ["1"]]) as run_sql:
            handler.do_POST()
        handler.send_json.assert_called_once_with(200, {"status": "published"})
        self.assertEqual(run_sql.call_count, 2)
        self.assertIn("id = 23", run_sql.call_args_list[0].args[0])
        self.assertIn("merchant_ref", run_sql.call_args_list[0].args[0])
        update_sql = run_sql.call_args_list[1].args[0]
        self.assertIn("status='draft'", update_sql)
        self.assertIn("SELECT ROW_COUNT()", update_sql)

    def test_publish_requires_header_identity_not_body_value(self):
        body = json.dumps({"merchant_ref": "merchant-unit-1"}).encode("utf-8")
        handler = _handler(
            self.api.Handler,
            "/api/coupons/23/publish",
            {"Content-Length": str(len(body))},
            body,
        )
        with patch.object(self.api, "run_sql") as run_sql:
            handler.do_POST()
        handler.send_json.assert_called_once_with(401, {"error": "merchant_ref_required"})
        run_sql.assert_not_called()

    def test_publish_hides_coupon_owned_by_another_merchant(self):
        handler = _handler(
            self.api.Handler,
            "/api/coupons/23/publish",
            {"X-Merchant-Ref": "merchant-unit-1", "Content-Length": "0"},
        )
        with patch.object(self.api, "run_sql", return_value=[]) as run_sql:
            handler.do_POST()
        handler.send_json.assert_called_once_with(404, {"error": "not_found"})
        run_sql.assert_called_once()

    def test_publish_is_idempotent_for_already_published_coupon(self):
        handler = _handler(
            self.api.Handler,
            "/api/coupons/23/publish",
            {"X-Merchant-Ref": "merchant-unit-1", "Content-Length": "0"},
        )
        with patch.object(self.api, "run_sql", return_value=["published"]) as run_sql:
            handler.do_POST()
        handler.send_json.assert_called_once_with(200, {"status": "published"})
        run_sql.assert_called_once()

    def test_publish_rejects_closed_coupon(self):
        handler = _handler(
            self.api.Handler,
            "/api/coupons/23/publish",
            {"X-Merchant-Ref": "merchant-unit-1", "Content-Length": "0"},
        )
        with patch.object(self.api, "run_sql", return_value=["closed"]) as run_sql:
            handler.do_POST()
        handler.send_json.assert_called_once_with(409, {"error": "invalid_status"})
        run_sql.assert_called_once()

    def test_publish_race_rechecks_final_state(self):
        handler = _handler(
            self.api.Handler,
            "/api/coupons/23/publish",
            {"X-Merchant-Ref": "merchant-unit-1", "Content-Length": "0"},
        )
        with patch.object(self.api, "run_sql", side_effect=[["draft"], ["0"], ["published"]]) as run_sql:
            handler.do_POST()
        handler.send_json.assert_called_once_with(200, {"status": "published"})
        self.assertEqual(run_sql.call_count, 3)


class DashboardApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _load_module(
            "dashboard_unit_under_test",
            "dashboard/server.py",
            env_path="/opt/tkb-v2/dashboard/.env",
        )

    def test_health_counts_active_regions_read_only(self):
        handler = _handler(self.api.Handler, "/health")
        with patch.object(self.api, "query_ro", return_value=[["17"]]) as query_ro:
            handler.do_GET()

        handler._send.assert_called_once_with(
            200, {"ok": True, "service": "dashboard-v2", "region_active": 17}
        )
        query_ro.assert_called_once_with("SELECT COUNT(*) FROM region_master WHERE is_active=1;")

    def test_regions_returns_only_active_region_projection(self):
        handler = _handler(self.api.Handler, "/api/regions")
        rows = [["1100000000", "서울특별시", "", ""]]
        with patch.object(self.api, "query_ro", return_value=rows) as query_ro:
            handler.do_GET()

        handler._send.assert_called_once_with(
            200,
            [{"region_code": "1100000000", "sido_name": "서울특별시", "sigungu_name": "", "dong_name": ""}],
        )
        query = query_ro.call_args.args[0]
        self.assertIn("WHERE is_active = 1", query)
        self.assertIn("LIMIT 200", query)

    def test_unknown_route_returns_not_found_without_query(self):
        handler = _handler(self.api.Handler, "/api/unknown")
        with patch.object(self.api, "query_ro") as query_ro:
            handler.do_GET()
        handler._send.assert_called_once_with(404, {"ok": False, "error": "not_found"})
        query_ro.assert_not_called()


if __name__ == "__main__":
    unittest.main()
