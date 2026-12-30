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


def _handler(handler_class, path, headers=None, body=b""):
    """Create a request handler instance without a socket or HTTP server."""
    handler = handler_class.__new__(handler_class)
    handler.path = path
    handler.headers = dict(headers or {})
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

    def test_unimplemented_publish_route_returns_not_found(self):
        handler = _handler(
            self.api.Handler,
            "/api/coupons/23/publish",
            {"X-Merchant-Ref": "merchant-unit-1", "Content-Length": "0"},
        )
        with patch.object(self.api, "run_sql") as run_sql:
            handler.do_POST()
        handler.send_json.assert_called_once_with(404, {"error": "not_found"})
        run_sql.assert_not_called()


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
