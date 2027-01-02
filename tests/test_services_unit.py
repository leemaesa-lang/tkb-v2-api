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
from datetime import datetime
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

    def test_staging_guest_requires_enablement_exact_ip_and_https_proxy(self):
        handler = _handler(
            self.api.Handler, self.api.STAGING_GUEST_PATH,
            {"X-Forwarded-Proto": "https", "X-Real-IP": "182.209.186.56"},
        )
        base = {"APP_ENV": "staging", "DB_NAME": "tkb_v2_staging"}
        with patch.dict(os.environ, base, clear=True):
            self.assertFalse(self.api._staging_guest_request_allowed(handler))
        with patch.dict(os.environ, {**base, "STAGING_GUEST_ENABLED": "true"}, clear=True):
            self.assertTrue(self.api._staging_guest_request_allowed(handler))
            handler.headers["X-Real-IP"] = "182.209.186.57"
            self.assertFalse(self.api._staging_guest_request_allowed(handler))
            handler.headers["X-Real-IP"] = "182.209.186.56, 10.0.0.1"
            self.assertFalse(self.api._staging_guest_request_allowed(handler))
            handler.headers["X-Real-IP"] = "182.209.186.56"
            handler.headers["X-Forwarded-Proto"] = "http"
            self.assertFalse(self.api._staging_guest_request_allowed(handler))

    def test_staging_guest_session_is_disabled_by_default_without_database_access(self):
        handler = _handler(
            self.api.Handler, self.api.STAGING_GUEST_PATH,
            {"X-Forwarded-Proto": "https", "X-Real-IP": "182.209.186.56"},
        )
        with patch.dict(os.environ, {"APP_ENV": "staging", "DB_NAME": "tkb_v2_staging"}, clear=True):
            with patch.object(self.api, "db") as db:
                handler.do_POST()
        handler.send_json.assert_called_once_with(403, {"error": "guest_unavailable"})
        db.assert_not_called()

    def test_staging_guest_session_issues_900_second_token_for_unique_active_store(self):
        handler = _handler(
            self.api.Handler, self.api.STAGING_GUEST_PATH,
            {"X-Forwarded-Proto": "https", "X-Real-IP": "182.209.186.56"},
        )
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"store_public_id": "stg-store-0001", "merchant_ref": "stg-mref-0001"},
            {"store_count": 1},
        ]
        connection = Mock(); connection.cursor.return_value = cursor
        env = {
            "APP_ENV": "staging", "DB_NAME": "tkb_v2_staging",
            "STAGING_GUEST_ENABLED": "true", "CONSUMER_JWT_SECRET": TEST_SECRET,
        }
        with patch.dict(os.environ, env, clear=True):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        status, response = handler.responses[0]
        self.assertEqual(status, 200)
        claims = _decode_jwt_segment(response["access_token"].split(".")[1])
        self.assertEqual(claims["store_public_id"], "stg-store-0001")
        self.assertEqual(claims["exp"] - claims["iat"], 900)
        self.assertTrue(claims["staging_guest"])
        self.assertEqual(cursor.execute.call_args_list[0].args[1], ("stg-store-0001", "stg-biz-0001"))
        connection.commit.assert_called_once()

    def test_staging_guest_coupon_list_is_filtered_by_store_public_id(self):
        now = int(time.time())
        token = _jwt({
            "role": "consumer", "consumer_ref": "stg-guest-unit",
            "staging_guest": True, "store_public_id": "stg-store-0001",
            "iat": now, "exp": now + 900,
        })
        handler = _handler(
            self.api.Handler, "/api/v1/coupons",
            {"Authorization": "Bearer " + token, "X-Forwarded-Proto": "https",
             "X-Real-IP": "182.209.186.56"},
        )
        cursor = Mock(); cursor.fetchall.return_value = []
        connection = Mock(); connection.cursor.return_value = cursor
        env = {
            "CONSUMER_JWT_SECRET": TEST_SECRET, "APP_ENV": "staging",
            "DB_NAME": "tkb_v2_staging", "STAGING_GUEST_ENABLED": "true",
        }
        with patch.dict(os.environ, env, clear=True):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_GET()
        self.assertEqual(handler.responses[0], (200, {"coupons": []}))
        sql, params = cursor.execute.call_args.args
        self.assertIn("store_public_id=%s", sql)
        self.assertEqual(params, ("stg-store-0001",))

    def test_staging_guest_claim_lookup_is_filtered_by_store_public_id(self):
        now = int(time.time())
        token = _jwt({
            "role": "consumer", "consumer_ref": "stg-guest-unit",
            "staging_guest": True, "store_public_id": "stg-store-0001",
            "iat": now, "exp": now + 900,
        })
        handler = _handler(
            self.api.Handler, "/api/v1/coupons/coupon-outside-store/claims",
            {"Authorization": "Bearer " + token, "X-Forwarded-Proto": "https",
             "X-Real-IP": "182.209.186.56", "Idempotency-Key": "guest-claim-1"},
        )
        cursor = Mock(); cursor.fetchone.return_value = None
        connection = Mock(); connection.cursor.return_value = cursor
        env = {
            "CONSUMER_JWT_SECRET": TEST_SECRET, "APP_ENV": "staging",
            "DB_NAME": "tkb_v2_staging", "STAGING_GUEST_ENABLED": "true",
        }
        with patch.dict(os.environ, env, clear=True):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        self.assertEqual(handler.responses[0], (404, {"error": "coupon_not_found"}))
        sql, params = cursor.execute.call_args.args
        self.assertIn("store_public_id=%s", sql)
        self.assertEqual(params, ("coupon-outside-store", "stg-store-0001"))

    def test_authenticated_coupon_list_includes_public_id_for_claim_route(self):
        coupon_public_id = "323e4567-e89b-12d3-a456-426614174000"
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1",
                      "exp": int(time.time()) + 300})
        handler = _handler(self.api.Handler, "/api/v1/coupons",
                           {"Authorization": "Bearer " + token})
        cursor = Mock()
        cursor.fetchall.return_value = [{
            "id": 7, "coupon_public_id": coupon_public_id, "title": "Unit coupon",
            "status": "published", "created_at": "2027-01-01T10:00:00",
        }]
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_GET()
        self.assertEqual(handler.responses[0], (200, {"coupons": [{
            "id": 7, "publicId": coupon_public_id, "title": "Unit coupon",
            "status": "published", "created_at": "2027-01-01T10:00:00",
        }]}))
        self.assertIn("coupon_public_id", cursor.execute.call_args.args[0])
        connection.commit.assert_called_once()

    def test_public_coupon_dto_includes_valid_target_region_codes_and_keeps_unassigned_null(self):
        row = {
            "coupon_public_id": "coupon-region-1", "title": "Gangnam", "status": "published",
            "target_region_codes": json.dumps(["1168010100", "1168010300"]),
        }
        dto = self.api.public_coupon_dto(row)
        self.assertEqual(dto["region_codes"], ["1168010100", "1168010300"])
        self.assertEqual(dto["id"], "coupon-region-1")
        self.assertIsNone(self.api.public_coupon_dto({
            "coupon_public_id": "coupon-unassigned", "title": "Unassigned", "status": "published",
            "target_region_codes": None,
        })["region_codes"])
        with self.assertRaises(ValueError):
            self.api.public_coupon_dto({
                "coupon_public_id": "coupon-invalid", "title": "Invalid", "status": "published",
                "target_region_codes": json.dumps(["Gangnam"]),
            })

    def test_public_coupon_dto_includes_store_address_and_validated_consumer_category(self):
        dto = self.api.public_coupon_dto({
            "coupon_public_id": "coupon-address", "title": "Address", "status": "published",
            "address": "서울특별시 강남구 테헤란로 1, 2층", "store_name": "Unit Store",
            "rules_json": json.dumps({"categoryId": "food", "subCategory": "한식"}),
        })
        self.assertEqual(dto["address"], "서울특별시 강남구 테헤란로 1, 2층")
        self.assertEqual(dto["category_id"], "food")
        self.assertEqual(dto["sub_category"], "한식")
        invalid = self.api.public_coupon_dto({
            "coupon_public_id": "coupon-invalid-category", "title": "Invalid", "status": "published",
            "rules_json": {"categoryId": "food", "subCategory": "호텔"},
        })
        self.assertIsNone(invalid["category_id"])
        self.assertIsNone(invalid["sub_category"])

    def test_public_coupon_query_joins_the_coupon_store_id_for_address(self):
        handler = _handler(self.api.Handler, "/api/public/coupons")
        cursor = Mock()
        cursor.fetchall.return_value = [{
            "coupon_public_id": "coupon-address", "title": "Address", "status": "published",
            "store_name": "Unit Store", "address": "서울특별시 강남구 테헤란로 1",
            "rules_json": {"categoryId": "cafe", "subCategory": "카페"},
        }]
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.object(self.api, "db", return_value=connection): handler.do_GET()
        dto = handler.responses[0][1]["coupons"][0]
        self.assertEqual(dto["address"], "서울특별시 강남구 테헤란로 1")
        self.assertEqual(dto["category_id"], "cafe")
        sql = cursor.execute.call_args.args[0]
        self.assertIn("ON so.store_public_id=c.store_public_id", sql)
        self.assertNotIn("so.merchant_ref", sql)
        connection.commit.assert_called_once()

    def test_public_coupon_list_selects_target_region_codes(self):
        handler = _handler(self.api.Handler, "/api/public/coupons")
        cursor = Mock()
        cursor.fetchall.return_value = [{
            "coupon_public_id": "coupon-region-1", "title": "Gangnam", "status": "published",
            "target_region_codes": ["1168010100"],
        }]
        connection = Mock()
        connection.cursor.return_value = cursor
        with patch.object(self.api, "db", return_value=connection):
            handler.do_GET()
        self.assertEqual(handler.responses[0][1]["coupons"][0]["region_codes"], ["1168010100"])
        self.assertIn("c.target_region_codes", cursor.execute.call_args.args[0])
        connection.commit.assert_called_once()

    def test_public_coupon_list_filters_by_any_requested_region_code(self):
        handler = _handler(self.api.Handler, "/api/public/coupons?region_codes=1168010100,1168010300")
        cursor = Mock(); cursor.fetchall.return_value = []
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.object(self.api, "db", return_value=connection):
            handler.do_GET()
        self.assertEqual(handler.responses, [(200, {"coupons": []})])
        sql, params = cursor.execute.call_args.args
        self.assertIn("JSON_CONTAINS(c.target_region_codes", sql)
        self.assertEqual(sql.count("JSON_CONTAINS(c.target_region_codes"), 2)
        self.assertEqual(params, ("1168010100", "1168010300"))
        connection.commit.assert_called_once()

    def test_public_coupon_list_rejects_invalid_region_filter_without_database_access(self):
        for path in (
            "/api/public/coupons?region_codes=역삼동",
            "/api/public/coupons?region_codes=1168010100,1168010100",
            "/api/public/coupons?region_codes=",
        ):
            with self.subTest(path=path):
                handler = _handler(self.api.Handler, path)
                with patch.object(self.api, "db") as database:
                    handler.do_GET()
                self.assertEqual(handler.responses, [(400, {"error": "invalid_region_filter"})])
                database.assert_not_called()

    def test_public_coupon_detail_selects_target_region_codes(self):
        handler = _handler(self.api.Handler, "/api/public/coupons/coupon-region-1")
        cursor = Mock()
        cursor.fetchone.return_value = {
            "coupon_public_id": "coupon-region-1", "title": "Gangnam", "status": "published",
            "target_region_codes": ["1168010100"],
        }
        connection = Mock()
        connection.cursor.return_value = cursor
        with patch.object(self.api, "db", return_value=connection):
            handler.do_GET()
        self.assertEqual(handler.responses[0][1]["coupon"]["region_codes"], ["1168010100"])
        self.assertIn("c.target_region_codes", cursor.execute.call_args.args[0])
        connection.commit.assert_called_once()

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
        rows = [{"id": 7, "coupon_public_id": "123e4567-e89b-12d3-a456-426614174000",
                 "title": "unit coupon", "status": "published", "created_at": "2026-12-30"}]
        cursor.fetchall.return_value = rows
        connection = Mock()
        connection.cursor.return_value = cursor

        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_GET()

        handler.send_json.assert_called_once_with(200, {"coupons": [{
            "id": 7, "publicId": "123e4567-e89b-12d3-a456-426614174000",
            "title": "unit coupon", "status": "published", "created_at": "2026-12-30",
        }]})
        self.assertIn("status='published'", cursor.execute.call_args.args[0])
        connection.commit.assert_called_once()
        connection.close.assert_called_once()

    def test_claim_uses_public_uuid_and_idempotency_key_and_updates_count(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        coupon_public_id = "123e4567-e89b-12d3-a456-426614174000"
        claim_public_id = "323e4567-e89b-12d3-a456-426614174000"
        handler = _handler(
            self.api.Handler,
            f"/api/v1/coupons/{coupon_public_id}/claims",
            {"Authorization": "Bearer " + token, "Idempotency-Key": "claim-unit-1"},
        )
        cursor = Mock()
        cursor.fetchone.side_effect = [{"id": 7, "coupon_public_id": coupon_public_id}, None, None]
        cursor.lastrowid = 42
        connection = Mock()
        connection.cursor.return_value = cursor

        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                with patch.object(self.api.uuid, "uuid4", return_value=self.api.uuid.UUID(claim_public_id)):
                    handler.do_POST()

        handler.send_json.assert_called_once_with(
            201, {"id": "42", "claim_public_id": claim_public_id,
                  "coupon_id": coupon_public_id, "status": "claimed"}
        )
        self.assertEqual(cursor.execute.call_count, 6)
        self.assertIn("coupon_claim_idempotency", cursor.execute.call_args_list[1].args[0])
        self.assertIn("INSERT INTO coupon_claims", cursor.execute.call_args_list[3].args[0])
        self.assertIn("UPDATE coupons SET claimed_count", cursor.execute.call_args_list[4].args[0])
        self.assertIn("INSERT INTO coupon_claim_idempotency", cursor.execute.call_args_list[5].args[0])
        self.assertEqual(cursor.execute.call_args_list[3].args[1], (claim_public_id, 7, "consumer-unit-1"))
        connection.commit.assert_called_once()
        connection.close.assert_called_once()

    def test_claim_same_key_replays_identical_201_body(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        coupon_public_id = "123e4567-e89b-12d3-a456-426614174000"
        claim_public_id = "323e4567-e89b-12d3-a456-426614174000"
        handler = _handler(self.api.Handler, f"/api/v1/coupons/{coupon_public_id}/claims",
                           {"Authorization": "Bearer " + token, "Idempotency-Key": "claim-replay"})
        cursor = Mock(); cursor.fetchone.side_effect = [
            {"id": 7, "coupon_public_id": coupon_public_id},
            {"coupon_id": 7, "claim_id": 42, "claim_public_id": claim_public_id},
        ]
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection): handler.do_POST()
        self.assertEqual(handler.responses, [(201, {
            "id": "42", "claim_public_id": claim_public_id,
            "coupon_id": coupon_public_id, "status": "claimed",
        })])
        self.assertEqual(cursor.execute.call_count, 2)
        connection.commit.assert_called_once()

    def test_claim_same_key_for_different_coupon_returns_409(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        coupon_public_id = "223e4567-e89b-12d3-a456-426614174000"
        handler = _handler(self.api.Handler, f"/api/v1/coupons/{coupon_public_id}/claims",
                           {"Authorization": "Bearer " + token, "Idempotency-Key": "claim-conflict"})
        cursor = Mock(); cursor.fetchone.side_effect = [
            {"id": 8, "coupon_public_id": coupon_public_id}, {"coupon_id": 7, "claim_id": 42},
        ]
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection): handler.do_POST()
        self.assertEqual(handler.responses, [(409, {"error": "idempotency_conflict"})])
        connection.rollback.assert_called_once()
        self.assertEqual(cursor.execute.call_count, 2)

    def test_claim_concurrent_unique_key_race_returns_409_instead_of_500(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        coupon_public_id = "223e4567-e89b-12d3-a456-426614174000"
        handler = _handler(self.api.Handler, f"/api/v1/coupons/{coupon_public_id}/claims",
                           {"Authorization": "Bearer " + token, "Idempotency-Key": "race-conflict"})

        class DuplicateKeyError(Exception):
            errno = 1062

        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"id": 8, "coupon_public_id": coupon_public_id}, None, None,
            {"coupon_id": 7, "claim_id": 42,
             "claim_public_id": "323e4567-e89b-12d3-a456-426614174000"},
        ]
        cursor.lastrowid = 99

        def execute(sql, *_args):
            if "INSERT INTO coupon_claim_idempotency" in sql:
                raise DuplicateKeyError("concurrent idempotency key insert")

        cursor.execute.side_effect = execute
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection): handler.do_POST()
        self.assertEqual(handler.responses, [(409, {"error": "idempotency_conflict"})])
        self.assertEqual(cursor.execute.call_count, 7)
        connection.rollback.assert_called()
        connection.commit.assert_not_called()

    def test_claim_cancel_accepts_numeric_id_and_updates_only_claimed_row(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        handler = _handler(self.api.Handler, "/api/v1/claims/42/cancel", {"Authorization": "Bearer " + token})
        cursor = Mock(); cursor.fetchone.return_value = {"id": 42, "coupon_id": 7}; cursor.rowcount = 1
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection): handler.do_POST()
        self.assertEqual(handler.responses[0], (200, {"updated": True}))
        self.assertIn("status='claimed'", cursor.execute.call_args_list[0].args[0])
        self.assertEqual(cursor.execute.call_args_list[0].args[1], ("42", "consumer-unit-1"))
        self.assertEqual(cursor.execute.call_args_list[1].args[1], (42, "consumer-unit-1"))

    def test_claim_cancel_accepts_public_uuid(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        public_id = "323e4567-e89b-12d3-a456-426614174000"
        handler = _handler(self.api.Handler, f"/api/v1/claims/{public_id}/cancel",
                           {"Authorization": "Bearer " + token})
        cursor = Mock(); cursor.fetchone.return_value = {"id": 42, "coupon_id": 7}; cursor.rowcount = 1
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection): handler.do_POST()
        self.assertEqual(handler.responses, [(200, {"updated": True})])
        self.assertIn("claim_public_id=%s", cursor.execute.call_args_list[0].args[0])
        self.assertEqual(cursor.execute.call_args_list[0].args[1], (public_id, "consumer-unit-1"))

    def test_consumer_has_no_direct_redeem_route(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        handler = _handler(self.api.Handler, "/api/v1/claims/42/redeem", {"Authorization": "Bearer " + token})
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db") as db: handler.do_POST()
        self.assertEqual(handler.responses[0], (404, {"error": "not_found"}))
        db.assert_not_called()

    def test_membership_get_returns_null_expiry_when_signup_is_unknown(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        handler = _handler(self.api.Handler, "/api/v1/membership",
                           {"Authorization": "Bearer " + token})
        cursor = Mock(); cursor.fetchone.return_value = None
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection): handler.do_GET()
        self.assertEqual(handler.responses[0], (200, {
            "signup_at": None, "promotion_days": None, "promotion_expires_at": None,
        }))
        self.assertIn("consumer_memberships", cursor.execute.call_args.args[0])
        connection.commit.assert_called_once()


class MerchantApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _load_module(
            "merchant_unit_under_test",
            "merchant/server.py",
            env_path="/opt/tkb-v2/merchant/.env",
        )

    def _token(self, **claims):
        return _jwt({"role": "business", "sub": "business-unit-1",
                     "exp": int(time.time()) + 300, **claims})

    def _conn(self, cursor):
        connection = Mock()
        connection.cursor.return_value = cursor
        return connection

    def test_health(self):
        handler = _handler(self.api.Handler, "/health")
        handler.do_GET()
        handler.send_json.assert_called_once_with(200, {"ok": True})

    def test_business_jwt_requires_business_role_subject_and_hs256_signature(self):
        token = self._token()
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            self.assertEqual(self.api.actor(_handler(
                self.api.Handler, "/", {"Authorization": "Bearer " + token}
            )), "business-unit-1")
            for bad_claims in (
                {"role": "consumer", "sub": "business-unit-1", "exp": int(time.time()) + 300},
                {"role": "business", "sub": "business-unit-1", "exp": int(time.time()) - 1},
            ):
                with self.assertRaises(ValueError):
                    self.api.actor(_handler(
                        self.api.Handler, "/", {"Authorization": "Bearer " + _jwt(bad_claims)}
                    ))

    def test_stores_requires_bearer_before_database_access(self):
        handler = _handler(self.api.Handler, "/api/v1/business/stores")
        with patch.object(self.api, "db") as db:
            handler.do_GET()
        handler.send_json.assert_called_once_with(
            401, {"code": "UNAUTHORIZED", "message": "인증이 필요합니다."}
        )
        db.assert_not_called()

    def test_wallet_lots_get_requires_wallet_read_scope(self):
        token = _jwt({
            "role": "dashboard_admin", "scope": ["wallet:write"],
            "wallet_write_store_public_ids": ["store-path"], "exp": int(time.time()) + 300,
        })
        handler = _handler(
            self.api.Handler, "/api/v1/dashboard/stores/store-path/wallet/lots",
            {"Authorization": "Bearer " + token},
        )
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db") as db:
                handler.do_GET()
        self.assertEqual(handler.responses[0], (
            403, {"code": "FORBIDDEN", "message": "해당 매장 지갑에 대한 권한이 없습니다."}
        ))
        db.assert_not_called()

    def test_wallet_lots_get_returns_store_scoped_balances(self):
        token = _jwt({
            "role": "dashboard_admin", "scope": ["wallet:read"],
            "wallet_read_store_public_ids": ["store-path"], "exp": int(time.time()) + 300,
        })
        created_at = datetime(2027, 1, 1, 12, 0, 0)
        expires_at = datetime(2027, 1, 31, 12, 0, 0)
        lot_uuid = "323e4567-e89b-12d3-a456-426614174000"
        cursor = Mock()
        cursor.fetchone.return_value = {"store_public_id": "store-path"}
        cursor.fetchall.return_value = [{
            "lot_uuid": lot_uuid, "amount_won": 2500, "remaining_won": 1000,
            "expires_at": expires_at, "clawback_at": None, "created_at": created_at,
        }]
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/dashboard/stores/store-path/wallet/lots",
            {"Authorization": "Bearer " + token},
        )
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_GET()
        self.assertEqual(handler.responses[0], (200, {"storePublicId": "store-path", "lots": [{
            "lotUUID": lot_uuid, "amountWon": 2500, "remainingWon": 1000,
            "expiresAt": "2027-01-31T12:00:00", "clawbackAt": None,
            "createdAt": "2027-01-01T12:00:00",
        }]}))
        self.assertIn("wallet_credit_lots", cursor.execute.call_args_list[1].args[0])
        self.assertEqual(cursor.execute.call_args_list[1].args[1], ("store-path",))
        connection.commit.assert_called_once()

    def test_wallet_lots_get_requires_read_allowlist_even_if_write_allowlist_contains_store(self):
        token = _jwt({
            "role": "dashboard_admin", "scope": ["wallet:read"],
            "wallet_write_store_public_ids": ["store-path"], "exp": int(time.time()) + 300,
        })
        handler = _handler(
            self.api.Handler, "/api/v1/dashboard/stores/store-path/wallet/lots",
            {"Authorization": "Bearer " + token},
        )
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db") as db:
                handler.do_GET()
        self.assertEqual(handler.responses[0][0], 403)
        db.assert_not_called()

    def test_business_membership_get_uses_lifecycle_table_and_nulls_unknown_expiry(self):
        cursor = Mock(); cursor.fetchone.return_value = {
            "signup_at": None, "promotion_days": 30, "promotion_expires_at": None,
        }
        connection = self._conn(cursor)
        handler = _handler(self.api.Handler, "/api/v1/business/membership",
                           {"Authorization": "Bearer " + self._token()})
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection): handler.do_GET()
        self.assertEqual(handler.responses[0], (200, {
            "signup_at": None, "promotion_days": 30, "promotion_expires_at": None,
        }))
        self.assertIn("business_memberships", cursor.execute.call_args.args[0])
        self.assertIn("LEFT JOIN", cursor.execute.call_args.args[0])
        connection.commit.assert_called_once()

    def test_store_profile_get_is_authenticated_and_scoped_to_owned_store(self):
        row = {
            "store_public_id": "store-path", "business_account_id": "business-unit-1",
            "merchant_ref": "internal-ref", "store_name": "Unit Store", "industry": "한식",
            "phone": "02-1234-5678", "status": "ACTIVE", "road_address": "서울특별시 강남구 테헤란로 1",
            "detail_address": "2층", "postal_code": "06132", "province": "서울특별시",
            "district": "강남구", "administrative_district": "역삼동", "administrative_code": "1168010100",
            "latitude": None, "longitude": None, "location_confirmed": 0, "extra_address": "건물명",
            "business_type": "식당·맛집", "business_kind": "한식", "representative": "홍길동",
            "business_number": "123-45-67890", "referrer_number": "", "owner_phone": "010-1234-5678",
            "photo_count": 0, "operating": 1, "coupon_publish_on": 1, "coupon_exposure_on": 1,
        }
        cursor = Mock(); cursor.fetchone.return_value = row
        connection = self._conn(cursor)
        handler = _handler(self.api.Handler, "/api/v1/business/stores/store-path/profile",
                           {"Authorization": "Bearer " + self._token()})
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection): handler.do_GET()
        status, dto = handler.responses[0]
        self.assertEqual(status, 200)
        self.assertEqual(dto["roadAddress"], "서울특별시 강남구 테헤란로 1")
        self.assertEqual(dto["region"], "서울특별시 강남구 역삼동")
        self.assertEqual(dto["businessType"], "식당·맛집")
        self.assertEqual(dto["businessKind"], "한식")
        sql, params = cursor.execute.call_args.args
        self.assertIn("business_account_id = %s", sql)
        self.assertEqual(params, ("business-unit-1", "store-path"))
        connection.commit.assert_called_once()

    def test_store_profile_put_persists_address_categories_and_settings(self):
        before = {
            "store_public_id": "store-path", "business_account_id": "business-unit-1",
            "merchant_ref": "internal-ref", "store_name": "Unit Store", "industry": "카페",
            "phone": "02-1234-5678", "status": "ACTIVE",
        }
        after = {
            **before, "road_address": "서울특별시 강남구 봉은사로 10", "detail_address": "3층",
            "postal_code": "06132", "province": "서울특별시", "district": "강남구",
            "administrative_district": "삼성동", "administrative_code": "1168058000",
            "latitude": None, "longitude": None, "location_confirmed": 0, "extra_address": None,
            "business_type": "식당·맛집", "business_kind": "한식", "representative": "홍길동",
            "business_number": "123-45-67890", "referrer_number": "", "owner_phone": "010-1234-5678",
            "photo_count": 2, "operating": 1, "coupon_publish_on": 0, "coupon_exposure_on": 1,
        }
        body = json.dumps({
            "roadAddress": after["road_address"], "detailAddress": "3층",
            "administrativeDistrict": "삼성동", "administrativeCode": "1168058000",
            "businessType": "식당·맛집", "businessKind": "한식", "industry": "한식",
            "representative": "홍길동", "bizNumber": "123-45-67890", "ownerPhone": "010-1234-5678",
            "photoCount": 2, "operating": True, "couponPublishOn": False, "couponExposureOn": True,
        }).encode()
        cursor = Mock(); cursor.fetchone.side_effect = [before, after]
        connection = self._conn(cursor)
        handler = _handler(self.api.Handler, "/api/v1/business/stores/store-path/profile",
                           {"Authorization": "Bearer " + self._token(), "Content-Length": str(len(body))}, body)
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection): handler.do_PUT()
        status, dto = handler.responses[0]
        self.assertEqual(status, 200)
        self.assertEqual(dto["roadAddress"], after["road_address"])
        self.assertEqual(dto["administrativeDistrict"], "삼성동")
        self.assertEqual(dto["businessKind"], "한식")
        self.assertFalse(dto["couponPublishOn"])
        update_sql, update_params = cursor.execute.call_args_list[1].args
        self.assertIn("road_address = %s", update_sql)
        self.assertIn("administrative_code = %s", update_sql)
        self.assertIn("business_kind = %s", update_sql)
        self.assertEqual(update_params[-2:], ("store-path", "business-unit-1"))
        connection.commit.assert_called_once()

    def test_store_profile_wrong_owner_returns_not_found_without_update(self):
        cursor = Mock(); cursor.fetchone.return_value = None
        connection = self._conn(cursor)
        body = json.dumps({"roadAddress": "서울특별시 강남구 테헤란로 1"}).encode()
        handler = _handler(self.api.Handler, "/api/v1/business/stores/other-store/profile",
                           {"Authorization": "Bearer " + self._token(), "Content-Length": str(len(body))}, body)
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection): handler.do_PUT()
        self.assertEqual(handler.responses[0][0], 404)
        self.assertEqual(cursor.execute.call_count, 1)
        connection.rollback.assert_called_once()

    def test_legacy_merchant_reference_routes_are_disabled(self):
        for method, path in (("GET", "/api/coupons"), ("POST", "/api/coupons/23/publish"),
                             ("POST", "/api/merchant/coupon-claims/42/redeem")):
            handler = _handler(self.api.Handler, path, {"X-Merchant-Ref": "spoofed-store"})
            with patch.object(self.api, "db") as db:
                getattr(handler, "do_" + method)()
            self.assertEqual(handler.responses[0], (404, {"error": "not_found"}))
            db.assert_not_called()

    def test_path_store_ownership_is_checked_against_jwt_subject(self):
        cursor = Mock()
        cursor.fetchone.return_value = None
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/stores/store-path/coupons",
            {"Authorization": "Bearer " + self._token(), "X-Merchant-Ref": "attacker-ref"},
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_GET()
        handler.send_json.assert_called_once_with(
            404, {"code": "NOT_FOUND", "message": "매장을 찾을 수 없습니다."}
        )
        sql, params = cursor.execute.call_args.args
        self.assertIn("FROM store_ownerships", sql)
        self.assertIn("business_accounts", sql)
        self.assertEqual(params, ("business-unit-1", "store-path"))
        self.assertNotIn("attacker-ref", sql + repr(params))
        connection.rollback.assert_called_once()

    def test_publish_requires_idempotency_key_after_ownership_check(self):
        cursor = Mock()
        cursor.fetchone.return_value = {
            "store_public_id": "store-path", "merchant_ref": "internal-ref",
        }
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/stores/store-path/coupons/coupon-path/publish",
            {"Authorization": "Bearer " + self._token()},
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        handler.send_json.assert_called_once_with(
            400, {"code": "IDEMPOTENCY_KEY_REQUIRED", "message": "Idempotency-Key 헤더가 필요합니다."}
        )
        self.assertEqual(cursor.execute.call_count, 1)
        connection.rollback.assert_called_once()

    def test_publish_atomically_charges_issued_quantity_to_wallet_ledger(self):
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"store_public_id": "store-path", "merchant_ref": "internal-ref"},
            {"coupon_public_id": "coupon-path", "title": "Unit", "status": "draft", "issued_count": 2},
            None,
            {"available_balance_won": 5000},
        ]
        cursor.fetchall.side_effect = [[], []]
        cursor.rowcount = 1
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/stores/store-path/coupons/coupon-path/publish",
            {"Authorization": "Bearer " + self._token(), "Idempotency-Key": "unit-key-1"},
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        handler.send_json.assert_called_once_with(
            200, {"couponPublicId": "coupon-path", "status": "published"}
        )
        self.assertEqual(cursor.execute.call_count, 8)
        self.assertIn("FOR UPDATE", cursor.execute.call_args_list[0].args[0])
        self.assertIn("FOR UPDATE", cursor.execute.call_args_list[1].args[0])
        self.assertIn("wallet_credit_lots", cursor.execute.call_args_list[3].args[0])
        self.assertIn("UPDATE coupons", cursor.execute.call_args_list[6].args[0])
        ledger_sql, ledger_params = cursor.execute.call_args_list[7].args
        self.assertIn("INSERT INTO wallet_deposits", ledger_sql)
        self.assertEqual(ledger_params[2:6], (-2000, 3000, "coupon-path", "unit-key-1"))
        connection.commit.assert_called_once()
        connection.rollback.assert_not_called()

    def test_publish_insufficient_balance_rolls_back_without_ledger_insert(self):
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"store_public_id": "store-path", "merchant_ref": "internal-ref"},
            {"coupon_public_id": "coupon-path", "title": "Unit", "status": "draft", "issued_count": 2},
            None,
            {"available_balance_won": 1999},
        ]
        cursor.fetchall.return_value = []
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/stores/store-path/coupons/coupon-path/publish",
            {"Authorization": "Bearer " + self._token(), "Idempotency-Key": "unit-key-2"},
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        handler.send_json.assert_called_once_with(
            402, {"code": "INSUFFICIENT_WALLET_BALANCE", "message": "예치금 잔액이 부족합니다."}
        )
        self.assertFalse(any("INSERT INTO wallet_deposits" in call.args[0]
                             for call in cursor.execute.call_args_list))
        connection.rollback.assert_called_once()
        connection.commit.assert_not_called()

    def test_event_credit_grant_accepts_large_positive_integer_and_records_expiry_lot(self):
        grant_time = datetime(2027, 1, 1, 12, 0, 0)
        amount = 10 ** 30
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"store_public_id": "store-path"}, None, {"grant_time": grant_time}, {"balance": 2500},
        ]
        connection = self._conn(cursor)
        token = _jwt({
            "role": "dashboard_admin", "scope": ["wallet:write"],
            "wallet_write_store_public_ids": ["store-path"], "exp": int(time.time()) + 300,
        })
        body = json.dumps({"amountWon": amount, "validityDays": 30}).encode()
        handler = _handler(self.api.Handler,
            "/api/v1/dashboard/stores/store-path/wallet/event-credits",
            {"Authorization": "Bearer " + token, "Idempotency-Key": "grant-large",
             "Content-Length": str(len(body))}, body)
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                with patch.object(self.api.uuid, "uuid4", side_effect=[
                    self.api.uuid.UUID("123e4567-e89b-12d3-a456-426614174000"),
                    self.api.uuid.UUID("223e4567-e89b-12d3-a456-426614174000"),
                ]):
                    handler.do_POST()
        self.assertEqual(handler.responses[0][0], 201)
        self.assertEqual(handler.responses[0][1]["amountWon"], amount)
        self.assertEqual(handler.responses[0][1]["expiresAt"], "2027-01-31T12:00:00")
        ledger_sql, ledger_params = cursor.execute.call_args_list[4].args
        lot_sql, lot_params = cursor.execute.call_args_list[5].args
        self.assertIn("expires_at, clawback_at", ledger_sql)
        self.assertEqual(ledger_params[2:5], (amount, 2500 + amount, "grant-large"))
        self.assertIn("INSERT INTO wallet_credit_lots", lot_sql)
        self.assertEqual(lot_params[3:6], (amount, amount, datetime(2027, 1, 31, 12, 0, 0)))
        connection.commit.assert_called_once()

    def test_automatic_clawback_records_deterministic_key_and_remaining_amount(self):
        lot_uuid = "323e4567-e89b-12d3-a456-426614174000"
        clawback_time = datetime(2027, 2, 1, 12, 0, 0)
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"store_public_id": "store-path"}, None,
            {"lot_uuid": lot_uuid, "remaining_won": 800, "clawback_at": None},
            {"balance": 2000}, {"clawback_time": clawback_time},
        ]
        cursor.fetchall.return_value = [{"lot_uuid": lot_uuid}]
        cursor.rowcount = 1
        connection = self._conn(cursor)
        token = _jwt({
            "role": "dashboard_admin", "scope": ["wallet:write"],
            "wallet_write_store_public_ids": ["store-path"], "exp": int(time.time()) + 300,
        })
        handler = _handler(self.api.Handler,
            "/api/v1/dashboard/stores/store-path/wallet/clawbacks/automatic",
            {"Authorization": "Bearer " + token})
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection): handler.do_POST()
        self.assertEqual(handler.responses[0], (200, {
            "results": [{
                "lotUUID": lot_uuid, "amountWon": 800, "clawbackAt": "2027-02-01T12:00:00",
                "status": "clawed_back",
            }],
            "processedLotCount": 1, "reclaimedTotalWon": 800,
        }))
        ledger_sql, ledger_params = next(call.args for call in cursor.execute.call_args_list
                                         if "INSERT INTO wallet_deposits" in call.args[0])
        self.assertEqual(ledger_params[2:7], (-800, 1200, "auto-clawback:" + lot_uuid,
                                              "event credit clawback lot:" + lot_uuid,
                                              clawback_time))
        self.assertIn("expires_at <= NOW(6)", cursor.execute.call_args_list[1].args[0])
        connection.commit.assert_called_once()

    def test_manual_clawback_same_idempotency_key_replays_prior_result(self):
        lot_uuid = "423e4567-e89b-12d3-a456-426614174000"
        clawback_time = datetime(2027, 2, 1, 12, 0, 0)
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"store_public_id": "store-path"},
            {"entry_public_id": "entry-1", "entry_type": "EVENT_CREDIT_CLAWBACK",
             "amount_won": -500, "memo": "event credit clawback lot:" + lot_uuid,
             "occurred_at": clawback_time},
        ]
        connection = self._conn(cursor)
        token = _jwt({
            "role": "dashboard_admin", "scope": ["wallet:write"],
            "wallet_write_store_public_ids": ["store-path"], "exp": int(time.time()) + 300,
        })
        handler = _handler(self.api.Handler,
            f"/api/v1/dashboard/stores/store-path/wallet/event-credits/{lot_uuid}/clawback",
            {"Authorization": "Bearer " + token, "Idempotency-Key": "manual-replay"})
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection): handler.do_POST()
        self.assertEqual(handler.responses[0], (200, {
            "lotUUID": lot_uuid, "amountWon": 500, "clawbackAt": "2027-02-01T12:00:00",
            "status": "clawed_back",
        }))
        self.assertEqual(cursor.execute.call_count, 2)
        connection.commit.assert_called_once()

    def test_publish_allocates_event_credit_lots_in_expiry_priority_order(self):
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"store_public_id": "store-path", "merchant_ref": "internal-ref"},
            {"coupon_public_id": "coupon-path", "title": "Unit", "status": "draft", "issued_count": 2},
            None, {"available_balance_won": 5000},
        ]
        cursor.fetchall.side_effect = [[], [
            {"lot_uuid": "early-lot", "remaining_won": 800},
            {"lot_uuid": "late-lot", "remaining_won": 2000},
        ]]
        cursor.rowcount = 1
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/stores/store-path/coupons/coupon-path/publish",
            {"Authorization": "Bearer " + self._token(), "Idempotency-Key": "publish-event-first"},
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                with patch.object(self.api.uuid, "uuid4", return_value=self.api.uuid.UUID(
                    "523e4567-e89b-12d3-a456-426614174000")):
                    handler.do_POST()
        self.assertEqual(handler.responses[0][0], 200)
        lots_sql = cursor.execute.call_args_list[5].args[0]
        self.assertIn("ORDER BY expires_at, lot_uuid", lots_sql)
        allocations = [call.args[1] for call in cursor.execute.call_args_list
                       if "INSERT INTO wallet_credit_allocations" in call.args[0]]
        entry_id = "523e4567-e89b-12d3-a456-426614174000"
        self.assertEqual(allocations, [(entry_id, "early-lot", 800), (entry_id, "late-lot", 1200)])

    def test_claim_list_is_scoped_to_owned_store_and_emits_lowercase_states(self):
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"store_public_id": "store-path", "merchant_ref": "internal-ref"}, {"id": 7}
        ]
        cursor.fetchall.return_value = [{"id": 42, "claim_public_id": "323e4567-e89b-12d3-a456-426614174000", "status": "CLAIMED", "claimed_at": "2027-01-01T10:00:00+09:00", "redeemed_at": None}]
        connection = self._conn(cursor)
        handler = _handler(self.api.Handler,
            "/api/v1/business/stores/store-path/coupons/coupon-path/claims",
            {"Authorization": "Bearer " + self._token()})
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection): handler.do_GET()
        self.assertEqual(handler.responses[0], (200, [{
            "claimPublicId": "323e4567-e89b-12d3-a456-426614174000", "claimId": "42",
            "status": "claimed", "claimedAt": "2027-01-01T10:00:00+09:00", "redeemedAt": None
        }]))
        self.assertEqual(cursor.execute.call_args_list[1].args[1], ("store-path", "coupon-path"))
        self.assertEqual(cursor.execute.call_args_list[2].args[1], (7,))

    def test_redeem_requires_idempotency_key(self):
        cursor = Mock(); cursor.fetchone.return_value = {"store_public_id": "store-path", "merchant_ref": "internal-ref"}
        connection = self._conn(cursor)
        body = json.dumps({"pin": "1234"}).encode()
        handler = _handler(self.api.Handler,
            "/api/v1/business/stores/store-path/coupons/coupon-path/claims/42/redeem",
            {"Authorization": "Bearer " + self._token(), "Content-Length": str(len(body))}, body)
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection): handler.do_POST()
        self.assertEqual(handler.responses[0][0], 400)
        self.assertEqual(cursor.execute.call_count, 1)
        connection.rollback.assert_called_once()

    def test_database_pin_verifier_adapter_checks_store_scoped_pbkdf2_hash(self):
        salt = b"0123456789abcdef"
        digest = hashlib.pbkdf2_hmac("sha256", b"1234", salt, 310000)
        cursor = Mock(); cursor.fetchone.return_value = {
            "pin_salt": salt, "pin_hash": digest, "pin_iterations": 310000,
        }
        verifier = self.api.DatabaseCouponPinVerifier()
        self.assertTrue(verifier.verify(cursor, {"store_public_id": "store-path"}, "1234"))
        self.assertFalse(verifier.verify(cursor, {"store_public_id": "store-path"}, "4321"))
        self.assertIn("store_coupon_pins", cursor.execute.call_args.args[0])
        self.assertEqual(cursor.execute.call_args.args[1], ("store-path",))

    def test_redeem_rejects_wrong_pin_without_changing_claim(self):
        claim_public_id = "323e4567-e89b-12d3-a456-426614174000"
        cursor = Mock(); cursor.fetchone.side_effect = [
            {"store_public_id": "store-path", "merchant_ref": "internal-ref"}, {"id": 7},
            {"id": 42, "claim_public_id": claim_public_id, "status": "claimed"}, None,
        ]
        connection = self._conn(cursor)
        body = json.dumps({"pin": "1234"}).encode()
        handler = _handler(self.api.Handler,
            "/api/v1/business/stores/store-path/coupons/coupon-path/claims/42/redeem",
            {"Authorization": "Bearer " + self._token(), "Content-Length": str(len(body)), "Idempotency-Key": "redeem-key"}, body)
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                with patch.object(self.api, "PIN_VERIFIER") as verifier:
                    verifier.verify.return_value = False
                    handler.do_POST()
        self.assertEqual(handler.responses[0][0], 403)
        self.assertEqual(handler.responses[0][1]["code"], "INVALID_COUPON_PIN")
        self.assertFalse(any("UPDATE coupon_claims" in call.args[0] for call in cursor.execute.call_args_list))
        connection.rollback.assert_called_once()

    def test_redeem_transitions_only_owned_claim_and_returns_lowercase_status(self):
        claim_public_id = "323e4567-e89b-12d3-a456-426614174000"
        redeemed_at = "2027-01-01T10:30:00+00:00"
        cursor = Mock(); cursor.fetchone.side_effect = [
            {"store_public_id": "store-path", "merchant_ref": "internal-ref"}, {"id": 7},
            {"id": 42, "claim_public_id": claim_public_id, "status": "claimed"}, None,
            {"redeemed_at": redeemed_at},
        ]; cursor.rowcount = 1
        connection = self._conn(cursor)
        body = json.dumps({"pin": "1234"}).encode()
        handler = _handler(self.api.Handler,
            f"/api/v1/business/stores/store-path/coupons/coupon-path/claims/{claim_public_id}/redeem",
            {"Authorization": "Bearer " + self._token(), "Content-Length": str(len(body)), "Idempotency-Key": "redeem-key"}, body)
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                with patch.object(self.api, "PIN_VERIFIER") as verifier:
                    verifier.verify.return_value = True
                    handler.do_POST()
        self.assertEqual(handler.responses[0], (200, {
            "claimPublicId": claim_public_id, "claimId": "42", "couponPublicId": "coupon-path",
            "status": "redeemed", "redeemedAt": redeemed_at,
        }))
        update_sql, update_params = cursor.execute.call_args_list[-3].args
        self.assertIn("status = 'redeemed'", update_sql)
        self.assertEqual(update_params, (42, 7))
        self.assertIn("redeemed_at = NOW(6)", update_sql)
        self.assertIn("INSERT INTO coupon_redemption_idempotency", cursor.execute.call_args_list[-1].args[0])
        self.assertIn("claim_public_id = %s", cursor.execute.call_args_list[2].args[0])
        verifier.verify.assert_called_once()
        connection.commit.assert_called_once()

    def test_redeem_fails_closed_when_pin_verifier_is_not_injected(self):
        claim_public_id = "323e4567-e89b-12d3-a456-426614174000"
        cursor = Mock(); cursor.fetchone.side_effect = [
            {"store_public_id": "store-path", "merchant_ref": "internal-ref"}, {"id": 7},
            {"id": 42, "claim_public_id": claim_public_id, "status": "claimed"}, None,
        ]
        connection = self._conn(cursor)
        body = json.dumps({"pin": "1234"}).encode()
        handler = _handler(self.api.Handler,
            f"/api/v1/business/stores/store-path/coupons/coupon-path/claims/{claim_public_id}/redeem",
            {"Authorization": "Bearer " + self._token(), "Content-Length": str(len(body)), "Idempotency-Key": "pin-missing"}, body)
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                with patch.object(self.api, "PIN_VERIFIER", None): handler.do_POST()
        self.assertEqual(handler.responses[0][0], 503)
        self.assertEqual(handler.responses[0][1]["code"], "PIN_VERIFIER_UNAVAILABLE")
        self.assertFalse(any("UPDATE coupon_claims" in call.args[0] for call in cursor.execute.call_args_list))
        connection.rollback.assert_called_once()

    def test_redeem_same_key_replays_and_other_claim_conflicts(self):
        claim_public_id = "323e4567-e89b-12d3-a456-426614174000"
        redeemed_at = "2027-01-01T10:30:00+00:00"

        def invoke(claim_internal_id, prior):
            cursor = Mock(); cursor.fetchone.side_effect = [
                {"store_public_id": "store-path", "merchant_ref": "internal-ref"}, {"id": 7},
                {"id": claim_internal_id, "claim_public_id": claim_public_id, "status": "redeemed" if prior else "claimed"},
                prior,
            ]
            connection = self._conn(cursor)
            body = json.dumps({"pin": "1234"}).encode()
            handler = _handler(self.api.Handler,
                f"/api/v1/business/stores/store-path/coupons/coupon-path/claims/{claim_public_id}/redeem",
                {"Authorization": "Bearer " + self._token(), "Content-Length": str(len(body)), "Idempotency-Key": "redeem-replay"}, body)
            with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
                with patch.object(self.api, "db", return_value=connection): handler.do_POST()
            return handler, cursor, connection

        handler, cursor, connection = invoke(42, {
            "coupon_public_id": "coupon-path", "claim_id": 42, "redeemed_at": redeemed_at,
        })
        self.assertEqual(handler.responses, [(200, {
            "claimPublicId": claim_public_id, "claimId": "42", "couponPublicId": "coupon-path",
            "status": "redeemed", "redeemedAt": redeemed_at,
        })])
        self.assertEqual(cursor.execute.call_count, 4)
        connection.commit.assert_called_once()

        handler, _, connection = invoke(43, {
            "coupon_public_id": "coupon-path", "claim_id": 42, "redeemed_at": redeemed_at,
        })
        self.assertEqual(handler.responses[0][0], 409)
        self.assertEqual(handler.responses[0][1]["code"], "CONFLICT")
        connection.rollback.assert_called_once()

    def test_refresh_rotates_the_stored_hash_and_returns_a_new_token_pair(self):
        body = json.dumps({"refreshToken": "old-refresh-token"}).encode()
        cursor = Mock()
        cursor.fetchone.return_value = {"business_account_id": "business-unit-1"}
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/auth/refresh",
            {"Content-Length": str(len(body))}, body,
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        response = handler.responses[0][1]
        self.assertEqual(handler.responses[0][0], 200)
        self.assertNotEqual(response["refreshToken"], "old-refresh-token")
        update_sql, update_args = cursor.execute.call_args_list[1].args
        self.assertIn("refresh_token_hash", update_sql)
        self.assertEqual(update_args[0], self.api._refresh_hash(response["refreshToken"]))
        self.assertNotIn("old-refresh-token", repr(update_args))
        connection.commit.assert_called_once()

    def test_logout_revokes_only_the_authenticated_accounts_refresh_token(self):
        cursor = Mock()
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/auth/logout",
            {"Authorization": "Bearer " + self._token()},
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        handler.send_json.assert_called_once_with(200, {"status": "logged_out"})
        sql, params = cursor.execute.call_args.args
        self.assertIn("refresh_token_hash = NULL", sql)
        self.assertEqual(params, ("business-unit-1",))
        connection.commit.assert_called_once()

    def test_coupon_dto_exposes_rules_json_without_internal_identifiers(self):
        handler = _handler(self.api.Handler, "/api/v1/business/stores/store-path/coupons")
        rules = {"usageType": "VISIT_TAKEOUT", "regions": ["서울"]}
        row = {"coupon_public_id": "coupon-1", "merchant_ref": "internal-ref", "title": "Unit",
               "status": "DRAFT", "discount_type": "AMOUNT", "discount_value": 500,
               "expires_at": "2027-02-01T00:00:00Z", "issued_count": 4, "claimed_count": 1,
               "rules_json": json.dumps(rules), "target_region_codes": json.dumps(["1168010100"])}
        dto = handler._coupon_dto(row, "store-path")
        self.assertEqual(dto["rulesJson"], rules)
        self.assertEqual(dto["targetRegionCodes"], ["1168010100"])
        self.assertNotIn("merchant_ref", dto)
        self.assertNotIn("id", dto)

    def test_coupon_creation_uses_owned_store_mapping_not_request_merchant_ref(self):
        body = json.dumps({
            "title": "Unit coupon", "discountType": "FIXED", "discountValue": 500,
            "expiresAt": "2027-02-01T00:00:00+09:00", "issuedCount": 4,
            "rulesJson": {"minimumPurchase": 1000}, "targetRegionCodes": ["1168010100", "1168010300"],
            "merchant_ref": "attacker-ref",
        }).encode()
        cursor = Mock()
        cursor.fetchone.return_value = {
            "store_public_id": "store-path", "merchant_ref": "verified-internal-ref",
            "store_name": "Unit", "industry": None, "phone": None, "status": "ACTIVE",
        }
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/stores/store-path/coupons",
            {"Authorization": "Bearer " + self._token(), "Content-Length": str(len(body)),
             "X-Merchant-Ref": "attacker-header"}, body,
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        status, response = handler.responses[0]
        self.assertEqual(status, 201)
        self.assertEqual(response["storePublicId"], "store-path")
        self.assertEqual(response["status"], "draft")
        self.assertEqual(response["targetRegionCodes"], ["1168010100", "1168010300"])
        insert_sql, insert_params = cursor.execute.call_args_list[1].args
        self.assertIn("INSERT INTO coupons", insert_sql)
        self.assertIn("target_region_codes", insert_sql)
        self.assertEqual(insert_params[1], "verified-internal-ref")
        self.assertEqual(json.loads(insert_params[-1]), ["1168010100", "1168010300"])
        self.assertNotIn("attacker-ref", repr(insert_params))
        self.assertNotIn("attacker-header", repr(insert_params))
        connection.commit.assert_called_once()

    def test_coupon_creation_rejects_unverified_region_labels(self):
        body = json.dumps({
            "title": "Unit coupon", "discountType": "FIXED", "discountValue": 500,
            "expiresAt": "2027-02-01T00:00:00+09:00", "issuedCount": 4,
            "rulesJson": {"minimumPurchase": 1000}, "targetRegionCodes": ["강남구"],
        }).encode()
        cursor = Mock()
        cursor.fetchone.return_value = {
            "store_public_id": "store-path", "merchant_ref": "verified-internal-ref",
            "store_name": "Unit", "industry": None, "phone": None, "status": "ACTIVE",
        }
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/stores/store-path/coupons",
            {"Authorization": "Bearer " + self._token(), "Content-Length": str(len(body))}, body,
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        self.assertEqual(handler.responses[0], (400, {
            "code": "INVALID_REQUEST", "message": "쿠폰 정보를 확인해 주세요."
        }))
        self.assertEqual(cursor.execute.call_count, 1)

    def test_wallet_ledger_returns_documented_six_field_rows_for_owned_store(self):
        cursor = Mock()
        cursor.fetchone.return_value = {"store_public_id": "store-path", "merchant_ref": "verified-ref"}
        cursor.fetchall.return_value = [{
            "entry_public_id": "entry-1", "entry_type": "COUPON_AD_DEDUCTION",
            "amount_won": -1000, "balance_after_won": 3000,
            "memo": "coupon ad", "occurred_at": "2027-01-01 10:00:00",
            "expires_at": None, "clawback_at": None,
        }]
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/stores/store-path/ledger",
            {"Authorization": "Bearer " + self._token()},
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_GET()
        self.assertEqual(handler.responses[0], (200, [{
            "entryPublicId": "entry-1", "kind": "DEPOSIT_DEDUCTION", "amount": -1000,
            "balanceAfter": 3000, "memo": "coupon ad", "occurredAt": "2027-01-01 10:00:00",
            "expiresAt": None, "clawbackAt": None,
        }]))
        ledger_sql, ledger_params = cursor.execute.call_args_list[1].args
        self.assertIn("FROM wallet_deposits", ledger_sql)
        self.assertEqual(ledger_params, ("store-path",))
        connection.commit.assert_called_once()

    def test_login_verifies_consumer_format_pbkdf2_and_returns_business_token_pair(self):
        password = "unit-business-password"
        body = json.dumps({"email": "owner@example.test", "password": password}).encode()
        cursor = Mock()
        cursor.fetchone.return_value = {
            "business_account_id": "business-unit-1", "password_hash": _password_hash(password),
        }
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/auth/login",
            {"Content-Length": str(len(body))}, body,
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        response = handler.responses[0][1]
        self.assertEqual(handler.responses[0][0], 200)
        self.assertEqual(response["expiresInSeconds"], 3600)
        self.assertTrue(response["refreshToken"])
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            self.assertEqual(self.api.actor(_handler(
                self.api.Handler, "/", {"Authorization": "Bearer " + response["accessToken"]}
            )), "business-unit-1")
        update_sql, update_args = cursor.execute.call_args_list[1].args
        self.assertIn("refresh_token_hash", update_sql)
        self.assertEqual(update_args[0], self.api._refresh_hash(response["refreshToken"]))
        self.assertNotIn(response["refreshToken"], repr(update_args))
        connection.commit.assert_called_once()

    def test_withdrawal_records_pending_settlement_without_deleting_account(self):
        cursor = Mock()
        cursor.fetchone.side_effect = [{"business_account_id": "business-unit-1"}, None]
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/account/withdraw",
            {"Authorization": "Bearer " + self._token()},
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        handler.send_json.assert_called_once_with(202, {"status": "PENDING_SETTLEMENT"})
        sqls = [call.args[0] for call in cursor.execute.call_args_list]
        self.assertTrue(any("INSERT INTO account_withdrawals" in sql for sql in sqls))
        self.assertTrue(any("WITHDRAWAL_PENDING" in sql for sql in sqls))
        self.assertFalse(any("DELETE" in sql.upper() for sql in sqls))
        connection.commit.assert_called_once()


class DashboardApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _load_module(
            "dashboard_unit_under_test",
            "dashboard/server.py",
            env_path="/opt/tkb-v2/dashboard/.env",
        )

    def _login(
        self, username="dashboard-unit", password="unit-dashboard-password", *,
        client_ip="127.0.0.1", clear_failures=True,
    ):
        if clear_failures:
            self.api._dashboard_login_clear_failures("127.0.0.1")
        body = json.dumps({"username": username, "password": password}).encode("utf-8")
        handler = _handler(
            self.api.Handler, self.api.DASHBOARD_LOGIN_PATH,
            {"Content-Length": str(len(body)), "X-Forwarded-Proto": "https"}, body,
        )
        handler.client_address = (client_ip, 12345)
        return handler

    def _dashboard_auth_environment(self, password="unit-dashboard-password", stores="store-public-unit"):
        return {
            "DASHBOARD_JWT_SECRET": TEST_SECRET,
            "DASHBOARD_ADMIN_USERNAME": "dashboard-unit",
            "DASHBOARD_ADMIN_PASSWORD_HASH": _password_hash(password),
            "DASHBOARD_ADMIN_STORE_PUBLIC_IDS": stores,
        }

    def test_admin_login_issues_short_lived_token_accepted_by_aggregate_route(self):
        handler = self._login()
        with patch.dict(os.environ, self._dashboard_auth_environment(), clear=False):
            handler.do_POST()
            status, response = handler.responses[0]
            self.assertEqual(status, 200)
            self.assertEqual(response["tokenType"], "Bearer")
            self.assertEqual(response["expiresIn"], 900)
            self.assertEqual(response["storePublicIds"], ["store-public-unit"])
            self.assertNotIn("password", response)
            claims = _decode_jwt_segment(response["accessToken"].split(".")[1])
            self.assertEqual(claims["role"], "dashboard_admin")
            self.assertEqual(claims["scope"], ["coupon_aggregate:read"])
            self.assertEqual(claims["store_public_ids"], ["store-public-unit"])
            self.assertEqual(claims["exp"] - claims["iat"], 900)
            self.assertTrue(claims["jti"])
            self.assertEqual(
                self.api.dashboard_actor({"Authorization": "Bearer " + response["accessToken"]}),
                {"store-public-unit"},
            )
            with patch.object(self.api.time, "time", return_value=claims["exp"]):
                with self.assertRaises(ValueError):
                    self.api.dashboard_actor({"Authorization": "Bearer " + response["accessToken"]})

            aggregate = _handler(
                self.api.Handler,
                "/api/v1/dashboard/stores/store-public-unit/coupons/aggregate",
                {"Authorization": "Bearer " + response["accessToken"]},
            )
            with patch.object(self.api, "query_ro", side_effect=[[['internal-ref']], []]) as query_ro:
                aggregate.do_GET()
        self.assertEqual(aggregate.responses[0][0], 200)
        self.assertEqual(aggregate.responses[0][1], {"coupons": []})
        self.assertEqual(query_ro.call_count, 2)

    def test_admin_login_injects_wallet_read_scope_only_for_server_allowlisted_stores(self):
        env = self._dashboard_auth_environment()
        env["DASHBOARD_ADMIN_WALLET_READ_STORE_PUBLIC_IDS"] = "store-public-unit"
        handler = self._login()
        with patch.dict(os.environ, env, clear=False):
            handler.do_POST()
        self.assertEqual(handler.responses[0][0], 200)
        claims = _decode_jwt_segment(handler.responses[0][1]["accessToken"].split(".")[1])
        self.assertIn("wallet:read", claims["scope"])
        self.assertNotIn("wallet:write", claims["scope"])
        self.assertEqual(claims["wallet_read_store_public_ids"], ["store-public-unit"])

        env["DASHBOARD_ADMIN_WALLET_READ_STORE_PUBLIC_IDS"] = "outside-store"
        invalid_allowlist_login = self._login()
        with patch.dict(os.environ, env, clear=False):
            invalid_allowlist_login.do_POST()
        invalid_claims = _decode_jwt_segment(
            invalid_allowlist_login.responses[0][1]["accessToken"].split(".")[1]
        )
        self.assertNotIn("wallet:read", invalid_claims["scope"])
        self.assertEqual(invalid_claims["wallet_read_store_public_ids"], [])

    def test_admin_login_wrong_password_is_generic_and_never_queries_database(self):
        handler = self._login(password="incorrect-password")
        with patch.dict(os.environ, self._dashboard_auth_environment(), clear=False):
            with patch.object(self.api, "query_ro") as query_ro:
                handler.do_POST()
        self.assertEqual(handler.responses[0], (401, {"error": "unauthorized"}))
        query_ro.assert_not_called()

        unknown_user = self._login(username="unknown-dashboard-user")
        with patch.dict(os.environ, self._dashboard_auth_environment(), clear=False):
            unknown_user.do_POST()
        self.assertEqual(unknown_user.responses[0], handler.responses[0])

    def test_admin_login_requires_loopback_https_proxy_before_credentials(self):
        handler = self._login()
        handler.client_address = ("192.0.2.10", 12345)
        handler.headers.pop("X-Forwarded-Proto")
        with patch.dict(os.environ, self._dashboard_auth_environment(), clear=False):
            handler.do_POST()
        self.assertEqual(handler.responses[0], (403, {"error": "secure_transport_required"}))

    def test_admin_login_fails_closed_when_secret_or_allowlist_is_missing(self):
        handler = self._login()
        missing = {
            "DASHBOARD_JWT_SECRET": "",
            "DASHBOARD_ADMIN_USERNAME": "",
            "DASHBOARD_ADMIN_PASSWORD_HASH": "",
            "DASHBOARD_ADMIN_STORE_PUBLIC_IDS": "",
        }
        with patch.dict(os.environ, missing, clear=False):
            handler.do_POST()
        self.assertEqual(handler.responses[0], (503, {"error": "auth_unavailable"}))

    def test_admin_login_rejects_invalid_payload_and_limits_repeated_failures(self):
        malformed = _handler(
            self.api.Handler, self.api.DASHBOARD_LOGIN_PATH,
            {"Content-Length": "2", "X-Forwarded-Proto": "https"}, b"{}",
        )
        malformed.do_POST()
        self.assertEqual(malformed.responses[0], (400, {"error": "invalid_request"}))

        oversized = _handler(
            self.api.Handler, self.api.DASHBOARD_LOGIN_PATH,
            {"Content-Length": str(self.api.DASHBOARD_LOGIN_MAX_BODY_BYTES + 1),
             "X-Forwarded-Proto": "https"}, b"{}",
        )
        oversized.do_POST()
        self.assertEqual(oversized.responses[0], (400, {"error": "invalid_request"}))

        self.api._dashboard_login_clear_failures("127.0.0.1")
        with patch.dict(os.environ, self._dashboard_auth_environment(), clear=False):
            for _ in range(self.api.DASHBOARD_LOGIN_MAX_FAILURES):
                failed = self._login(password="incorrect-password", clear_failures=False)
                failed.do_POST()
                self.assertEqual(failed.responses[0][0], 401)
            blocked = self._login(password="unit-dashboard-password", clear_failures=False)
            blocked.do_POST()
        self.assertEqual(blocked.responses[0], (429, {"error": "too_many_attempts"}))
        self.api._dashboard_login_clear_failures("127.0.0.1")

    def test_admin_login_allowlist_is_server_configured_and_not_client_supplied(self):
        body = json.dumps({
            "username": "dashboard-unit", "password": "unit-dashboard-password",
            "store_public_ids": ["attacker-store"],
        }).encode("utf-8")
        handler = _handler(
            self.api.Handler, self.api.DASHBOARD_LOGIN_PATH,
            {"Content-Length": str(len(body)), "X-Forwarded-Proto": "https"}, body,
        )
        with patch.dict(os.environ, self._dashboard_auth_environment(stores="server-store"), clear=False):
            handler.do_POST()
        self.assertEqual(handler.responses[0][0], 400)

    def test_dashboard_preview_cors_requires_exact_https_origin_and_restricts_preflight(self):
        origin = "https://dashboard-preview.example.test"
        preflight = _handler(
            self.api.Handler,
            "/api/v1/dashboard/auth/login",
            {"Origin": origin, "Access-Control-Request-Method": "POST",
             "Access-Control-Request-Headers": "content-type, idempotency-key"},
        )
        preflight.command = "OPTIONS"
        preflight.send_response = Mock()
        preflight.send_header = Mock()
        preflight.end_headers = Mock()
        preflight._send = self.api.Handler._send.__get__(preflight, self.api.Handler)
        with patch.dict(os.environ, {"DASHBOARD_ALLOWED_ORIGINS": origin}, clear=False):
            preflight.do_OPTIONS()
        self.assertEqual(preflight.send_response.call_args.args, (200,))
        response_headers = {call.args[0]: call.args[1] for call in preflight.send_header.call_args_list}
        self.assertEqual(response_headers["Access-Control-Allow-Origin"], origin)
        self.assertEqual(response_headers["Access-Control-Allow-Methods"], "GET, POST, OPTIONS")
        self.assertEqual(response_headers["Access-Control-Allow-Headers"],
                         "Authorization, Content-Type, Idempotency-Key")
        self.assertEqual(response_headers["Vary"], "Origin")

        denied = _handler(
            self.api.Handler,
            "/api/v1/dashboard/auth/login",
            {"Origin": "https://attacker.example.test", "Access-Control-Request-Method": "POST"},
        )
        with patch.dict(os.environ, {"DASHBOARD_ALLOWED_ORIGINS": origin}, clear=False):
            denied.do_OPTIONS()
        self.assertEqual(denied.responses[0], (403, {"error": "cors_origin_not_allowed"}))

        insecure = _handler(
            self.api.Handler,
            "/api/v1/dashboard/auth/login",
            {"Origin": "http://dashboard-preview.example.test", "Access-Control-Request-Method": "POST"},
        )
        with patch.dict(os.environ, {"DASHBOARD_ALLOWED_ORIGINS": "http://dashboard-preview.example.test"}, clear=False):
            insecure.do_OPTIONS()
        self.assertEqual(insecure.responses[0], (403, {"error": "cors_origin_not_allowed"}))

    def test_admin_token_cannot_access_store_outside_configured_allowlist(self):
        handler = self._login()
        with patch.dict(os.environ, self._dashboard_auth_environment(stores="other-store"), clear=False):
            handler.do_POST()
            token = handler.responses[0][1]["accessToken"]
            aggregate = _handler(
                self.api.Handler,
                "/api/v1/dashboard/stores/store-public-unit/coupons/aggregate",
                {"Authorization": "Bearer " + token},
            )
            with patch.object(self.api, "query_ro") as query_ro:
                aggregate.do_GET()
        self.assertEqual(aggregate.responses[0], (404, {
            "code": "NOT_FOUND", "message": "매장을 찾을 수 없습니다."
        }))
        query_ro.assert_not_called()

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

    def test_public_coupon_list_is_unauthenticated_and_excludes_internal_fields(self):
        handler = _handler(self.api.Handler, "/api/public/coupons")
        coupon = {
            "id": "123e4567-e89b-12d3-a456-426614174000", "title": "Unit", "status": "published",
            "image_url": None, "video_url": None, "thumbnail_url": None, "discount_type": "AMOUNT",
            "discount_value": 500, "expires_at": "2027-02-01", "issued_count": 4,
            "claimed_count": 1, "store_name": "Unit Store", "rules": {"minimumPurchase": 1000},
        }
        with patch.object(self.api, "query_ro", return_value=[[json.dumps(coupon)]]) as query_ro:
            handler.do_GET()
        self.assertEqual(handler.responses[0], (200, {"coupons": [coupon]}))
        query = query_ro.call_args.args[0]
        self.assertIn("status = 'published'", query)
        self.assertIn("store_name", query)
        self.assertNotIn("merchant_ref", coupon)
        with patch.object(self.api, "query_ro", return_value=[]) as query_ro:
            empty = _handler(self.api.Handler, "/api/public/coupons")
            empty.do_GET()
        self.assertEqual(empty.responses[0], (200, {"coupons": []}))

    def test_dashboard_coupon_route_rejects_missing_bearer_without_database_call(self):
        handler = _handler(self.api.Handler, "/api/v1/dashboard/stores/store-path/coupons")
        with patch.object(self.api, "query_ro") as query_ro:
            handler.do_GET()
        handler._send.assert_called_once_with(
            401, {"code": "UNAUTHORIZED", "message": "인증이 필요합니다."}
        )
        query_ro.assert_not_called()

    def test_dashboard_coupon_route_checks_owner_then_returns_read_only_coupons(self):
        token = _jwt({"role": "business", "sub": "business-unit-1", "exp": int(time.time()) + 300})
        handler = _handler(
            self.api.Handler, "/api/v1/dashboard/stores/store-path/coupons",
            {"Authorization": "Bearer " + token, "X-Merchant-Ref": "forged-ref"},
        )
        coupon = {"couponPublicId": "coupon-1", "storePublicId": "store-path", "title": "Unit", "rulesJson": {"regions": ["서울"]}}
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "query_ro", side_effect=[[['internal-ref']], [[json.dumps(coupon)]]]) as query_ro:
                handler.do_GET()
        handler._send.assert_called_once_with(200, {"coupons": [coupon]})
        owner_sql = query_ro.call_args_list[0].args[0]
        coupon_sql = query_ro.call_args_list[1].args[0]
        self.assertIn("business-unit-1".encode().hex(), owner_sql)
        self.assertIn("store-path".encode().hex(), owner_sql)
        self.assertIn("store_ownerships", owner_sql)
        self.assertIn("internal-ref".encode().hex(), coupon_sql)
        self.assertIn("rules_json", coupon_sql)
        self.assertNotIn("merchant_ref", str(coupon))
        self.assertNotIn("id", coupon)
        self.assertNotIn("forged-ref", owner_sql + coupon_sql)
        self.assertTrue(all(call.args[0].lstrip().startswith("SELECT") for call in query_ro.call_args_list))

    def test_dashboard_route_hides_store_not_owned_by_jwt_subject(self):
        token = _jwt({"role": "business", "sub": "business-unit-1", "exp": int(time.time()) + 300})
        handler = _handler(
            self.api.Handler, "/api/v1/dashboard/stores/store-path/coupons",
            {"Authorization": "Bearer " + token},
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "query_ro", return_value=[]) as query_ro:
                handler.do_GET()
        handler._send.assert_called_once_with(
            404, {"code": "NOT_FOUND", "message": "매장을 찾을 수 없습니다."}
        )
        query_ro.assert_called_once()

    def test_coupon_aggregate_requires_dashboard_scope_and_store_allowlist(self):
        store_id = "store-public-unit"
        coupon_id = "123e4567-e89b-12d3-a456-426614174004"
        token = _jwt({
            "role": "dashboard_admin", "scope": ["coupon_aggregate:read"],
            "store_public_ids": [store_id], "exp": int(time.time()) + 300,
        })
        aggregate = {
            "couponPublicId": coupon_id, "title": "Unit", "status": "published",
            "claimsCount": 2, "redeemedCount": 1, "aggregatedAt": "2027-01-01T04:00:00.000000Z",
        }
        handler = _handler(
            self.api.Handler,
            f"/api/v1/dashboard/stores/{store_id}/coupons/aggregate",
            {"Authorization": "Bearer " + token},
        )
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "query_ro", side_effect=[[['internal-ref']], [[json.dumps(aggregate)]]]) as query_ro:
                handler.do_GET()
        self.assertEqual(handler.responses[0], (200, {"coupons": [aggregate]}))
        self.assertIn("store_ownerships", query_ro.call_args_list[0].args[0])
        self.assertIn("LEFT JOIN coupon_claims", query_ro.call_args_list[1].args[0])
        self.assertIn("CAST(COUNT(cc.id) AS UNSIGNED)", query_ro.call_args_list[1].args[0])
        self.assertIn("AS UNSIGNED)", query_ro.call_args_list[1].args[0])

        denied = _handler(
            self.api.Handler,
            f"/api/v1/dashboard/stores/{store_id}/coupons/aggregate",
            {"Authorization": "Bearer " + _jwt({
                "role": "dashboard_admin", "scope": [], "store_public_ids": [store_id],
                "exp": int(time.time()) + 300,
            })},
        )
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "query_ro") as query_ro:
                denied.do_GET()
        self.assertEqual(denied.responses[0][0], 401)
        query_ro.assert_not_called()

        unlisted = _handler(
            self.api.Handler,
            f"/api/v1/dashboard/stores/{store_id}/coupons/aggregate",
            {"Authorization": "Bearer " + _jwt({
                "role": "dashboard_admin", "scope": ["coupon_aggregate:read"],
                "store_public_ids": ["other-store"], "exp": int(time.time()) + 300,
            })},
        )
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "query_ro") as query_ro:
                unlisted.do_GET()
        self.assertEqual(unlisted.responses[0][0], 404)
        query_ro.assert_not_called()

    def test_membership_registration_keeps_expiry_null_when_signup_date_is_unknown(self):
        token = _jwt({
            "role": "dashboard_admin", "scope": ["membership:write"],
            "membership_write_store_public_ids": ["store-public-unit"],
            "exp": int(time.time()) + 300,
        })
        body = json.dumps({"signupAt": None, "promotionDays": 45}).encode()
        handler = _handler(
            self.api.Handler, "/api/v1/dashboard/memberships/business/business-unit-1",
            {"Authorization": "Bearer " + token, "Content-Length": str(len(body))}, body,
        )
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "_write_membership", return_value=(200, {
                "memberType": "business", "memberId": "business-unit-1", "signup_at": None,
                "promotion_days": 45, "promotion_expires_at": None,
            })) as writer:
                handler.do_POST()
        self.assertEqual(handler.responses[0][1]["promotion_expires_at"], None)
        self.assertEqual(writer.call_args.args,
                         ("business", "business-unit-1", None, 45, None, ["store-public-unit"]))

    def test_membership_registration_fails_closed_without_scope_or_store_allowlist(self):
        body = json.dumps({"signupAt": "2027-01-01T00:00:00Z", "promotionDays": 30}).encode()
        for scope, allowlist in (([], ["store-public-unit"]), (["membership:write"], [])):
            claims = {
                "role": "dashboard_admin", "scope": scope,
                "membership_write_store_public_ids": allowlist,
                "exp": int(time.time()) + 300,
            }
            handler = _handler(
                self.api.Handler, "/api/v1/dashboard/memberships/business/business-unit-1",
                {"Authorization": "Bearer " + _jwt(claims), "Content-Length": str(len(body))}, body,
            )
            with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
                with patch.object(self.api, "_write_membership") as writer:
                    handler.do_POST()
            self.assertEqual(handler.responses, [(403, {"error": "forbidden"})])
            writer.assert_not_called()

    def test_unknown_route_returns_not_found_without_query(self):
        handler = _handler(self.api.Handler, "/api/unknown")
        with patch.object(self.api, "query_ro") as query_ro:
            handler.do_GET()
        handler._send.assert_called_once_with(404, {"ok": False, "error": "not_found"})
        query_ro.assert_not_called()


if __name__ == "__main__":
    unittest.main()
