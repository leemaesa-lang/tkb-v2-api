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

    def test_public_region_catalogue_has_exact_wrapper_and_parent_level_filters(self):
        handler = _handler(self.api.Handler, "/api/v1/regions?parentCode=1100000000&level=3")
        cursor = Mock()
        cursor.fetchall.return_value = [
            {"region_code": "1100000001", "parent_region_code": "1100000000",
             "sido_name": "서울특별시", "sigungu_name": "종로구", "dong_name": "청운동", "is_active": 1},
            {"region_code": "1100000002", "parent_region_code": None,
             "sido_name": "서울특별시", "sigungu_name": "중구", "dong_name": "", "is_active": 1},
        ]
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.object(self.api, "db", return_value=connection):
            handler.do_GET()
        self.assertEqual(handler.responses[0], (200, {"regions": [{
            "regionCode": "1100000001", "parentRegionCode": "1100000000",
            "codeSystem": "MOIS_ADMIN_DONG", "level": 3,
            "sidoName": "서울특별시", "sigunguName": "종로구", "dongName": "청운동",
            "isActive": True,
        }]}))
        self.assertIn("code_system='MOIS_ADMIN_DONG'", cursor.execute.call_args.args[0])
        self.assertIn("is_active=1", cursor.execute.call_args.args[0])
        self.assertIn("CHAR_LENGTH(region_code)=10", cursor.execute.call_args.args[0])
        self.assertIn("REGEXP BINARY '^[0-9]{10}$'", cursor.execute.call_args.args[0])
        self.assertNotIn("Authorization", handler.headers)
        connection.commit.assert_called_once()

    def test_address_search_fails_closed_without_server_juso_key(self):
        handler = _handler(self.api.Handler, "/api/v1/addresses/search?keyword=서울")
        with patch.dict(os.environ, {"JUSO_API_KEY": ""}, clear=True):
            with patch.object(self.api.urllib.request, "urlopen") as urlopen:
                with patch.object(self.api, "db") as db:
                    handler.do_GET()
        self.assertEqual(handler.responses, [(503, {"error": {
            "code": "ADDRESS_PROVIDER_NOT_CONFIGURED", "message": "주소 검색 서비스 설정이 없습니다."
        }})])
        urlopen.assert_not_called()
        db.assert_not_called()

    def test_address_search_maps_only_verified_provider_codes_and_returns_nullable_fields(self):
        handler = _handler(self.api.Handler, "/api/v1/addresses/search?keyword=주소&page=1&pageSize=20")
        provider = {
            "results": {
                "common": {"errorCode": "0", "totalCount": "1"},
                "juso": [{
                    "roadAddr": "도로명 주소", "roadAddrPart1": "도로명 기본 주소", "roadAddrPart2": "",
                    "jibunAddr": "지번 주소", "zipNo": "00000", "siNm": "시도", "sggNm": "",
                    "emdNm": "동", "admCd": "opaque-provider-code", "rnMgtSn": "", "bdMgtSn": None,
                }],
            },
        }
        response = io.BytesIO(json.dumps(provider).encode("utf-8"))
        cursor = Mock()
        cursor.fetchall.return_value = [{"source_code": "opaque-provider-code", "region_code": "0123456789"}]
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, {"JUSO_API_KEY": "unit-only-key"}, clear=True):
            with patch.object(self.api.urllib.request, "urlopen", return_value=response):
                with patch.object(self.api, "db", return_value=connection):
                    handler.do_GET()
        status, body = handler.responses[0]
        self.assertEqual(status, 200)
        self.assertEqual(body["items"][0]["providerAdmCd"], "opaque-provider-code")
        self.assertEqual(body["items"][0]["regionCode"], "0123456789")
        self.assertEqual(body["items"][0]["regionMappingStatus"], "MAPPED")
        self.assertIsNone(body["items"][0]["roadAddressExtra"])
        self.assertIsNone(body["items"][0]["roadCode"])
        self.assertIsNone(body["items"][0]["buildingManagementNumber"])
        mapping_sql = cursor.execute.call_args.args[0]
        self.assertIn("mapping.is_verified=1", mapping_sql)
        self.assertIn("mapping.valid_from<=CURRENT_TIMESTAMP(6)", mapping_sql)
        self.assertIn("mapping.valid_to>CURRENT_TIMESTAMP(6)", mapping_sql)
        self.assertIn("JOIN region_master AS destination", mapping_sql)
        self.assertIn("destination.is_active=1", mapping_sql)
        self.assertIn("CHAR_LENGTH(destination.region_code)=10", mapping_sql)
        self.assertEqual(cursor.execute.call_args.args[1][0], "JUSO_ADM_CD")
        connection.commit.assert_called_once()

    def test_address_search_keeps_ambiguous_verified_mappings_unmapped(self):
        handler = _handler(self.api.Handler, "/api/v1/addresses/search?keyword=주소")
        provider = {"results": {
            "common": {"errorCode": "0", "totalCount": "1"},
            "juso": [{
                "roadAddr": "도로명", "roadAddrPart1": "기본", "roadAddrPart2": "",
                "jibunAddr": "지번", "zipNo": "00000", "siNm": "시도", "sggNm": "",
                "emdNm": "동", "admCd": "opaque-ambiguous-code", "rnMgtSn": "", "bdMgtSn": "",
            }],
        }}
        cursor = Mock()
        cursor.fetchall.return_value = [
            {"source_code": "opaque-ambiguous-code", "region_code": "0123456789"},
            {"source_code": "opaque-ambiguous-code", "region_code": "9876543210"},
        ]
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, {"JUSO_API_KEY": "unit-only-key"}, clear=True):
            with patch.object(self.api.urllib.request, "urlopen", return_value=io.BytesIO(json.dumps(provider).encode())):
                with patch.object(self.api, "db", return_value=connection):
                    handler.do_GET()
        item = handler.responses[0][1]["items"][0]
        self.assertIsNone(item["regionCode"])
        self.assertEqual(item["regionMappingStatus"], "UNMAPPED")
        mapping_sql = cursor.execute.call_args.args[0]
        self.assertIn("mapping.is_verified=1", mapping_sql)
        self.assertIn("mapping.valid_to IS NULL OR mapping.valid_to>CURRENT_TIMESTAMP(6)", mapping_sql)
        self.assertIn("destination.is_active=1", mapping_sql)

    def test_address_search_keeps_unverified_mapping_unmapped(self):
        handler = _handler(self.api.Handler, "/api/v1/addresses/search?keyword=주소")
        provider = {"results": {
            "common": {"errorCode": "0", "totalCount": "1"},
            "juso": [{
                "roadAddr": "도로명", "roadAddrPart1": "기본", "roadAddrPart2": "",
                "jibunAddr": "지번", "zipNo": "00000", "siNm": "시도", "sggNm": "",
                "emdNm": "동", "admCd": "opaque-unverified-code", "rnMgtSn": "", "bdMgtSn": "",
            }],
        }}
        cursor = Mock(); cursor.fetchall.return_value = []
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, {"JUSO_API_KEY": "unit-only-key"}, clear=True):
            with patch.object(self.api.urllib.request, "urlopen", return_value=io.BytesIO(json.dumps(provider).encode())):
                with patch.object(self.api, "db", return_value=connection):
                    handler.do_GET()
        item = handler.responses[0][1]["items"][0]
        self.assertIsNone(item["regionCode"])
        self.assertEqual(item["regionMappingStatus"], "UNMAPPED")
        self.assertIn("mapping.is_verified=1", cursor.execute.call_args.args[0])
        self.assertEqual(cursor.execute.call_args.args[1][0], "JUSO_ADM_CD")

    def test_address_search_rejects_unapproved_parameters_before_provider_call(self):
        handler = _handler(self.api.Handler, "/api/v1/addresses/search?keyword=주소&confmKey=client-value")
        with patch.dict(os.environ, {"JUSO_API_KEY": "unit-only-key"}, clear=True):
            with patch.object(self.api.urllib.request, "urlopen") as urlopen:
                handler.do_GET()
        self.assertEqual(handler.responses, [(400, {"error": "invalid_request"})])
        urlopen.assert_not_called()

    def test_public_category_catalogue_has_exact_wrapper_and_ordered_active_queries(self):
        handler = _handler(self.api.Handler, "/api/v1/categories")
        cursor = Mock()
        cursor.fetchall.side_effect = [
            [{"category_code": "food", "category_name": "식음료"}],
            [{"category_code": "food", "subcategory_code": "korean", "subcategory_name": "한식"}],
        ]
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.object(self.api, "db", return_value=connection):
            handler.do_GET()
        self.assertEqual(handler.responses[0], (200, {"categories": [{
            "categoryCode": "food", "categoryName": "식음료",
            "subcategories": [{"subcategoryCode": "korean", "subcategoryName": "한식"}],
        }]}))
        sql = " ".join(call.args[0] for call in cursor.execute.call_args_list)
        self.assertIn("WHERE is_active=1 ORDER BY sort_order, category_code", sql)
        self.assertIn("sm.is_active=1 AND cm.is_active=1", sql)
        connection.commit.assert_called_once()

    def test_staging_access_uses_server_environment_not_client_ip_or_guest_flag(self):
        handler = _handler(
            self.api.Handler, self.api.STAGING_GUEST_PATH,
            {"X-Forwarded-Proto": "https", "X-Real-IP": "182.209.186.56"},
        )
        base = {"APP_ENV": "staging", "DB_NAME": "tkb_v2_staging"}
        with patch.dict(os.environ, base, clear=True):
            self.assertTrue(self.api._staging_guest_request_allowed(handler))
            handler.headers["X-Real-IP"] = "182.209.186.57"
            self.assertTrue(self.api._staging_guest_request_allowed(handler))
            handler.headers["X-Real-IP"] = "182.209.186.56, 10.0.0.1"
            handler.headers["X-Forwarded-Proto"] = "http"
            self.assertTrue(self.api._staging_guest_request_allowed(handler))
        with patch.dict(os.environ, {"APP_ENV": "staging", "DB_NAME": "tkb_biz_dev"}, clear=True):
            self.assertFalse(self.api._staging_guest_request_allowed(handler))
        with patch.dict(os.environ, {"APP_ENV": "production", "DB_NAME": "tkb_v2_staging"}, clear=True):
            self.assertFalse(self.api._staging_guest_request_allowed(handler))

    def test_staging_no_token_actor_is_fixed_and_store_scoped_without_client_ip(self):
        handler = _handler(self.api.Handler, "/api/v1/coupons", {
            "X-Real-IP": "198.51.100.77", "X-Forwarded-Proto": "http",
        })
        with patch.dict(os.environ, {"APP_ENV": "staging", "DB_NAME": "tkb_v2_staging"}, clear=True):
            self.assertEqual(self.api._request_actor(handler), "stg-consumer-0001")
        self.assertEqual(handler._staging_guest_store_public_id, "stg-store-0001")

        wrong_database = _handler(self.api.Handler, "/api/v1/coupons")
        with patch.dict(os.environ, {"APP_ENV": "staging", "DB_NAME": "tkb_biz_dev"}, clear=True):
            with self.assertRaises(self.api.InternalGuestUnavailable):
                self.api._request_actor(wrong_database)

        production = _handler(self.api.Handler, "/api/v1/coupons")
        with patch.dict(os.environ, {"APP_ENV": "production", "DB_NAME": "tkb_v2_staging"}, clear=True):
            with self.assertRaises(ValueError):
                self.api._request_actor(production)

    def test_staging_guest_session_is_disabled_by_default_without_database_access(self):
        handler = _handler(
            self.api.Handler, self.api.STAGING_GUEST_PATH,
            {"X-Forwarded-Proto": "https", "X-Real-IP": "182.209.186.56"},
        )
        with patch.dict(os.environ, {"APP_ENV": "staging", "DB_NAME": "tkb_v2_staging"}, clear=True):
            with patch.object(self.api, "db") as db:
                handler.do_POST()
        handler.send_json.assert_called_once_with(503, {"error": "auth_unavailable"})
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

    def test_consumer_profile_get_returns_null_without_inventing_a_profile(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        handler = _handler(self.api.Handler, "/api/v1/me/profile", {"Authorization": "Bearer " + token})
        cursor = Mock(); cursor.fetchone.return_value = None
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_GET()
        self.assertEqual(handler.responses, [(200, {"profile": None})])
        self.assertIn("WHERE consumer_ref=%s", cursor.execute.call_args.args[0])
        self.assertEqual(cursor.execute.call_args.args[1], ("consumer-unit-1",))
        connection.commit.assert_called_once()

    def test_consumer_profile_save_persists_only_authenticated_profile_fields(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        body = json.dumps({"nickname": "YS", "favoriteRegions": ["1168010100"]}).encode()
        handler = _handler(
            self.api.Handler, "/api/v1/me/profile",
            {"Authorization": "Bearer " + token, "Content-Length": str(len(body))}, body,
        )
        cursor = Mock(); cursor.fetchone.return_value = {
            "nickname": "YS", "favorite_regions_json": '["1168010100"]', "profile_photo_id": None,
        }
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_PUT()
        self.assertEqual(handler.responses, [(200, {"profile": {
            "nickname": "YS", "favoriteRegions": ["1168010100"], "profilePhotoId": None,
        }})])
        sql, params = cursor.execute.call_args_list[0].args
        self.assertIn("INSERT INTO consumer_profiles", sql)
        self.assertEqual(params[0], "consumer-unit-1")
        self.assertEqual(params[1], "YS")
        self.assertEqual(json.loads(params[2]), ["1168010100"])
        connection.commit.assert_called_once()

    def test_consumer_profile_photo_upload_is_image_validated_and_private(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        image = b"\x89PNG\r\n\x1a\nunit-test-image"
        handler = _handler(
            self.api.Handler, "/api/v1/me/profile/photo",
            {"Authorization": "Bearer " + token, "Content-Length": str(len(image)), "Content-Type": "image/png"},
            image,
        )
        cursor = Mock(); cursor.fetchone.return_value = {"profile_photo_id": None}
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_PUT()
        status, response = handler.responses[0]
        self.assertEqual(status, 200)
        self.assertRegex(response["profilePhotoId"], r"^[0-9a-f-]{36}$")
        self.assertIn("INSERT INTO member_profile_photos", cursor.execute.call_args_list[1].args[0])
        self.assertEqual(cursor.execute.call_args_list[1].args[1][3], image)
        self.assertNotIn("http", str(response).lower())
        connection.commit.assert_called_once()

    def test_consumer_profile_photo_rejects_invalid_bytes_without_database_access(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        image = b"not-an-image"
        handler = _handler(
            self.api.Handler, "/api/v1/me/profile/photo",
            {"Authorization": "Bearer " + token, "Content-Length": str(len(image)), "Content-Type": "image/jpeg"},
            image,
        )
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db") as database:
                handler.do_PUT()
        self.assertEqual(handler.responses, [(400, {"error": "invalid_profile_photo"})])
        database.assert_not_called()

    def test_consumer_profile_photo_delete_is_authenticated_and_idempotent(self):
        token = _jwt({"role": "consumer", "consumer_ref": "consumer-unit-1", "exp": int(time.time()) + 300})
        handler = _handler(self.api.Handler, "/api/v1/me/profile/photo", {"Authorization": "Bearer " + token})
        cursor = Mock(); connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_DELETE()
        self.assertEqual(handler.responses, [(200, {"deleted": True})])
        self.assertEqual(cursor.execute.call_count, 2)
        self.assertIn("DELETE FROM member_profile_photos", cursor.execute.call_args_list[1].args[0])
        connection.commit.assert_called_once()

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
            "target_region_code_system": "MOIS_ADMIN_DONG",
            "category_code": "food", "subcategory_code": "korean",
        }
        dto = self.api.public_coupon_dto(row)
        self.assertEqual(dto["region_codes"], ["1168010100", "1168010300"])
        self.assertEqual(dto["targetRegionCodes"], ["1168010100", "1168010300"])
        self.assertEqual(dto["categoryCode"], "food")
        self.assertEqual(dto["subcategoryCode"], "korean")
        self.assertEqual(dto["id"], "coupon-region-1")
        self.assertIsNone(self.api.public_coupon_dto({
            "coupon_public_id": "coupon-unassigned", "title": "Unassigned", "status": "published",
            "target_region_codes": None, "target_region_code_system": None,
        })["region_codes"])
        with self.assertRaises(ValueError):
            self.api.public_coupon_dto({
                "coupon_public_id": "coupon-invalid", "title": "Invalid", "status": "published",
                "target_region_codes": json.dumps(["Gangnam"]),
            })

    def test_public_coupon_dto_preserves_legacy_category_fields_without_taxonomy_guessing(self):
        dto = self.api.public_coupon_dto({
            "coupon_public_id": "coupon-address", "title": "Address", "status": "published",
            "address": "서울특별시 강남구 테헤란로 1, 2층", "store_name": "Unit Store",
            "rules_json": json.dumps({"categoryId": "food", "subCategory": "한식"}),
        })
        self.assertEqual(dto["address"], "서울특별시 강남구 테헤란로 1, 2층")
        self.assertEqual(dto["category_id"], "food")
        self.assertEqual(dto["sub_category"], "한식")
        legacy_unknown = self.api.public_coupon_dto({
            "coupon_public_id": "coupon-invalid-category", "title": "Invalid", "status": "published",
            "rules_json": {"categoryId": "food", "subCategory": "호텔"},
        })
        self.assertEqual(legacy_unknown["category_id"], "food")
        self.assertEqual(legacy_unknown["sub_category"], "호텔")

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

    def test_public_region_catalogue_queries_only_active_ten_digit_codes(self):
        handler = _handler(self.api.Handler, "/api/v1/regions")
        cursor = Mock()
        cursor.fetchall.return_value = [{
            "region_code": "1100000001", "parent_region_code": "1100000000",
            "sido_name": "서울특별시", "sigungu_name": "종로구", "dong_name": "청운동",
            "is_active": 1,
        }]
        connection = self._conn(cursor)
        with patch.object(self.api, "db", return_value=connection):
            handler.do_GET()
        self.assertEqual(handler.responses[0][0], 200)
        sql = cursor.execute.call_args.args[0]
        self.assertIn("is_active=1", sql)
        self.assertIn("CHAR_LENGTH(region_code)=10", sql)
        self.assertIn("REGEXP BINARY '^[0-9]{10}$'", sql)

    def test_public_categories_route_returns_wrapped_active_masters(self):
        handler = _handler(self.api.Handler, "/api/v1/categories")
        cursor = Mock()
        cursor.fetchall.side_effect = [
            [{"category_code": "food", "category_name": "식음료"}],
            [{"category_code": "food", "subcategory_code": "korean", "subcategory_name": "한식"}],
        ]
        connection = self._conn(cursor)
        with patch.object(self.api, "db", return_value=connection):
            handler.do_GET()
        self.assertEqual(handler.responses, [(200, {"categories": [{
            "categoryCode": "food", "categoryName": "식음료",
            "subcategories": [{"subcategoryCode": "korean", "subcategoryName": "한식"}],
        }]})])
        self.assertEqual(cursor.execute.call_count, 2)
        self.assertTrue(all(call.args[0].lstrip().startswith("SELECT") for call in cursor.execute.call_args_list))

    def test_address_search_rejects_unknown_parameters_before_provider_call(self):
        for path in (
            "/api/v1/addresses/search?keyword=주소&extra=value",
            "/api/v1/addresses/search?keyword=주소&keyword=중복",
        ):
            with self.subTest(path=path):
                handler = _handler(self.api.Handler, path)
                with patch.object(self.api, "db") as database:
                    with patch.object(self.api.urllib.request, "urlopen") as urlopen:
                        handler.do_GET()
                self.assertEqual(handler.responses[0][0], 400)
                database.assert_not_called()
                urlopen.assert_not_called()

    def test_juso_search_maps_only_verified_current_codes_and_returns_exact_wrapper(self):
        handler = _handler(self.api.Handler, "/api/v1/addresses/search?keyword=%20%EC%A2%85%EB%A1%9C%20&page=2&pageSize=5")
        provider = {"results": {
            "common": {"errorCode": "0", "totalCount": "2"},
            "juso": [
                {"roadAddr": "도로명", "roadAddrPart1": "기본", "roadAddrPart2": "추가",
                 "jibunAddr": "지번", "zipNo": "03100", "siNm": "서울", "sggNm": "종로구",
                 "emdNm": "청운동", "admCd": "1100000001", "rnMgtSn": "1100000000",
                 "bdMgtSn": "1111010100100010000"},
                {"roadAddr": "다른 주소", "roadAddrPart1": "다른 기본", "roadAddrPart2": "",
                 "jibunAddr": "다른 지번", "zipNo": "03101", "siNm": "서울", "sggNm": "종로구",
                 "emdNm": "효자동", "admCd": "1100000002", "rnMgtSn": "1100000001",
                 "bdMgtSn": "1111010200100010000"},
            ],
        }}
        response = io.BytesIO(json.dumps(provider).encode("utf-8"))
        cursor = Mock()
        cursor.fetchall.return_value = [{"source_code": "1100000001", "region_code": "1100000001"}]
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(self.api.CFG, {"JUSO_API_KEY": "unit-juso-secret"}):
            with patch.object(self.api.urllib.request, "urlopen", return_value=response) as urlopen:
                with patch.object(self.api, "db", return_value=connection):
                    handler.do_GET()
        expected_item = {
            "roadAddress": "도로명", "roadAddressBase": "기본", "roadAddressExtra": "추가",
            "jibunAddress": "지번", "postalCode": "03100", "sidoName": "서울",
            "sigunguName": "종로구", "emdName": "청운동", "providerAdmCd": "1100000001",
            "regionCode": "1100000001", "regionMappingStatus": "MAPPED",
            "roadCode": "1100000000", "buildingManagementNumber": "1111010100100010000",
        }
        expected_unmapped = {
            "roadAddress": "다른 주소", "roadAddressBase": "다른 기본", "roadAddressExtra": None,
            "jibunAddress": "다른 지번", "postalCode": "03101", "sidoName": "서울",
            "sigunguName": "종로구", "emdName": "효자동", "providerAdmCd": "1100000002",
            "regionCode": None, "regionMappingStatus": "UNMAPPED",
            "roadCode": "1100000001", "buildingManagementNumber": "1111010200100010000",
        }
        self.assertEqual(handler.responses, [(200, {
            "items": [expected_item, expected_unmapped], "page": 2, "pageSize": 5, "totalCount": 2,
        })])
        request = urlopen.call_args.args[0]
        self.assertTrue(request.full_url.startswith("https://business.juso.go.kr/addrlink/addrLinkApi.do?"))
        self.assertIn("confmKey=unit-juso-secret", request.full_url)
        self.assertIn("is_verified=1", cursor.execute.call_args.args[0])
        self.assertIn("valid_from<=CURRENT_TIMESTAMP(6)", cursor.execute.call_args.args[0])
        self.assertIn("JOIN region_master AS destination", cursor.execute.call_args.args[0])
        self.assertIn("destination.is_active=1", cursor.execute.call_args.args[0])
        self.assertIn("CHAR_LENGTH(destination.region_code)=10", cursor.execute.call_args.args[0])
        self.assertEqual(cursor.execute.call_args.args[1][0], "JUSO_ADM_CD")
        self.assertNotIn("unit-juso-secret", json.dumps(handler.responses, ensure_ascii=False))

    def test_juso_search_fails_closed_when_key_missing_or_provider_rejects_key(self):
        missing_key = _handler(self.api.Handler, "/api/v1/addresses/search?keyword=road")
        with patch.dict(self.api.CFG, {"JUSO_API_KEY": ""}):
            with patch.dict(os.environ, {"JUSO_API_KEY": ""}, clear=False):
                with patch.object(self.api.urllib.request, "urlopen") as urlopen:
                    missing_key.do_GET()
        self.assertEqual(missing_key.responses[0][0], 503)
        urlopen.assert_not_called()

        rejected = _handler(self.api.Handler, "/api/v1/addresses/search?keyword=road")
        failure = {"results": {"common": {"errorCode": "E0001", "errorMessage": "invalid key"}, "juso": []}}
        with patch.dict(self.api.CFG, {"JUSO_API_KEY": "invalid-unit-key"}):
            with patch.object(self.api.urllib.request, "urlopen", return_value=io.BytesIO(json.dumps(failure).encode())):
                rejected.do_GET()
        self.assertEqual(rejected.responses[0][0], 503)
        self.assertNotIn("invalid-unit-key", json.dumps(rejected.responses))

        timed_out = _handler(self.api.Handler, "/api/v1/addresses/search?keyword=road")
        with patch.dict(self.api.CFG, {"JUSO_API_KEY": "unit-juso-key"}):
            with patch.object(self.api.urllib.request, "urlopen", side_effect=TimeoutError):
                timed_out.do_GET()
        self.assertEqual(timed_out.responses[0][0], 503)
        self.assertNotIn("unit-juso-key", json.dumps(timed_out.responses))

    def test_juso_search_rejects_success_payload_missing_required_address_fields(self):
        handler = _handler(self.api.Handler, "/api/v1/addresses/search?keyword=road")
        payload = {"results": {
            "common": {"errorCode": "0", "totalCount": "1"},
            "juso": [{
                "roadAddrPart1": "도로명 기본", "jibunAddr": "지번", "zipNo": "03100",
                "siNm": "서울", "sggNm": "종로구", "emdNm": "청운동", "admCd": "1100000001",
            }],
        }}
        with patch.dict(self.api.CFG, {"JUSO_API_KEY": "unit-juso-key"}):
            with patch.object(self.api.urllib.request, "urlopen", return_value=io.BytesIO(json.dumps(payload).encode())):
                with patch.object(self.api, "db") as database:
                    handler.do_GET()
        self.assertEqual(handler.responses[0][0], 503)
        database.assert_not_called()
        self.assertNotIn("unit-juso-key", json.dumps(handler.responses))

    def test_business_profile_photo_get_is_authenticated_and_account_scoped(self):
        handler = _handler(
            self.api.Handler, "/api/v1/business/account/profile/photo",
            {"Authorization": "Bearer " + self._token()},
        )
        handler.send_bytes = Mock()
        image = b"\x89PNG\r\n\x1a\nunit-test-image"
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"business_account_id": "business-unit-1"},
            {"content_type": "image/png", "content_bytes": image},
        ]
        connection = self._conn(cursor)
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_GET()
        handler.send_bytes.assert_called_once_with(200, "image/png", image)
        self.assertEqual(cursor.execute.call_args_list[0].args[1], ("business-unit-1",))
        self.assertEqual(cursor.execute.call_args_list[1].args[1], ("business-unit-1",))
        self.assertIn("member_type = 'business'", cursor.execute.call_args_list[1].args[0])
        connection.commit.assert_called_once()

    def test_business_profile_photo_upload_stores_only_authenticated_account_bytes(self):
        image = b"\x89PNG\r\n\x1a\nunit-test-image"
        handler = _handler(
            self.api.Handler, "/api/v1/business/account/profile/photo",
            {"Authorization": "Bearer " + self._token(), "Content-Type": "image/png",
             "Content-Length": str(len(image))}, image,
        )
        cursor = Mock()
        cursor.fetchone.side_effect = [{"business_account_id": "business-unit-1"}, None]
        connection = self._conn(cursor)
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_PUT()
        status, response = handler.responses[0]
        self.assertEqual(status, 200)
        self.assertRegex(response["profilePhotoId"], r"^[0-9a-f-]{36}$")
        sql, params = cursor.execute.call_args_list[2].args
        self.assertIn("INSERT INTO member_profile_photos", sql)
        self.assertEqual(params[1], "business-unit-1")
        self.assertEqual(params[2], "image/png")
        self.assertEqual(params[3], image)
        self.assertEqual(params[4], self.api.hashlib.sha256(image).hexdigest())
        self.assertEqual(params[5], len(image))
        connection.commit.assert_called_once()

    def test_business_profile_photo_rejects_bad_signature_before_database_access(self):
        image = b"not-an-image"
        handler = _handler(
            self.api.Handler, "/api/v1/business/account/profile/photo",
            {"Authorization": "Bearer " + self._token(), "Content-Type": "image/png",
             "Content-Length": str(len(image))}, image,
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db") as database:
                handler.do_PUT()
        self.assertEqual(handler.responses[0][0], 400)
        self.assertEqual(handler.responses[0][1]["code"], "INVALID_PROFILE_PHOTO")
        database.assert_not_called()

    def test_business_profile_photo_rejects_payload_over_five_mib_before_database_access(self):
        handler = _handler(
            self.api.Handler, "/api/v1/business/account/profile/photo",
            {"Authorization": "Bearer " + self._token(), "Content-Type": "image/png",
             "Content-Length": str(self.api.MAX_PROFILE_PHOTO_BYTES + 1)},
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db") as database:
                handler.do_PUT()
        self.assertEqual(handler.responses[0][0], 400)
        self.assertEqual(handler.responses[0][1]["code"], "INVALID_PROFILE_PHOTO")
        database.assert_not_called()

    def test_business_profile_photo_delete_is_account_bound_and_idempotent(self):
        handler = _handler(
            self.api.Handler, "/api/v1/business/account/profile/photo",
            {"Authorization": "Bearer " + self._token()},
        )
        cursor = Mock()
        cursor.fetchone.return_value = {"business_account_id": "business-unit-1"}
        connection = self._conn(cursor)
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_DELETE()
        self.assertEqual(handler.responses, [(200, {"deleted": True})])
        sql, params = cursor.execute.call_args_list[1].args
        self.assertIn("DELETE FROM member_profile_photos", sql)
        self.assertEqual(params, ("business-unit-1",))
        connection.commit.assert_called_once()

    def test_business_profile_photo_missing_auth_fails_before_database_access(self):
        handler = _handler(self.api.Handler, "/api/v1/business/account/profile/photo")
        with patch.object(self.api, "db") as database:
            handler.do_GET()
        self.assertEqual(handler.responses[0][0], 401)
        database.assert_not_called()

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

    def test_business_registration_requires_staging_gate_and_accepted_source_ip(self):
        body = json.dumps({"email": "new@example.test", "password": "unit-only-password"}).encode()
        headers = {
            "Content-Length": str(len(body)), "X-Forwarded-Proto": "https",
            "X-Real-IP": "182.209.186.56",
        }
        denied = _handler(self.api.Handler, "/api/v1/business/auth/register", {
            **headers, "Authorization": "Bearer unexpected",
        }, body)
        with patch.object(self.api, "db") as database:
            denied.do_POST()
        self.assertEqual(denied.responses[0][0], 401)
        database.assert_not_called()

        denied = _handler(self.api.Handler, "/api/v1/business/auth/register", {
            **headers, "X-Real-IP": "198.51.100.9",
        }, body)
        with patch.dict(os.environ, {
            "APP_ENV": "staging", "STAGING_BUSINESS_REGISTRATION_ENABLED": "true",
            "STAGING_GUEST_ENABLED": "true",
        }, clear=False):
            with patch.dict(self.api.CFG, {"DB_NAME": "tkb_v2_staging"}):
                with patch.object(self.api, "db") as database:
                    denied.do_POST()
        self.assertEqual(denied.responses[0][0], 201)
        database.assert_called_once()

    def test_business_registration_inserts_only_account_with_pbkdf2_password_hash(self):
        body = json.dumps({"email": "  owner@example.test ", "password": "unit-only-password"}).encode()
        handler = _handler(self.api.Handler, "/api/v1/business/auth/register", {
            "Content-Length": str(len(body)), "X-Forwarded-Proto": "https",
            "X-Real-IP": "182.209.186.56",
        }, body)
        cursor = Mock()
        connection = self._conn(cursor)
        with patch.dict(os.environ, {
            "APP_ENV": "staging", "STAGING_BUSINESS_REGISTRATION_ENABLED": "true",
            "STAGING_GUEST_ENABLED": "true",
        }, clear=False):
            with patch.dict(self.api.CFG, {"DB_NAME": "tkb_v2_staging"}):
                with patch.object(self.api, "db", return_value=connection):
                    handler.do_POST()
        status, response = handler.responses[0]
        self.assertEqual(status, 201)
        self.assertEqual(response["status"], "ACTIVE")
        sql, params = cursor.execute.call_args.args
        self.assertIn("INSERT INTO business_accounts", sql)
        self.assertEqual(params[0], response["businessAccountId"])
        self.assertEqual(params[1], "owner@example.test")
        self.assertRegex(params[2], r"^pbkdf2_sha256\$310000\$")
        self.assertNotEqual(params[2], "unit-only-password")
        self.assertNotIn("store_ownerships", sql)
        self.assertNotIn("unit-only-password", json.dumps(handler.responses))
        connection.commit.assert_called_once()

    def test_store_creation_requires_bearer_and_validates_master_codes(self):
        body = json.dumps({
            "name": "단위 매장", "businessNumber": "123-45-67890", "phone": "02-1234-5678",
            "regionCode": "1111051500", "categoryCode": "food", "subcategoryCode": "unknown",
        }).encode()
        missing_auth = _handler(self.api.Handler, "/api/v1/business/stores", {
            "Content-Length": str(len(body)),
        }, body)
        with patch.object(self.api, "db") as database:
            missing_auth.do_POST()
        self.assertEqual(missing_auth.responses[0][0], 401)
        database.assert_not_called()

        invalid_master = _handler(self.api.Handler, "/api/v1/business/stores", {
            "Authorization": "Bearer " + self._token(), "Content-Length": str(len(body)),
        }, body)
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"business_account_id": "business-unit-1"}, {"region_code": "1111051500"}, None,
        ]
        connection = self._conn(cursor)
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                invalid_master.do_POST()
        self.assertEqual(invalid_master.responses[0][0], 400)
        self.assertEqual(cursor.execute.call_count, 3)
        self.assertFalse(any("INSERT INTO store_ownerships" in call.args[0]
                             for call in cursor.execute.call_args_list))
        connection.rollback.assert_called_once()

    def test_store_creation_maps_verified_master_codes_and_server_owned_identifier(self):
        body = json.dumps({
            "name": "단위 매장", "businessNumber": "123-45-67890", "phone": "02-1234-5678",
            "administrativeCode": "1168010100", "regionCode": "1111051500",
            "categoryCode": "food", "subcategoryCode": "korean",
            "roadAddress": "서울특별시 종로구 청운동", "latitude": 37.58, "longitude": 126.97,
            "locationConfirmed": True,
        }).encode()
        handler = _handler(self.api.Handler, "/api/v1/business/stores", {
            "Authorization": "Bearer " + self._token(), "Content-Length": str(len(body)),
        }, body)
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"business_account_id": "business-unit-1"}, {"region_code": "1111051500"},
            {"category_code": "food"},
        ]
        connection = self._conn(cursor)
        server_store_id = "store-server-generated"
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api.uuid, "uuid4", return_value=server_store_id):
                with patch.object(self.api, "db", return_value=connection):
                    handler.do_POST()
        status, response = handler.responses[0]
        self.assertEqual(status, 201)
        self.assertEqual(response["storePublicId"], server_store_id)
        self.assertEqual(response["regionCode"], "1111051500")
        self.assertEqual(response["administrativeCode"], "1168010100")
        self.assertEqual(response["categoryCode"], "food")
        self.assertEqual(response["subcategoryCode"], "korean")
        region_sql, region_params = cursor.execute.call_args_list[1].args
        self.assertIn("code_system='MOIS_ADMIN_DONG'", region_sql)
        self.assertEqual(region_params, ("1111051500",))
        category_sql, category_params = cursor.execute.call_args_list[2].args
        self.assertIn("category_master", category_sql)
        self.assertIn("subcategory_master", category_sql)
        self.assertEqual(category_params, ("food", "korean"))
        insert_sql, insert_params = cursor.execute.call_args_list[3].args
        self.assertIn("region_code_system", insert_sql)
        self.assertIn("'MOIS_ADMIN_DONG'", insert_sql)
        self.assertIn("administrative_code", insert_sql)
        self.assertEqual(insert_sql.count("%s"), len(insert_params))
        self.assertEqual(insert_params[0:4], (server_store_id, "business-unit-1", server_store_id, "단위 매장"))
        self.assertEqual(insert_params[-3:], ("1111051500", "food", "korean"))
        connection.commit.assert_called_once()

    def test_staging_guest_store_list_is_limited_to_fixed_account_and_supports_its_stores(self):
        secret = TEST_SECRET
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": secret}, clear=False):
            token = self.api._issue_access_token(
                self.api.STAGING_GUEST_BUSINESS_ACCOUNT_ID,
                staging_guest_store_public_id=self.api.STAGING_GUEST_STORE_PUBLIC_ID,
            )
        handler = _handler(self.api.Handler, "/api/v1/business/stores", {
            "Authorization": "Bearer " + token,
            "X-Forwarded-Proto": "https", "X-Real-IP": "182.209.186.56",
        })
        handler.client_address = ("127.0.0.1", 12345)
        cursor = Mock()
        cursor.fetchall.return_value = [
            {"store_public_id": "stg-store-0001", "store_name": "기존 테스트 매장",
             "industry": "한식", "phone": "02-1234-5678", "status": "ACTIVE",
             "region_code": "1111051500", "category_code": "food", "subcategory_code": "korean"},
            {"store_public_id": "stg-store-0002", "store_name": "추가 테스트 매장",
             "industry": "카페", "phone": "02-2345-6789", "status": "ACTIVE",
             "region_code": "1111051500", "category_code": "food", "subcategory_code": "cafe"},
        ]
        connection = self._conn(cursor)
        with patch.dict(os.environ, {
            "APP_ENV": "staging", "STAGING_GUEST_ENABLED": "true",
            "BUSINESS_JWT_SECRET": secret,
        }, clear=False):
            with patch.dict(self.api.CFG, {"DB_NAME": "tkb_v2_staging"}):
                with patch.object(self.api, "db", return_value=connection):
                    handler.do_GET()
        self.assertEqual(handler.responses[0][0], 200)
        self.assertEqual([row["storePublicId"] for row in handler.responses[0][1]],
                         ["stg-store-0001", "stg-store-0002"])
        sql, params = cursor.execute.call_args.args
        self.assertIn("WHERE so.business_account_id = %s", sql)
        self.assertNotIn("store_public_id = %s", sql)
        self.assertEqual(params, (self.api.STAGING_GUEST_BUSINESS_ACCOUNT_ID,))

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
            "region_code": "1168058000", "category_code": "FOOD", "subcategory_code": "FOOD_KOREAN",
            "latitude": None, "longitude": None, "location_confirmed": 0, "extra_address": None,
            "business_type": "식당·맛집", "business_kind": "한식", "representative": "홍길동",
            "business_number": "123-45-67890", "referrer_number": "", "owner_phone": "010-1234-5678",
            "photo_count": 2, "operating": 1, "coupon_publish_on": 0, "coupon_exposure_on": 1,
        }
        body = json.dumps({
            "roadAddress": after["road_address"], "detailAddress": "3층",
            "administrativeDistrict": "삼성동", "administrativeCode": "1168058000",
            "regionCode": "1168058000", "categoryCode": "FOOD", "subcategoryCode": "FOOD_KOREAN",
            "businessType": "식당·맛집", "businessKind": "한식", "industry": "한식",
            "representative": "홍길동", "bizNumber": "123-45-67890", "ownerPhone": "010-1234-5678",
            "photoCount": 2, "operating": True, "couponPublishOn": False, "couponExposureOn": True,
        }).encode()
        cursor = Mock(); cursor.fetchone.side_effect = [
            before, {"region_code": "1168058000"}, {"category_code": "FOOD"}, after,
        ]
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
        self.assertEqual(dto["regionCode"], "1168058000")
        self.assertEqual(dto["categoryCode"], "FOOD")
        self.assertEqual(dto["subcategoryCode"], "FOOD_KOREAN")
        self.assertFalse(dto["couponPublishOn"])
        update_sql, update_params = cursor.execute.call_args_list[3].args
        self.assertIn("road_address = %s", update_sql)
        self.assertIn("administrative_code = %s", update_sql)
        self.assertIn("region_code = %s", update_sql)
        self.assertIn("region_code_system = %s", update_sql)
        self.assertIn("category_code = %s", update_sql)
        self.assertIn("subcategory_code = %s", update_sql)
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
            {"coupon_public_id": "coupon-path", "title": "Unit", "status": "draft", "issued_count": 2,
             "category_code": "CAT-1", "subcategory_code": "SUB-1"},
            None,
            {"category_code": "CAT-1"},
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
        self.assertEqual(cursor.execute.call_count, 9)
        self.assertIn("FOR UPDATE", cursor.execute.call_args_list[0].args[0])
        self.assertIn("FOR UPDATE", cursor.execute.call_args_list[1].args[0])
        self.assertIn("category_master", cursor.execute.call_args_list[3].args[0])
        self.assertIn("wallet_credit_lots", cursor.execute.call_args_list[4].args[0])
        self.assertIn("UPDATE coupons", cursor.execute.call_args_list[7].args[0])
        ledger_sql, ledger_params = cursor.execute.call_args_list[8].args
        self.assertIn("INSERT INTO wallet_deposits", ledger_sql)
        self.assertEqual(ledger_params[2:6], (-2000, 3000, "coupon-path", "unit-key-1"))
        connection.commit.assert_called_once()
        connection.rollback.assert_not_called()

    def test_publish_insufficient_balance_rolls_back_without_ledger_insert(self):
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"store_public_id": "store-path", "merchant_ref": "internal-ref"},
            {"coupon_public_id": "coupon-path", "title": "Unit", "status": "draft", "issued_count": 2,
             "category_code": "CAT-1", "subcategory_code": "SUB-1"},
            None,
            {"category_code": "CAT-1"},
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

    def test_publish_rejects_coupon_with_unknown_region_target(self):
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"store_public_id": "store-path", "merchant_ref": "internal-ref"},
            {"coupon_public_id": "coupon-path", "title": "Unit", "status": "draft",
             "issued_count": 2, "target_region_codes": json.dumps(["9999999999"])},
        ]
        cursor.fetchall.return_value = []
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/stores/store-path/coupons/coupon-path/publish",
            {"Authorization": "Bearer " + self._token(), "Idempotency-Key": "unit-key-invalid-region"},
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        self.assertEqual(handler.responses[0], (400, {
            "code": "INVALID_REQUEST", "message": "쿠폰 지역을 확인해 주세요."
        }))
        self.assertIn("region_master", cursor.execute.call_args_list[2].args[0])
        self.assertFalse(any("wallet_deposits" in call.args[0] for call in cursor.execute.call_args_list))
        connection.rollback.assert_called_once()

    def test_publish_rejects_coupon_with_inactive_category_pair(self):
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"store_public_id": "store-path", "merchant_ref": "internal-ref"},
            {"coupon_public_id": "coupon-path", "title": "Unit", "status": "draft",
             "issued_count": 2, "target_region_codes": None,
             "category_code": "CAT-1", "subcategory_code": "SUB-1"},
            None,  # no prior idempotency-key ledger entry
            None,  # category pair is inactive or missing
        ]
        cursor.fetchall.return_value = []
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/stores/store-path/coupons/coupon-path/publish",
            {"Authorization": "Bearer " + self._token(), "Idempotency-Key": "unit-key-inactive-category"},
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        self.assertEqual(handler.responses[0], (400, {
            "code": "INVALID_REQUEST", "message": "쿠폰 카테고리를 확인해 주세요."
        }))
        category_sql, category_params = cursor.execute.call_args_list[3].args
        self.assertIn("category_master", category_sql)
        self.assertIn("subcategory_master", category_sql)
        self.assertIn("FOR UPDATE", category_sql)
        self.assertEqual(category_params, ("CAT-1", "SUB-1"))
        self.assertFalse(any("INSERT INTO wallet_deposits" in call.args[0] for call in cursor.execute.call_args_list))
        connection.rollback.assert_called_once()

    def test_publish_rejects_draft_without_category_pair_before_wallet_charge(self):
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"store_public_id": "store-path", "merchant_ref": "internal-ref"},
            {"coupon_public_id": "coupon-path", "title": "Legacy draft", "status": "draft",
             "issued_count": 2, "target_region_codes": None,
             "category_code": None, "subcategory_code": None},
            None,  # no prior idempotency-key ledger entry
        ]
        cursor.fetchall.return_value = []
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/stores/store-path/coupons/coupon-path/publish",
            {"Authorization": "Bearer " + self._token(), "Idempotency-Key": "unit-key-missing-category"},
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        self.assertEqual(handler.responses[0], (400, {
            "code": "INVALID_REQUEST", "message": "쿠폰 카테고리를 확인해 주세요."
        }))
        self.assertFalse(any("category_master" in call.args[0] for call in cursor.execute.call_args_list))
        self.assertFalse(any("INSERT INTO wallet_deposits" in call.args[0]
                             for call in cursor.execute.call_args_list))
        connection.rollback.assert_called_once()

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
            {"coupon_public_id": "coupon-path", "title": "Unit", "status": "draft", "issued_count": 2,
             "category_code": "CAT-1", "subcategory_code": "SUB-1"},
            None, {"category_code": "CAT-1"}, {"available_balance_won": 5000},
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
        lots_sql = cursor.execute.call_args_list[6].args[0]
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
               "rules_json": json.dumps(rules), "target_region_codes": json.dumps(["1168010100"]),
               "target_region_code_system": "MOIS_ADMIN_DONG",
               "category_code": "food", "subcategory_code": "korean"}
        dto = handler._coupon_dto(row, "store-path")
        self.assertEqual(dto["rulesJson"], rules)
        self.assertEqual(dto["targetRegionCodes"], ["1168010100"])
        self.assertEqual(dto["targetRegionCodeSystem"], "MOIS_ADMIN_DONG")
        self.assertEqual(dto["categoryCode"], "food")
        self.assertEqual(dto["subcategoryCode"], "korean")
        self.assertNotIn("merchant_ref", dto)
        self.assertNotIn("id", dto)

    def test_coupon_creation_uses_owned_store_mapping_not_request_merchant_ref(self):
        body = json.dumps({
            "title": "Unit coupon", "discountType": "FIXED", "discountValue": 500,
            "expiresAt": "2027-02-01T00:00:00+09:00", "issuedCount": 4,
            "rulesJson": {"minimumPurchase": 1000}, "targetRegionCodes": ["1168010100", "1168010300"],
            "targetRegionCodeSystem": "MOIS_ADMIN_DONG",
            "categoryCode": "food", "subcategoryCode": "korean",
            "merchant_ref": "attacker-ref",
        }).encode()
        cursor = Mock()
        cursor.fetchone.return_value = {
            "store_public_id": "store-path", "merchant_ref": "verified-internal-ref",
            "store_name": "Unit", "industry": None, "phone": None, "status": "ACTIVE",
        }
        cursor.fetchall.return_value = [
            {"region_code": "1168010100"}, {"region_code": "1168010300"},
        ]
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
        self.assertEqual(response["targetRegionCodeSystem"], "MOIS_ADMIN_DONG")
        self.assertEqual(response["categoryCode"], "food")
        self.assertEqual(response["subcategoryCode"], "korean")
        insert_sql, insert_params = cursor.execute.call_args_list[-1].args
        self.assertIn("INSERT INTO coupons", insert_sql)
        self.assertIn("target_region_codes", insert_sql)
        self.assertIn("target_region_code_system", insert_sql)
        self.assertIn("category_code, subcategory_code", insert_sql)
        self.assertEqual(insert_params[1], "verified-internal-ref")
        self.assertEqual(insert_params[9:11], ("food", "korean"))
        self.assertEqual(json.loads(insert_params[-2]), ["1168010100", "1168010300"])
        self.assertEqual(insert_params[-1], "MOIS_ADMIN_DONG")
        region_sql = cursor.execute.call_args_list[1].args[0]
        self.assertIn("FROM region_master WHERE is_active=1", region_sql)
        self.assertIn("CHAR_LENGTH(region_code)=10", region_sql)
        self.assertIn("REGEXP BINARY '^[0-9]{10}$'", region_sql)
        self.assertNotIn("attacker-ref", repr(insert_params))
        self.assertNotIn("attacker-header", repr(insert_params))
        connection.commit.assert_called_once()

    def test_coupon_creation_accepts_legacy_payload_without_optional_category_fields(self):
        body = json.dumps({
            "title": "Legacy unit coupon", "discountType": "FIXED", "discountValue": 500,
            "expiresAt": "2027-02-01T00:00:00+09:00", "issuedCount": 4,
            "rulesJson": {"minimumPurchase": 1000},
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
        status, response = handler.responses[0]
        self.assertEqual(status, 201)
        self.assertIsNone(response["categoryCode"])
        self.assertIsNone(response["subcategoryCode"])
        insert_sql, insert_params = cursor.execute.call_args_list[-1].args
        self.assertIn("category_code, subcategory_code", insert_sql)
        self.assertEqual(insert_params[9:11], (None, None))
        connection.commit.assert_called_once()

    def test_coupon_creation_rejects_partial_category_pair(self):
        body = json.dumps({
            "title": "Partial category coupon", "discountType": "FIXED", "discountValue": 500,
            "expiresAt": "2027-02-01T00:00:00+09:00", "issuedCount": 4,
            "rulesJson": {"minimumPurchase": 1000}, "categoryCode": "food",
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
        self.assertEqual(handler.responses[0][0], 400)
        self.assertEqual(handler.responses[0][1]["code"], "INVALID_REQUEST")
        self.assertEqual(cursor.execute.call_count, 1)
        connection.rollback.assert_called_once()
        connection.commit.assert_not_called()

    def test_coupon_creation_rejects_unverified_region_labels(self):
        body = json.dumps({
            "title": "Unit coupon", "discountType": "FIXED", "discountValue": 500,
            "expiresAt": "2027-02-01T00:00:00+09:00", "issuedCount": 4,
            "rulesJson": {"minimumPurchase": 1000}, "targetRegionCodes": ["강남구"],
            "targetRegionCodeSystem": "MOIS_ADMIN_DONG",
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

    def test_coupon_creation_rejects_inactive_or_wrong_parent_category_pair(self):
        body = json.dumps({
            "title": "Unit coupon", "discountType": "FIXED", "discountValue": 500,
            "expiresAt": "2027-02-01T00:00:00+09:00", "issuedCount": 4,
            "rulesJson": {"minimumPurchase": 1000},
            "categoryCode": "food", "subcategoryCode": "not-a-food-subcategory",
        }).encode()
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"store_public_id": "store-path", "merchant_ref": "verified-internal-ref",
             "store_name": "Unit", "industry": None, "phone": None, "status": "ACTIVE"},
            None,
        ]
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/stores/store-path/coupons",
            {"Authorization": "Bearer " + self._token(), "Content-Length": str(len(body))}, body,
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        self.assertEqual(handler.responses[0][0], 400)
        self.assertEqual(handler.responses[0][1]["code"], "INVALID_REQUEST")
        category_sql = cursor.execute.call_args_list[1].args[0]
        self.assertIn("cm.is_active=1", category_sql)
        self.assertIn("sm.is_active=1", category_sql)
        self.assertIn("JOIN subcategory_master sm ON sm.category_code=cm.category_code", category_sql)
        self.assertFalse(any("INSERT INTO coupons" in call.args[0] for call in cursor.execute.call_args_list))

    def test_coupon_creation_rejects_unknown_region_target_before_insert(self):
        body = json.dumps({
            "title": "Unit coupon", "discountType": "FIXED", "discountValue": 500,
            "expiresAt": "2027-02-01T00:00:00+09:00", "issuedCount": 4,
            "rulesJson": {"minimumPurchase": 1000}, "targetRegionCodes": ["9999999999"],
            "targetRegionCodeSystem": "MOIS_ADMIN_DONG",
            "categoryCode": "food", "subcategoryCode": "korean",
        }).encode()
        cursor = Mock()
        cursor.fetchone.return_value = {
            "store_public_id": "store-path", "merchant_ref": "verified-internal-ref",
            "store_name": "Unit", "industry": None, "phone": None, "status": "ACTIVE",
        }
        cursor.fetchall.return_value = []
        connection = self._conn(cursor)
        handler = _handler(
            self.api.Handler, "/api/v1/business/stores/store-path/coupons",
            {"Authorization": "Bearer " + self._token(), "Content-Length": str(len(body))}, body,
        )
        with patch.dict(os.environ, {"BUSINESS_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "db", return_value=connection):
                handler.do_POST()
        self.assertEqual(handler.responses[0], (400, {
            "code": "INVALID_REQUEST", "message": "쿠폰 지역을 확인해 주세요."
        }))
        self.assertIn("is_active=1", cursor.execute.call_args_list[1].args[0])
        self.assertFalse(any("INSERT INTO coupons" in call.args[0] for call in cursor.execute.call_args_list))
        connection.rollback.assert_called_once()

    def test_coupon_creation_rejects_region_codes_without_the_mois_system(self):
        body = json.dumps({
            "title": "Unit coupon", "discountType": "FIXED", "discountValue": 500,
            "expiresAt": "2027-02-01T00:00:00+09:00", "issuedCount": 4,
            "rulesJson": {"minimumPurchase": 1000}, "targetRegionCodes": ["1168010100"],
            "targetRegionCodeSystem": "TKB_REGION10",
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
        connection.rollback.assert_called_once()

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
            self.assertEqual(claims["scope"], [
                "coupon_aggregate:read",
                "notification_events:read",
                "notification_events:write",
            ])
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

    def test_admin_login_issues_directory_scope_only_for_valid_kind_allowlist(self):
        env = self._dashboard_auth_environment()
        env["DASHBOARD_ADMIN_MEMBER_DIRECTORY_READ_KINDS"] = "consumer,partner"
        handler = self._login()
        with patch.dict(os.environ, env, clear=False):
            handler.do_POST()
        claims = _decode_jwt_segment(handler.responses[0][1]["accessToken"].split(".")[1])
        self.assertIn("member_directory:read", claims["scope"])
        self.assertEqual(claims["member_directory_kinds"], ["consumer", "partner"])

        env["DASHBOARD_ADMIN_MEMBER_DIRECTORY_READ_KINDS"] = "consumer,unknown"
        invalid = self._login()
        with patch.dict(os.environ, env, clear=False):
            invalid.do_POST()
        invalid_claims = _decode_jwt_segment(invalid.responses[0][1]["accessToken"].split(".")[1])
        self.assertNotIn("member_directory:read", invalid_claims["scope"])
        self.assertEqual(invalid_claims["member_directory_kinds"], [])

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

    def test_wallet_summary_get_returns_read_only_balance_and_event_credit_totals(self):
        token = _jwt({
            "role": "dashboard_admin", "scope": ["wallet:read"],
            "store_public_ids": ["store-path"],
            "wallet_read_store_public_ids": ["store-path"], "exp": int(time.time()) + 300,
        })
        handler = _handler(
            self.api.Handler, "/api/v1/dashboard/stores/store-path/wallet",
            {"Authorization": "Bearer " + token},
        )
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "query_ro", side_effect=[
                [("store-path",)], [(12500,)], [(3000, 2, "2027-02-01T00:00:00")],
            ]) as query_ro:
                handler.do_GET()
        self.assertEqual(handler.responses[0], (200, {
            "storePublicId": "store-path", "availableBalanceWon": 12500,
            "eventCreditSummary": {
                "availableWon": 3000, "lotCount": 2, "nextExpiryAt": "2027-02-01T00:00:00",
            },
        }))
        self.assertEqual(query_ro.call_count, 3)
        self.assertIn("wallet_deposits", query_ro.call_args_list[1].args[0])
        self.assertIn("wallet_credit_lots", query_ro.call_args_list[2].args[0])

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

    def test_dashboard_public_regions_v1_wrapper_and_filters_are_separate_from_legacy_route(self):
        handler = _handler(self.api.Handler, "/api/v1/regions?parentCode=1100000000&level=3")
        rows = [
            ["1100000001", "1100000000", "서울특별시", "종로구", "청운동", "1"],
            ["1100000002", "", "서울특별시", "중구", "", "1"],
            ["11000000001", "1100000000", "서울특별시", "종로구", "청운동", "1"],
        ]
        with patch.object(self.api, "query_ro", return_value=rows) as query_ro:
            handler.do_GET()
        self.assertEqual(handler.responses[0], (200, {"regions": [{
            "regionCode": "1100000001", "parentRegionCode": "1100000000",
            "codeSystem": "MOIS_ADMIN_DONG", "level": 3,
            "sidoName": "서울특별시", "sigunguName": "종로구", "dongName": "청운동",
            "isActive": True,
        }]}))
        self.assertIn("code_system='MOIS_ADMIN_DONG'", query_ro.call_args.args[0])
        self.assertIn("is_active=1", query_ro.call_args.args[0])
        self.assertIn("CHAR_LENGTH(region_code)=10", query_ro.call_args.args[0])

    def test_dashboard_public_categories_v1_wrapper(self):
        handler = _handler(self.api.Handler, "/api/v1/categories")
        with patch.object(self.api, "query_ro", side_effect=[
            [["food", "식음료"]], [["food", "korean", "한식"]],
        ]) as query_ro:
            handler.do_GET()
        self.assertEqual(handler.responses[0], (200, {"categories": [{
            "categoryCode": "food", "categoryName": "식음료",
            "subcategories": [{"subcategoryCode": "korean", "subcategoryName": "한식"}],
        }]}))
        self.assertEqual(query_ro.call_count, 2)
        self.assertTrue(all(call.args[0].lstrip().startswith("SELECT") for call in query_ro.call_args_list))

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
        self.assertIn("ORDER BY region_code", query)
        self.assertNotIn("LIMIT 200", query.upper())

    def test_public_coupon_list_is_unauthenticated_and_excludes_internal_fields(self):
        handler = _handler(self.api.Handler, "/api/public/coupons")
        coupon = {
            "id": "123e4567-e89b-12d3-a456-426614174000", "title": "Unit", "status": "published",
            "image_url": None, "video_url": None, "thumbnail_url": None, "discount_type": "AMOUNT",
            "discount_value": 500, "expires_at": "2027-02-01", "issued_count": 4,
            "claimed_count": 1, "categoryCode": "CAT-1", "subcategoryCode": "SUB-1",
            "store_name": "Unit Store", "rules": {"minimumPurchase": 1000},
        }
        with patch.object(self.api, "query_ro", return_value=[[json.dumps(coupon)]]) as query_ro:
            handler.do_GET()
        self.assertEqual(handler.responses[0], (200, {"coupons": [coupon]}))
        query = query_ro.call_args.args[0]
        self.assertIn("status = 'published'", query)
        self.assertIn("store_name", query)
        self.assertIn("'categoryCode', c.category_code", query)
        self.assertIn("'subcategoryCode', c.subcategory_code", query)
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
        self.assertIn("FROM coupons", coupon_sql)
        self.assertIn("store_public_id =", coupon_sql)
        self.assertIn("store-path".encode().hex(), coupon_sql)
        self.assertNotIn("merchant_ref", coupon_sql)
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

    def test_dashboard_aggregate_rejects_missing_scope_and_unlisted_store(self):
        store_id = "store-public-unit"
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

    def test_business_staging_guest_token_cannot_authorize_dashboard_aggregate(self):
        store_id = "store-public-unit"
        token = _jwt({
            "role": "business", "sub": "staging-guest", "scope": ["coupon_aggregate:read"],
            "store_public_ids": [store_id], "exp": int(time.time()) + 300,
        })
        handler = _handler(
            self.api.Handler,
            f"/api/v1/dashboard/stores/{store_id}/coupons/aggregate",
            {"Authorization": "Bearer " + token},
        )
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "query_ro") as query_ro:
                handler.do_GET()
        self.assertEqual(handler.responses[0][0], 401)
        query_ro.assert_not_called()

    def test_member_directory_requires_distinct_scope_and_type_allowlist(self):
        for scope, allowed_kinds, requested_kind in (
            ([], ["consumer"], "consumer"),
            (["member_directory:read"], ["consumer"], "business"),
        ):
            token = _jwt({
                "role": "dashboard_admin", "scope": scope,
                "member_directory_kinds": allowed_kinds, "exp": int(time.time()) + 300,
            })
            handler = _handler(
                self.api.Handler,
                f"/api/v1/dashboard/member-directory?kind={requested_kind}",
                {"Authorization": "Bearer " + token},
            )
            with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
                with patch.object(self.api, "query_ro") as query_ro:
                    handler.do_GET()
            self.assertEqual(handler.responses, [(403, {"error": "forbidden"})])
            query_ro.assert_not_called()

    def test_member_directory_uses_separate_scope_and_keyset_pages(self):
        token = _jwt({
            "role": "dashboard_admin", "scope": ["member_directory:read"],
            "member_directory_kinds": ["consumer"], "exp": int(time.time()) + 300,
        })
        rows = [
            json.dumps({"id": "consumer-unit-a", "kind": "consumer", "name": "unit-a", "photoId": None}),
            json.dumps({"id": "consumer-unit-b", "kind": "consumer", "name": "unit-b", "photoId": None}),
        ]
        handler = _handler(
            self.api.Handler, "/api/v1/dashboard/member-directory?kind=consumer&limit=1",
            {"Authorization": "Bearer " + token},
        )
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "query_ro", return_value=[[rows[0]], [rows[1]]]) as query_ro:
                handler.do_GET()
        self.assertEqual(handler.responses, [(200, {
            "members": [json.loads(rows[0])], "nextCursor": self.api._encode_member_cursor("consumer-unit-a"),
        })])
        sql = query_ro.call_args.args[0]
        self.assertIn("FROM consumer_profiles cp", sql)
        self.assertIn("ORDER BY cp.consumer_ref LIMIT 2", sql)
        self.assertTrue(sql.lstrip().startswith("SELECT"))

    def test_partner_directory_uses_only_authoritative_partner_profiles(self):
        sql = self.api._member_directory_query("partner", None, 50)
        self.assertIn("FROM partner_profiles pp", sql)
        self.assertIn("pp.status='ACTIVE'", sql)
        self.assertNotIn("referrer_number", sql)
        self.assertNotIn("mock", sql.lower())

    def test_member_directory_bad_cursor_and_missing_auth_fail_before_query(self):
        token = _jwt({
            "role": "dashboard_admin", "scope": ["member_directory:read"],
            "member_directory_kinds": ["consumer"], "exp": int(time.time()) + 300,
        })
        malformed = _handler(
            self.api.Handler, "/api/v1/dashboard/member-directory?kind=consumer&cursor=not-valid%3D",
            {"Authorization": "Bearer " + token},
        )
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "query_ro") as query_ro:
                malformed.do_GET()
        self.assertEqual(malformed.responses, [(400, {"error": "invalid_request"})])
        query_ro.assert_not_called()

        no_auth = _handler(self.api.Handler, "/api/v1/dashboard/member-directory?kind=consumer")
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "query_ro") as query_ro:
                no_auth.do_GET()
        self.assertEqual(no_auth.responses, [(401, {"error": "unauthorized"})])
        query_ro.assert_not_called()

    def test_member_photo_is_private_and_category_allowlisted(self):
        token = _jwt({
            "role": "dashboard_admin", "scope": ["member_directory:read"],
            "member_directory_kinds": ["consumer"], "exp": int(time.time()) + 300,
        })
        photo_id = "123e4567-e89b-12d3-a456-426614174001"
        allowed = _handler(
            self.api.Handler, f"/api/v1/dashboard/member-directory/photos/{photo_id}",
            {"Authorization": "Bearer " + token},
        )
        allowed._send_bytes = Mock()
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "_read_member_photo", return_value={
                "member_type": "consumer", "content_type": "image/png", "content_bytes": b"PNG",
            }) as photo_reader:
                allowed.do_GET()
        allowed._send_bytes.assert_called_once_with(200, "image/png", b"PNG")
        photo_reader.assert_called_once_with(photo_id)

        blocked = _handler(
            self.api.Handler, f"/api/v1/dashboard/member-directory/photos/{photo_id}",
            {"Authorization": "Bearer " + token},
        )
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "_read_member_photo", return_value={
                "member_type": "partner", "content_type": "image/png", "content_bytes": b"PNG",
            }) as photo_reader:
                blocked.do_GET()
        self.assertEqual(blocked.responses, [(404, {"error": "not_found"})])
        photo_reader.assert_called_once_with(photo_id)

    def test_member_photo_query_requires_current_profile_reference(self):
        photo_id = "123e4567-e89b-12d3-a456-426614174001"
        connection = Mock()
        cursor = Mock()
        connection.cursor.return_value = cursor
        cursor.fetchone.return_value = None
        with patch.object(self.api, "_dashboard_db_connect", return_value=connection):
            self.assertIsNone(self.api._read_member_photo(photo_id))
        sql, params = cursor.execute.call_args.args
        self.assertEqual(params, (photo_id,))
        self.assertIn("cp.profile_photo_id=p.photo_id", sql)
        self.assertIn("ba.status='ACTIVE'", sql)
        self.assertIn("pp.profile_photo_id=p.photo_id AND pp.status='ACTIVE'", sql)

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

    def test_membership_get_fails_closed_without_read_scope_and_allowlist(self):
        cases = (
            {"role": "dashboard_admin", "scope": [],
             "membership_read_store_public_ids": ["store-public-unit"],
             "store_public_ids": ["store-public-unit"]},
            {"role": "dashboard_admin", "scope": ["membership:read"],
             "membership_read_store_public_ids": [],
             "store_public_ids": ["store-public-unit"]},
        )
        for claims in cases:
            claims["exp"] = int(time.time()) + 300
            handler = _handler(
                self.api.Handler, "/api/v1/dashboard/memberships/business/business-unit-1",
                {"Authorization": "Bearer " + _jwt(claims)},
            )
            with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
                with patch.object(self.api, "query_ro") as query_ro:
                    handler.do_GET()
            self.assertEqual(handler.responses, [(403, {"error": "forbidden"})])
            query_ro.assert_not_called()

    def test_membership_get_returns_business_membership_only_with_read_scoped_store(self):
        token = _jwt({
            "role": "dashboard_admin", "scope": ["membership:read"],
            "store_public_ids": ["store-public-unit"],
            "membership_read_store_public_ids": ["store-public-unit"],
            "exp": int(time.time()) + 300,
        })
        payload = {
            "businessAccountId": "business-unit-1", "signupAt": None,
            "promotionDays": 30, "promotionExpiresAt": None, "updatedAt": None,
        }
        handler = _handler(
            self.api.Handler, "/api/v1/dashboard/memberships/business/business-unit-1",
            {"Authorization": "Bearer " + token},
        )
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.api, "query_ro", return_value=[(json.dumps(payload),)]) as query_ro:
                handler.do_GET()
        self.assertEqual(handler.responses, [(200, {"membership": payload})])
        sql = query_ro.call_args.args[0]
        self.assertIn("FROM business_accounts AS ba LEFT JOIN business_memberships", sql)
        self.assertIn(self.api._sql_text("store-public-unit"), sql)

    def test_unknown_route_returns_not_found_without_query(self):
        handler = _handler(self.api.Handler, "/api/unknown")
        with patch.object(self.api, "query_ro") as query_ro:
            handler.do_GET()
        handler._send.assert_called_once_with(404, {"ok": False, "error": "not_found"})
        query_ro.assert_not_called()


class InternalGuestContractTests(unittest.TestCase):
    """Internal-mode contracts; all DB/provider operations are mocked locally."""

    @classmethod
    def setUpClass(cls):
        cls.consumer = _load_module("consumer_internal_contract", "consumer/server.py")
        cls.merchant = _load_module(
            "merchant_internal_contract", "merchant/server.py",
            env_path="/opt/tkb-v2/merchant/.env",
        )
        cls.dashboard = _load_module(
            "dashboard_internal_contract", "dashboard/server.py",
            env_path="/opt/tkb-v2/dashboard/.env",
        )

    def _internal_env(self, **extra):
        return {
            "APP_ENV": "internal", "INTERNAL_GUEST_ENABLED": "true",
            "DB_NAME": "unit_test",
            "INTERNAL_GUEST_ALLOWED_DB_NAMES": "unit_test",
            "INTERNAL_GUEST_STORE_PUBLIC_IDS": "store-one,store-two",
            "INTERNAL_GUEST_CONSUMER_REF": "consumer-internal-unit",
            "INTERNAL_GUEST_BUSINESS_ACCOUNT_ID": "business-internal-unit",
            **extra,
        }

    def _staging_test_env(self, **extra):
        return {"APP_ENV": "internal", "DB_NAME": "tkb_v2_staging", **extra}

    def test_consumer_internal_guest_gate_requires_all_explicit_guards(self):
        handler = _handler(self.consumer.Handler, "/")
        with patch.dict(os.environ, self._internal_env(), clear=True):
            context = self.consumer._internal_guest_context(handler, "consumer")
            self.assertEqual(context["consumer_ref"], "consumer-internal-unit")
            self.assertEqual(context["store_public_ids"], ["store-one", "store-two"])
        for override in (
            {"APP_ENV": "staging"}, {"INTERNAL_GUEST_ENABLED": "false"},
            {"DB_NAME": "other-db"}, {"INTERNAL_GUEST_ALLOWED_DB_NAMES": "another-db"},
        ):
            with self.subTest(override=override):
                with patch.dict(os.environ, self._internal_env(**override), clear=True):
                    with self.assertRaises(RuntimeError):
                        self.consumer._internal_guest_context(handler, "consumer")

    def test_consumer_internal_guest_no_auth_is_scoped_and_invalid_bearer_does_not_fallback(self):
        env = self._staging_test_env()
        handler = _handler(self.consumer.Handler, "/api/v1/coupons")
        cursor = Mock(); cursor.fetchall.return_value = []
        connection = Mock(); connection.cursor.return_value = cursor
        with patch.dict(os.environ, env, clear=True):
            with patch.object(self.consumer, "db", return_value=connection):
                handler.do_GET()
        self.assertEqual(handler.responses, [(200, {"coupons": []})])
        sql, params = cursor.execute.call_args.args
        self.assertIn("store_public_id=%s", sql)
        self.assertEqual(params, ("stg-store-0001",))

        invalid = _handler(self.consumer.Handler, "/api/v1/coupons", {"Authorization": "Bearer not-a-token"})
        with patch.dict(os.environ, env, clear=True):
            with patch.object(self.consumer, "db") as database:
                invalid.do_GET()
        self.assertEqual(invalid.responses, [(401, {"error": "unauthorized"})])
        database.assert_not_called()

    def test_consumer_internal_gate_failure_is_unavailable_not_unauthorized(self):
        handler = _handler(self.consumer.Handler, "/api/v1/coupons")
        with patch.dict(os.environ, {"APP_ENV": "internal", "DB_NAME": "tkb_internal_unit"}, clear=True):
            with patch.object(self.consumer, "db") as database:
                handler.do_GET()
        self.assertEqual(handler.responses, [(503, {"error": "guest_unavailable"})])
        database.assert_not_called()

    def test_consumer_internal_claim_and_cancel_sql_are_store_allowlisted(self):
        env = self._staging_test_env()
        claim = _handler(
            self.consumer.Handler, "/api/v1/coupons/coupon-outside/claims",
            {"Idempotency-Key": "internal-claim"},
        )
        claim_cursor = Mock(); claim_cursor.fetchone.return_value = None
        claim_connection = Mock(); claim_connection.cursor.return_value = claim_cursor
        with patch.dict(os.environ, env, clear=True):
            with patch.object(self.consumer, "db", return_value=claim_connection):
                claim.do_POST()
        self.assertEqual(claim.responses, [(404, {"error": "coupon_not_found"})])
        claim_sql, claim_params = claim_cursor.execute.call_args.args
        self.assertIn("store_public_id=%s", claim_sql)
        self.assertEqual(claim_params, ("coupon-outside", "stg-store-0001"))
        claim_connection.rollback.assert_called_once()

        cancel = _handler(self.consumer.Handler, "/api/v1/claims/42/cancel")
        cancel_cursor = Mock(); cancel_cursor.fetchone.return_value = None
        cancel_connection = Mock(); cancel_connection.cursor.return_value = cancel_cursor
        with patch.dict(os.environ, env, clear=True):
            with patch.object(self.consumer, "db", return_value=cancel_connection):
                cancel.do_POST()
        self.assertEqual(cancel.responses, [(409, {"updated": False})])
        cancel_sql, cancel_params = cancel_cursor.execute.call_args.args
        self.assertIn("c.store_public_id=%s", cancel_sql)
        self.assertEqual(cancel_params, ("42", "stg-consumer-0001", "stg-store-0001"))
        cancel_connection.rollback.assert_called_once()

    def test_business_internal_guest_checks_config_and_each_store_against_allowlist(self):
        handler = _handler(self.merchant.Handler, "/")
        with patch.dict(os.environ, self._internal_env(), clear=True):
            context = self.merchant._internal_guest_context(handler, "business")
            self.assertEqual(context["business_account_id"], "business-internal-unit")
            self.assertEqual(context["store_public_ids"], ["store-one", "store-two"])
        with patch.dict(os.environ, self._internal_env(), clear=True):
            handler._internal_guest_store_public_ids = ["store-one", "store-two"]
            cursor = Mock(); cursor.fetchone.return_value = None
            self.assertIsNone(self.merchant.Handler._owned_store(handler, cursor, "business-internal-unit", "outside"))
            cursor.execute.assert_not_called()

    def test_business_internal_routes_resolve_configured_account_without_fabricated_token(self):
        handler = _handler(self.merchant.Handler, "/api/v1/business/stores/stg-store-0001/coupons")
        cursor = Mock(); cursor.fetchone.return_value = None
        connection = Mock(); connection.cursor.return_value = cursor
        test_env = self._staging_test_env()
        with patch.dict(os.environ, test_env, clear=True), patch.object(
            self.merchant, "CFG", {**self.merchant.CFG, "DB_NAME": "tkb_v2_staging"}
        ):
            with patch.object(self.merchant, "db", return_value=connection):
                handler.do_GET()
        self.assertEqual(handler.responses[0][0], 404)
        sql, params = cursor.execute.call_args.args
        self.assertEqual(params, ("stg-biz-0001", "stg-store-0001"))
        self.assertIn("business_account_id = %s", sql)

        invalid = _handler(self.merchant.Handler, "/api/v1/business/stores/stg-store-0001/coupons",
                           {"Authorization": "Bearer invalid"})
        with patch.dict(os.environ, test_env, clear=True), patch.object(
            self.merchant, "CFG", {**self.merchant.CFG, "DB_NAME": "tkb_v2_staging"}
        ):
            with patch.object(self.merchant, "db") as database:
                invalid.do_GET()
        self.assertEqual(invalid.responses[0][0], 401)
        database.assert_not_called()

    def test_dashboard_internal_runtime_mode_store_dto_and_aggregate_are_allowlisted(self):
        env = self._staging_test_env()
        staging_db = {**self.dashboard.ENV, "DB_NAME": "tkb_v2_staging"}
        runtime = _handler(self.dashboard.Handler, "/api/v1/dashboard/runtime-mode")
        with patch.dict(os.environ, env, clear=True), patch.object(self.dashboard, "ENV", staging_db):
            runtime.do_GET()
        self.assertEqual(runtime.responses, [(200, {
            "mode": "internal", "loginRequired": False,
            "storePublicIds": ["stg-store-0001"],
        })])

        store_rows = [[json.dumps({
            "storePublicId": "stg-store-0001", "name": "Unit Store", "industry": "cafe",
            "phone": "010-0000-0000", "status": "ACTIVE", "roadAddress": "Unit address",
        })]]
        stores = _handler(self.dashboard.Handler, "/api/v1/dashboard/stores/")
        with patch.dict(os.environ, env, clear=True), patch.object(self.dashboard, "ENV", staging_db):
            with patch.object(self.dashboard, "query_ro", return_value=store_rows) as query_ro:
                stores.do_GET()
        self.assertEqual(stores.responses[0][0], 200)
        self.assertEqual(stores.responses[0][1]["stores"][0]["storePublicId"], "stg-store-0001")
        sql = query_ro.call_args.args[0]
        self.assertIn("status='ACTIVE'", sql)
        self.assertIn("IN (", sql)

        invalid_store_request = _handler(
            self.dashboard.Handler, "/api/v1/dashboard/stores",
            {"Authorization": "Bearer invalid"},
        )
        with patch.dict(os.environ, env, clear=True):
            with patch.object(self.dashboard, "query_ro") as query_ro:
                invalid_store_request.do_GET()
        self.assertEqual(invalid_store_request.responses, [(401, {"error": "unauthorized"})])
        query_ro.assert_not_called()

        aggregate = _handler(self.dashboard.Handler,
            "/api/v1/dashboard/stores/stg-store-0001/coupons/aggregate")
        with patch.dict(os.environ, env, clear=True), patch.object(self.dashboard, "ENV", staging_db):
            with patch.object(self.dashboard, "query_ro", side_effect=[["stg-store-0001"], []]) as query_ro:
                aggregate.do_GET()
        self.assertEqual(aggregate.responses, [(200, {"coupons": []})])
        aggregate_sql = query_ro.call_args_list[1].args[0]
        self.assertIn("c.store_public_id=", aggregate_sql)
        self.assertNotIn("c.merchant_ref", aggregate_sql)

    def test_dashboard_internal_runtime_external_and_invalid_bearer_no_fallback(self):
        runtime = _handler(self.dashboard.Handler, "/api/v1/dashboard/runtime-mode")
        with patch.dict(os.environ, {"APP_ENV": "internal", "DB_NAME": "other-db"}, clear=True):
            runtime.do_GET()
        self.assertEqual(runtime.responses, [(200, {
            "mode": "external", "loginRequired": True, "storePublicIds": [],
        })])

        mismatch_runtime = _handler(self.dashboard.Handler, "/api/v1/dashboard/runtime-mode")
        mismatch_env = self._internal_env(DB_NAME="other-db")
        with patch.dict(os.environ, mismatch_env, clear=True):
            mismatch_runtime.do_GET()
        self.assertEqual(mismatch_runtime.responses, [(200, {
            "mode": "external", "loginRequired": True, "storePublicIds": [],
        })])

        aggregate = _handler(self.dashboard.Handler,
            "/api/v1/dashboard/stores/store-one/coupons/aggregate",
            {"Authorization": "Bearer invalid"})
        with patch.dict(os.environ, self._internal_env(), clear=True):
            with patch.object(self.dashboard, "query_ro") as query_ro:
                aggregate.do_GET()
        self.assertEqual(aggregate.responses[0][0], 401)
        query_ro.assert_not_called()

    def test_phone_verification_contract_never_calls_provider_outside_production(self):
        from datetime import date
        from consumer.phone_verification import PhoneVerificationAdapter, calculate_age

        provider = Mock()
        adapter = PhoneVerificationAdapter(provider)
        for env_name, enabled in (("internal", "true"), ("staging", "true"),
                                  ("production", "false")):
            with self.subTest(app_env=env_name, enabled=enabled):
                with patch.dict(os.environ, {
                    "APP_ENV": env_name, "PHONE_VERIFICATION_ENABLED": enabled,
                    "PHONE_VERIFICATION_PROVIDER": "unit-provider",
                }, clear=True):
                    with self.assertRaises(RuntimeError):
                        adapter.verify({"phoneNumber": "01000000000"})
        provider.assert_not_called()

        production_env = {
            "APP_ENV": "production", "PHONE_VERIFICATION_ENABLED": "true",
            "PHONE_VERIFICATION_PROVIDER": "unit-provider",
        }
        with patch.dict(os.environ, production_env, clear=True):
            with self.assertRaisesRegex(ValueError, "location_and_personal_data_consent_required"):
                adapter.verify({"phoneNumber": "01000000000"})
            provider.assert_not_called()
            approved_request = {
                "phoneNumber": "01000000000",
                "locationConsent": {
                    "status": "GRANTED", "consentedAt": "2027-01-02T00:00:00Z", "version": "v1",
                },
                "personalDataConsent": {
                    "status": "GRANTED", "consentedAt": "2027-01-02T00:00:00Z", "version": "v1",
                },
            }
            self.assertEqual(adapter.verify(approved_request), provider.return_value)
            provider.assert_called_once_with(approved_request)
            verified_provider = Mock(return_value={"birthDate": "2000-01-02", "age": 18})
            verified_adapter = PhoneVerificationAdapter(verified_provider)
            with patch("consumer.phone_verification.calculate_age", return_value=27) as age_calc:
                verified = verified_adapter.verify(approved_request)
            self.assertEqual(verified["age"], 27)
            age_calc.assert_called_once_with("2000-01-02")

        contract = PhoneVerificationAdapter.empty_contract()
        self.assertIsNone(contract["phoneNumber"])
        self.assertIsNone(contract["birthDate"])
        self.assertIsNone(contract["ciHash"])
        self.assertEqual(contract["locationConsent"]["status"], "UNKNOWN")
        self.assertEqual(contract["personalDataConsent"]["status"], "UNKNOWN")
        self.assertIsNone(contract["locationConsent"]["consentedAt"])
        self.assertIsNone(contract["personalDataConsent"]["consentedAt"])
        reference = date(2027, 1, 2)
        self.assertEqual(calculate_age("2000-01-02", as_of=reference), 27)
        self.assertEqual(calculate_age("2000-01-03", as_of=reference), 26)
        self.assertEqual(calculate_age("2000-02-29", as_of=date(2027, 3, 1)), 27)
        with self.assertRaisesRegex(ValueError, "invalid_birth_date"):
            calculate_age("2000-2-29", as_of=reference)
        with self.assertRaisesRegex(ValueError, "birth_date_in_future"):
            calculate_age("2027-01-03", as_of=reference)


if __name__ == "__main__":
    unittest.main()
