#!/usr/bin/env python3
"""TKB v2 consumer API server (5101).

This service does not run schema migrations. Database changes are managed
separately, and the runtime uses the existing mysql.connector package.
"""

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import mysql.connector

SERVICE_DIR = os.path.dirname(os.path.abspath(__file__))
if SERVICE_DIR not in sys.path:
    sys.path.insert(0, SERVICE_DIR)
import extensions

HOST = "127.0.0.1"
PORT = 5101
MAX_BODY_BYTES = 65536
SEOUL = timezone(timedelta(hours=9))
UTC = timezone.utc
IDEMPOTENCY_TTL_HOURS = 24

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
POSITIVE_ID_RE = re.compile(r"^[0-9]+$")


class ApiError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


ERROR_MESSAGES = {
    "AUTH_REQUIRED": "인증이 필요합니다.",
    "TOKEN_EXPIRED": "인증이 만료되었습니다.",
    "INVALID_REQUEST": "요청 형식이 올바르지 않습니다.",
    "INVALID_COUPON_ID": "쿠폰 ID 형식이 올바르지 않습니다.",
    "COUPON_NOT_FOUND": "쿠폰을 찾을 수 없습니다.",
    "COUPON_RULES_UNAVAILABLE": "쿠폰 정보를 확인할 수 없습니다.",
    "COUPON_NOT_STARTED": "쿠폰 사용 기간이 아직 시작되지 않았습니다.",
    "COUPON_EXPIRED": "쿠폰 사용 기간이 끝났습니다.",
    "COUPON_PAUSED": "중단된 쿠폰입니다.",
    "COUPON_ENDED": "종료된 쿠폰입니다.",
    "OUT_OF_STOCK": "쿠폰 재고가 없습니다.",
    "NOT_ELIGIBLE": "쿠폰 발급 대상이 아닙니다.",
    "ALREADY_CLAIMED": "이미 발급받은 쿠폰입니다.",
    "INVALID_IDEMPOTENCY_KEY": "Idempotency-Key 형식이 올바르지 않습니다.",
    "IDEMPOTENCY_KEY_REUSED": "같은 요청 키가 다른 요청에 사용되었습니다.",
    "INVALID_STATUS": "상태 검색 조건이 올바르지 않습니다.",
    "INVALID_LIMIT": "조회 개수가 올바르지 않습니다.",
    "INVALID_CURSOR": "페이지 커서가 올바르지 않습니다.",
    "REDEMPTION_PENDING": "이미 대기 중인 사용 요청이 있습니다.",
    "REDEMPTION_CODE_UNAVAILABLE": "사용 요청을 처리할 수 없습니다.",
    "INTERNAL_ERROR": "요청을 처리할 수 없습니다.",
}


def v1_error_payload(code):
    return {"error": {"code": code, "message": ERROR_MESSAGES.get(code, ERROR_MESSAGES["INTERNAL_ERROR"])}}


def b64url_encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text):
    if not isinstance(text, str) or not text or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise ValueError("invalid base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def db():
    """Open one DB connection and explicitly make its session UTC."""
    conn = mysql.connector.connect(
        host=os.environ["DB_HOST"],
        port=int(os.getenv("DB_PORT", "3306")),
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASS"],
        database=os.environ["DB_NAME"],
        autocommit=False,
    )
    try:
        cur = conn.cursor()
        cur.execute("SET time_zone = '+00:00'")
        cur.close()
        return conn
    except Exception:
        conn.close()
        raise


def jwt_secret_bytes():
    value = os.environ.get("CONSUMER_JWT_SECRET") or os.environ.get("JWT_SECRET")
    if not value:
        raise ValueError("auth unavailable")
    return value.encode("utf-8")


def actor_from_header(authorization):
    if not authorization or not authorization.startswith("Bearer "):
        raise ApiError(401, "AUTH_REQUIRED")
    token = authorization[7:]
    parts = token.split(".")
    if len(parts) != 3:
        raise ApiError(401, "AUTH_REQUIRED")
    try:
        header = json.loads(b64url_decode(parts[0]).decode("utf-8"))
        claims = json.loads(b64url_decode(parts[1]).decode("utf-8"))
        signature = b64url_decode(parts[2])
        expected = hmac.new(jwt_secret_bytes(), (parts[0] + "." + parts[1]).encode("ascii"), hashlib.sha256).digest()
        if not isinstance(header, dict) or header.get("alg") != "HS256":
            raise ValueError("invalid token")
        if not hmac.compare_digest(signature, expected) or not isinstance(claims, dict):
            raise ValueError("invalid token")
        if claims.get("role") != "consumer":
            raise ValueError("invalid token")
        consumer_ref = claims.get("consumer_ref")
        if not isinstance(consumer_ref, str) or not consumer_ref or len(consumer_ref) > 64:
            raise ValueError("invalid token")
        try:
            expiration = int(claims.get("exp", 0))
        except (TypeError, ValueError):
            raise ValueError("invalid token")
        if expiration <= int(time.time()):
            raise ApiError(401, "TOKEN_EXPIRED")
        return consumer_ref
    except ApiError:
        raise
    except Exception:
        raise ApiError(401, "AUTH_REQUIRED")


def format_rfc3339(value):
    if value is None:
        return None
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    value = value.astimezone(SEOUL)
    # Keep fractional seconds only when the database value actually has them.
    return value.isoformat(timespec="microseconds" if value.microsecond else "seconds")


def parse_positive_id(text):
    if not isinstance(text, str) or not POSITIVE_ID_RE.fullmatch(text):
        raise ApiError(400, "INVALID_COUPON_ID")
    try:
        value = int(text)
    except ValueError:
        raise ApiError(400, "INVALID_COUPON_ID")
    if value < 1 or value > 18446744073709551615:
        raise ApiError(400, "INVALID_COUPON_ID")
    return value


def canonical_request_hash(operation, actor_ref, target, payload):
    # HMAC-SHA256 fingerprints keep request details out of the idempotency table.
    key = redemption_secret()
    canonical = json.dumps(
        {"operation": operation, "actor_ref": actor_ref, "target": str(target), "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def parse_idempotency_key(value):
    if not isinstance(value, str) or not UUID_RE.fullmatch(value):
        raise ApiError(400, "INVALID_IDEMPOTENCY_KEY")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError):
        raise ApiError(400, "INVALID_IDEMPOTENCY_KEY")
    # Accept RFC variant UUIDs only; do not impose a particular UUID version.
    if parsed.variant != uuid.RFC_4122:
        raise ApiError(400, "INVALID_IDEMPOTENCY_KEY")
    return str(parsed)


def reserve_idempotency(cur, operation, actor_ref, key, request_hash):
    """Reserve or retrieve an idempotency row inside the caller's transaction."""
    try:
        cur.execute(
            "INSERT INTO idempotency_keys "
            "(operation, actor_ref, idempotency_key, request_hash, response_status, response_json, expires_at) "
            "VALUES (%s, %s, %s, %s, NULL, NULL, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 24 HOUR))",
            (operation, actor_ref, key, request_hash),
        )
        return None
    except Exception as exc:
        if getattr(exc, "errno", None) != 1062:
            raise
    cur.execute(
        "SELECT id, request_hash, response_status, response_json "
        "FROM idempotency_keys WHERE operation=%s AND actor_ref=%s AND idempotency_key=%s FOR UPDATE",
        (operation, actor_ref, key),
    )
    row = cur.fetchone()
    if not row:
        raise RuntimeError("idempotency reservation missing")
    if not hmac.compare_digest(str(row["request_hash"]), request_hash):
        raise ApiError(409, "IDEMPOTENCY_KEY_REUSED")
    if row["response_json"] is None or row["response_status"] is None:
        # A committed incomplete reservation is not safe to reinterpret.
        raise ApiError(503, "INTERNAL_ERROR")
    try:
        stored = json.loads(row["response_json"])
    except (TypeError, json.JSONDecodeError):
        raise ApiError(503, "INTERNAL_ERROR")
    return {"status": int(row["response_status"]), "body": stored}


def save_idempotency_response(cur, operation, actor_ref, key, status, body):
    encoded = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
    cur.execute(
        "UPDATE idempotency_keys SET response_status=%s, response_json=%s "
        "WHERE operation=%s AND actor_ref=%s AND idempotency_key=%s",
        (status, encoded, operation, actor_ref, key),
    )


def db_coupon_status_error(rule):
    # Rule creation/editing is intentionally unsupported here; a trusted admin
    # workflow must provision coupon_api_rules before these contract endpoints
    # can make eligibility, schedule, or stock decisions.
    if not rule:
        raise ApiError(503, "COUPON_RULES_UNAVAILABLE")
    api_status = rule["api_status"]
    if api_status == "paused":
        raise ApiError(409, "COUPON_PAUSED")
    if api_status == "ended":
        raise ApiError(409, "COUPON_ENDED")
    if api_status == "scheduled":
        raise ApiError(409, "COUPON_NOT_STARTED")
    if api_status != "published":
        raise ApiError(503, "COUPON_RULES_UNAVAILABLE")
    cur = rule["usage_starts_at"]
    end = rule["usage_ends_at"]
    # These values are UTC-naive datetimes returned from UTC DB session.
    now = datetime.now(UTC).replace(tzinfo=None)
    if cur is not None and cur > now:
        raise ApiError(409, "COUPON_NOT_STARTED")
    if end is not None and end <= now:
        raise ApiError(409, "COUPON_EXPIRED")


def redemption_secret():
    secret = os.environ.get("REDEMPTION_CODE_SECRET")
    if not secret or len(secret.encode("utf-8")) < 32:
        raise ApiError(503, "REDEMPTION_CODE_UNAVAILABLE")
    return secret.encode("utf-8")


def verification_code(secret, redemption_id, claim_id):
    message = b"coupon-redemption-code-v1\0" + str(redemption_id).encode("utf-8") + b"\0" + str(claim_id).encode("ascii")
    digest = hmac.new(secret, message, hashlib.sha256).digest()
    return base64.b32encode(digest).decode("ascii").rstrip("=")[:8]


def verification_code_digest(secret, code):
    return hmac.new(secret, b"verification-code:" + code.encode("ascii"), hashlib.sha256).hexdigest()


def cursor_signing_key():
    return jwt_secret_bytes()


def make_cursor(actor_ref, status, claimed_at, claim_id):
    payload = {
        "v": 1,
        "actor": actor_ref,
        "status": status,
        "claimed_at": claimed_at.strftime("%Y-%m-%d %H:%M:%S.%f"),
        "id": int(claim_id),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(cursor_signing_key(), raw, hashlib.sha256).digest()
    return b64url_encode(raw) + "." + b64url_encode(signature)


def read_cursor(token, actor_ref, status):
    try:
        parts = token.split(".")
        if len(parts) != 2:
            raise ValueError("parts")
        raw = b64url_decode(parts[0])
        signature = b64url_decode(parts[1])
        expected = hmac.new(cursor_signing_key(), raw, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            raise ValueError("signature")
        payload = json.loads(raw.decode("utf-8"))
        if (not isinstance(payload, dict) or payload.get("v") != 1
                or payload.get("actor") != actor_ref or payload.get("status") != status
                or not isinstance(payload.get("id"), int) or payload["id"] < 1
                or not isinstance(payload.get("claimed_at"), str)):
            raise ValueError("fields")
        claimed_at = datetime.strptime(payload["claimed_at"], "%Y-%m-%d %H:%M:%S.%f")
        return claimed_at, payload["id"]
    except Exception:
        raise ApiError(400, "INVALID_CURSOR")


class Handler(BaseHTTPRequestHandler):
    server_version = "ConsumerCouponAPI/1"

    def log_message(self, fmt, *args):
        # Suppress access logs: request targets and headers must never leak secrets.
        return

    def send_json(self, status, data):
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=self.json_default).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    @staticmethod
    def json_default(value):
        if isinstance(value, datetime):
            return format_rfc3339(value)
        raise TypeError("not JSON serializable")

    def send_v1_error(self, status, code):
        self.send_json(status, v1_error_payload(code))

    def send_legacy_error(self, status, code):
        self.send_json(status, {"error": code})

    def request_body(self):
        length_header = self.headers.get("Content-Length", "0")
        try:
            length = int(length_header)
        except (ValueError, TypeError):
            raise ApiError(400, "INVALID_REQUEST")
        if length < 0 or length > MAX_BODY_BYTES:
            raise ApiError(400, "INVALID_REQUEST")
        if length == 0:
            return {}
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApiError(400, "INVALID_REQUEST")
        if not isinstance(data, dict):
            raise ApiError(400, "INVALID_REQUEST")
        return data

    def require_empty_json(self):
        if self.request_body() != {}:
            raise ApiError(400, "INVALID_REQUEST")

    def current_actor(self):
        return actor_from_header(self.headers.get("Authorization", ""))

    def legacy_login(self):
        try:
            data = self.request_body()
        except ApiError:
            return self.send_legacy_error(400, "invalid_request")
        if (not isinstance(data, dict) or set(data) != {"login_id", "password"}
                or not isinstance(data.get("login_id"), str)
                or not isinstance(data.get("password"), str)):
            return self.send_legacy_error(400, "invalid_request")
        login_id, password = data["login_id"], data["password"]
        if not login_id.strip() or len(login_id) > 128 or not password or len(password) > 1024:
            return self.send_legacy_error(400, "invalid_request")
        try:
            raw_users = os.environ.get("CONSUMER_AUTH_USERS_JSON")
            secret = os.environ.get("CONSUMER_JWT_SECRET") or os.environ.get("JWT_SECRET")
            if not raw_users or not secret or len(secret.encode("utf-8")) < 32:
                raise ValueError("configuration")
            users = json.loads(raw_users)
            if not isinstance(users, dict):
                raise ValueError("registry")
            parsed = {}
            for user_login, entry in users.items():
                if not isinstance(user_login, str) or not user_login or not isinstance(entry, dict):
                    raise ValueError("registry")
                ref, encoded_hash = entry.get("consumer_ref"), entry.get("password_hash")
                if not isinstance(ref, str) or not ref or len(ref) > 64 or not isinstance(encoded_hash, str):
                    raise ValueError("registry")
                fields = encoded_hash.split("$")
                if len(fields) != 4 or fields[0] != "pbkdf2_sha256":
                    raise ValueError("hash")
                iterations = int(fields[1])
                salt = base64.b64decode(fields[2], validate=True)
                expected = base64.b64decode(fields[3], validate=True)
                if iterations < 210000 or iterations > 2000000 or not salt or len(expected) != hashlib.sha256().digest_size:
                    raise ValueError("hash")
                parsed[user_login] = (ref, iterations, salt, expected)
        except Exception:
            return self.send_legacy_error(503, "auth_unavailable")
        account = parsed.get(login_id)
        if account is None:
            return self.send_legacy_error(401, "unauthorized")
        ref, iterations, salt, expected = account
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        if not hmac.compare_digest(actual, expected):
            return self.send_legacy_error(401, "unauthorized")
        now = int(time.time())
        claims = {
            "role": "consumer", "consumer_ref": ref, "iat": now, "exp": now + 900,
            "jti": b64url_encode(os.urandom(16)),
        }
        header = {"alg": "HS256", "typ": "JWT"}
        encode = lambda value: b64url_encode(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        signing_input = encode(header) + "." + encode(claims)
        signature = hmac.new(secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
        token = signing_input + "." + b64url_encode(signature)
        return self.send_json(200, {"access_token": token, "token_type": "Bearer", "expires_in": 900})

    def do_GET(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        if path == "/health":
            return self.send_json(200, {"ok": True})
        try:
            actor_ref = self.current_actor()
            if extensions.dispatch(self, "GET", path, parsed.query, actor_ref, db):
                return
            if path in ("/api/v1/coupons", "/api/consumer/coupons"):
                return self.get_coupon_list()
            if path == "/api/consumer/me/coupons":
                return self.get_my_coupons(actor_ref, parsed.query)
            detail_match = re.fullmatch(r"/api/consumer/coupons/([^/]+)", path)
            if detail_match:
                return self.get_coupon_detail(detail_match.group(1))
            if path.startswith("/api/consumer/"):
                raise ApiError(404, "COUPON_NOT_FOUND")
            return self.send_legacy_error(404, "not_found")
        except ApiError as exc:
            if path.startswith("/api/consumer/"):
                return self.send_v1_error(exc.status, exc.code)
            return self.send_legacy_error(exc.status, "unauthorized" if exc.status == 401 else "not_found")
        except Exception:
            if path.startswith("/api/consumer/"):
                return self.send_v1_error(500, "INTERNAL_ERROR")
            return self.send_legacy_error(500, "internal_error")

    def get_coupon_list(self):
        conn = db()
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute(
                "SELECT id, title, status, created_at, image_url, video_url, thumbnail_url FROM coupons "
                "WHERE status='published' ORDER BY created_at DESC"
            )
            rows = cur.fetchall()
            cur.close()
            conn.commit()
            return self.send_json(200, {"coupons": rows})
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def get_coupon_detail(self, coupon_id_text):
        coupon_id = parse_positive_id(coupon_id_text)
        conn = db()
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute(
                "SELECT c.id, c.title, c.status AS base_status, c.created_at, "
                "c.image_url, c.video_url, c.thumbnail_url, "
                "r.coupon_id AS rules_coupon_id, r.api_status, r.usage_starts_at, r.usage_ends_at, "
                "r.description, r.benefit, r.store_id, r.store_name, r.store_address, "
                "r.membership_required, r.adult_only, r.stock_limit "
                "FROM coupons c LEFT JOIN coupon_api_rules r ON r.coupon_id=c.id "
                "WHERE c.id=%s AND c.status='published'",
                (coupon_id,),
            )
            row = cur.fetchone()
            if not row:
                conn.commit()
                raise ApiError(404, "COUPON_NOT_FOUND")
            if row["rules_coupon_id"] is None:
                conn.commit()
                raise ApiError(404, "COUPON_NOT_FOUND")
            cur.execute(
                "SELECT COUNT(*) AS active_count FROM coupon_claims "
                "WHERE coupon_id=%s AND status IN ('claimed','redeemed')",
                (coupon_id,),
            )
            active_count = int(cur.fetchone()["active_count"])
            stock_limit = row["stock_limit"]
            stock_remaining = None if stock_limit is None else max(0, int(stock_limit) - active_count)
            body = {
                "coupon": {
                    "id": int(row["id"]),
                    "title": row["title"],
                    "status": row["api_status"],
                    "created_at": format_rfc3339(row["created_at"]),
                    "image_url": row["image_url"],
                    "video_url": row["video_url"],
                    "thumbnail_url": row["thumbnail_url"],
                    "description": row["description"],
                    "benefit": row["benefit"],
                    "store": {
                        "id": row["store_id"],
                        "name": row["store_name"],
                        "address": row["store_address"],
                    },
                    "usage": {
                        "starts_at": format_rfc3339(row["usage_starts_at"]),
                        "ends_at": format_rfc3339(row["usage_ends_at"]),
                    },
                    "eligibility": {
                        "membership_required": bool(row["membership_required"]),
                        "adult_only": bool(row["adult_only"]),
                    },
                    "stock_remaining": stock_remaining,
                }
            }
            cur.close()
            conn.commit()
            return self.send_json(200, body)
        except ApiError:
            raise
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def parse_query(self, query):
        try:
            values = parse_qs(query, keep_blank_values=True, strict_parsing=False)
        except ValueError:
            raise ApiError(400, "INVALID_REQUEST")
        if set(values) - {"status", "limit", "cursor"}:
            raise ApiError(400, "INVALID_REQUEST")
        for name, items in values.items():
            if len(items) != 1:
                if name == "status":
                    raise ApiError(400, "INVALID_STATUS")
                if name == "limit":
                    raise ApiError(400, "INVALID_LIMIT")
                raise ApiError(400, "INVALID_CURSOR")
        status = values.get("status", ["usable"])[0]
        if status not in ("usable", "redeemed", "expired", "all"):
            raise ApiError(400, "INVALID_STATUS")
        limit_text = values.get("limit", ["50"])[0]
        if not re.fullmatch(r"[0-9]+", limit_text):
            raise ApiError(400, "INVALID_LIMIT")
        limit = int(limit_text)
        if limit < 1 or limit > 100:
            raise ApiError(400, "INVALID_LIMIT")
        cursor = values.get("cursor", [""])[0]
        return status, limit, cursor

    def get_my_coupons(self, actor_ref, query):
        status_filter, limit, cursor_token = self.parse_query(query)
        cursor_position = read_cursor(cursor_token, actor_ref, status_filter) if cursor_token else None
        status_expr = (
            "CASE "
            "WHEN cc.status='cancelled' THEN 'revoked' "
            "WHEN cc.status='redeemed' OR EXISTS (SELECT 1 FROM coupon_redemptions rr "
            " WHERE rr.consumer_coupon_id=cc.id AND rr.status='redeemed') THEN 'redeemed' "
            "WHEN c.status='closed' THEN 'expired' "
            "WHEN EXISTS (SELECT 1 FROM coupon_redemptions rp "
            " WHERE rp.consumer_coupon_id=cc.id AND rp.status='pending' AND rp.expires_at>UTC_TIMESTAMP()) THEN 'redeeming' "
            "WHEN r.coupon_id IS NULL OR r.usage_ends_at<=UTC_TIMESTAMP() THEN 'expired' "
            "ELSE 'usable' END"
        )
        conn = db()
        try:
            cur = conn.cursor(dictionary=True)
            where = ["cc.consumer_ref=%s"]
            params = [actor_ref]
            if status_filter != "all":
                where.append("(" + status_expr + ")=%s")
                params.append(status_filter)
            if cursor_position:
                claimed_at, claim_id = cursor_position
                where.append("(cc.claimed_at < %s OR (cc.claimed_at=%s AND cc.id < %s))")
                params.extend([claimed_at, claimed_at, claim_id])
            params.append(limit + 1)
            sql = (
                "SELECT cc.id AS consumer_coupon_id, cc.coupon_id, c.title, "
                "c.image_url, c.video_url, c.thumbnail_url, cc.status AS claim_status, "
                "cc.claimed_at, r.coupon_id AS rules_coupon_id, r.usage_ends_at, "
                "(SELECT MAX(rr.redeemed_at) FROM coupon_redemptions rr "
                " WHERE rr.consumer_coupon_id=cc.id AND rr.status='redeemed') AS redemption_redeemed_at, "
                "(" + status_expr + ") AS consumer_status, "
                "(SELECT MAX(rp.expires_at) FROM coupon_redemptions rp "
                " WHERE rp.consumer_coupon_id=cc.id AND rp.status='pending' "
                " AND rp.expires_at>UTC_TIMESTAMP()) AS pending_expires_at "
                "FROM coupon_claims cc JOIN coupons c ON c.id=cc.coupon_id "
                "LEFT JOIN coupon_api_rules r ON r.coupon_id=cc.coupon_id "
                "WHERE " + " AND ".join(where) + " "
                "ORDER BY cc.claimed_at DESC, cc.id DESC LIMIT %s"
            )
            cur.execute(sql, tuple(params))
            rows = cur.fetchall()
            if any(row["rules_coupon_id"] is None for row in rows):
                raise ApiError(503, "COUPON_RULES_UNAVAILABLE")
            has_more = len(rows) > limit
            rows = rows[:limit]
            items = []
            for row in rows:
                expires_at = row["usage_ends_at"]
                items.append({
                    "consumer_coupon_id": int(row["consumer_coupon_id"]),
                    "coupon_id": int(row["coupon_id"]),
                    "title": row["title"],
                    "image_url": row["image_url"],
                    "video_url": row["video_url"],
                    "thumbnail_url": row["thumbnail_url"],
                    "status": row["consumer_status"],
                    "claimed_at": format_rfc3339(row["claimed_at"]),
                    "expires_at": format_rfc3339(expires_at),
                    "redeemed_at": format_rfc3339(row["redemption_redeemed_at"]),
                })
            next_cursor = None
            if has_more and rows:
                last = rows[-1]
                next_cursor = make_cursor(actor_ref, status_filter, last["claimed_at"], last["consumer_coupon_id"])
            cur.close()
            conn.commit()
            return self.send_json(200, {"items": items, "next_cursor": next_cursor})
        except ApiError:
            conn.rollback()
            raise
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def do_POST(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        if path in {"/api/v1/auth/login", "/api/consumer/auth/login"}:
            peer = getattr(self, "client_address", ("", 0))[0]
            forwarded_proto = self.headers.get("X-Forwarded-Proto", "").split(",", 1)[0].strip().lower()
            if peer not in {"127.0.0.1", "::1"} or forwarded_proto != "https":
                return self.send_legacy_error(403, "secure_transport_required")
            return self.legacy_login()
        if path.startswith("/api/consumer/"):
            try:
                actor_ref = self.current_actor()
                if extensions.dispatch(self, "POST", path, parsed.query, actor_ref, db):
                    return
                claim_match = re.fullmatch(r"/api/consumer/coupons/([^/]+)/claims", path)
                intent_match = re.fullmatch(r"/api/consumer/me/coupons/([0-9]+)/redemption-intents", path)
                if claim_match:
                    return self.new_claim(actor_ref, claim_match.group(1))
                if intent_match:
                    return self.create_redemption_intent(actor_ref, intent_match.group(1))
                raise ApiError(404, "COUPON_NOT_FOUND")
            except ApiError as exc:
                return self.send_v1_error(exc.status, exc.code)
            except Exception:
                return self.send_v1_error(500, "INTERNAL_ERROR")
        try:
            consumer_ref = self.current_actor()
        except ApiError:
            return self.send_legacy_error(401, "unauthorized")
        claim_match = re.fullmatch(r"/api/v1/coupons/([0-9]+)/claims", path)
        cancel_match = re.fullmatch(r"/api/v1/claims/([0-9]+)/cancel", path)
        if not claim_match and not cancel_match:
            return self.send_legacy_error(404, "not_found")
        if claim_match:
            # Do not leave a legacy route that bypasses v1 rules and Idempotency-Key.
            return self.send_legacy_error(410, "legacy_claim_disabled")
        conn = None
        try:
            conn = db()
            cur = conn.cursor(dictionary=True)
            conn.start_transaction()
            claim_id = int(cancel_match.group(1))
            cur.execute(
                "UPDATE coupon_claims SET status='cancelled' "
                "WHERE id=%s AND consumer_ref=%s AND status='claimed'",
                (claim_id, consumer_ref),
            )
            changed = cur.rowcount == 1
            conn.commit()
            return self.send_json(200 if changed else 409, {"updated": bool(changed)})
        except Exception:
            if conn:
                conn.rollback()
            return self.send_legacy_error(500, "internal_error")
        finally:
            if conn:
                conn.close()

    def request_idempotency_key(self):
        return parse_idempotency_key(self.headers.get("Idempotency-Key", ""))

    def new_claim(self, actor_ref, coupon_id_text):
        coupon_id = parse_positive_id(coupon_id_text)
        self.require_empty_json()
        key = self.request_idempotency_key()
        request_hash = canonical_request_hash("consumer_claim_v1", actor_ref, coupon_id, {})
        conn = db()
        try:
            cur = conn.cursor(dictionary=True)
            conn.start_transaction()
            replay = reserve_idempotency(cur, "consumer_claim_v1", actor_ref, key, request_hash)
            if replay:
                conn.commit()
                return self.send_json(200, replay["body"])

            cur.execute(
                "SELECT c.id, c.status AS base_status, r.coupon_id AS rules_coupon_id, r.api_status, "
                "r.usage_starts_at, r.usage_ends_at, r.membership_required, r.adult_only, r.stock_limit "
                "FROM coupons c LEFT JOIN coupon_api_rules r ON r.coupon_id=c.id "
                "WHERE c.id=%s FOR UPDATE",
                (coupon_id,),
            )
            coupon = cur.fetchone()
            if not coupon or coupon["base_status"] != "published":
                raise ApiError(404, "COUPON_NOT_FOUND")
            if coupon["rules_coupon_id"] is None:
                raise ApiError(404, "COUPON_NOT_FOUND")
            rule = coupon
            db_coupon_status_error(rule)

            cur.execute(
                "SELECT id, status FROM coupon_claims WHERE coupon_id=%s AND consumer_ref=%s FOR UPDATE",
                (coupon_id, actor_ref),
            )
            existing = cur.fetchone()
            if existing:
                raise ApiError(409, "ALREADY_CLAIMED")

            # No verified membership/adult source exists in the confirmed schema.
            # Fail closed rather than infer eligibility or trust client data.
            if bool(coupon["membership_required"]) or bool(coupon["adult_only"]):
                raise ApiError(409, "NOT_ELIGIBLE")

            if coupon["stock_limit"] is not None:
                cur.execute(
                    "SELECT COUNT(*) AS active_count FROM coupon_claims "
                    "WHERE coupon_id=%s AND status IN ('claimed','redeemed')",
                    (coupon_id,),
                )
                if int(cur.fetchone()["active_count"]) >= int(coupon["stock_limit"]):
                    raise ApiError(409, "OUT_OF_STOCK")

            cur.execute(
                "INSERT INTO coupon_claims (coupon_id, consumer_ref, status, claimed_at) "
                "VALUES (%s,%s,'claimed',UTC_TIMESTAMP())",
                (coupon_id, actor_ref),
            )
            claim_id = cur.lastrowid
            cur.execute("SELECT claimed_at FROM coupon_claims WHERE id=%s", (claim_id,))
            claimed_at = cur.fetchone()["claimed_at"]
            response = {
                "claim": {
                    "consumer_coupon_id": int(claim_id),
                    "coupon_id": int(coupon_id),
                    "status": "usable",
                    "claimed_at": format_rfc3339(claimed_at),
                    "expires_at": format_rfc3339(coupon["usage_ends_at"]),
                }
            }
            save_idempotency_response(cur, "consumer_claim_v1", actor_ref, key, 201, response)
            conn.commit()
            return self.send_json(201, response)
        except ApiError:
            conn.rollback()
            raise
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def create_redemption_intent(self, actor_ref, claim_id_text):
        claim_id = parse_positive_id(claim_id_text)
        self.require_empty_json()
        key = self.request_idempotency_key()
        secret = redemption_secret()  # Fail closed until explicitly injected.
        request_hash = canonical_request_hash("consumer_redemption_intent_v1", actor_ref, claim_id, {})
        conn = db()
        try:
            cur = conn.cursor(dictionary=True)
            conn.start_transaction()
            replay = reserve_idempotency(cur, "consumer_redemption_intent_v1", actor_ref, key, request_hash)
            if replay:
                stored = replay["body"]
                redemption_id = stored.get("redemption", {}).get("id")
                consumer_coupon_id = stored.get("redemption", {}).get("consumer_coupon_id")
                if not redemption_id or not consumer_coupon_id:
                    raise ApiError(503, "INTERNAL_ERROR")
                code = verification_code(secret, redemption_id, consumer_coupon_id)
                body = json.loads(json.dumps(stored))
                body["redemption"]["verification_code"] = code
                conn.commit()
                return self.send_json(200, body)

            cur.execute(
                "SELECT cc.id, cc.coupon_id, cc.consumer_ref, cc.status AS claim_status, "
                "c.status AS base_status, c.merchant_ref, r.coupon_id AS rules_coupon_id, "
                "r.api_status, r.usage_starts_at, r.usage_ends_at "
                "FROM coupon_claims cc JOIN coupons c ON c.id=cc.coupon_id "
                "LEFT JOIN coupon_api_rules r ON r.coupon_id=cc.coupon_id "
                "WHERE cc.id=%s AND cc.consumer_ref=%s FOR UPDATE",
                (claim_id, actor_ref),
            )
            claim = cur.fetchone()
            if not claim:
                raise ApiError(404, "COUPON_NOT_FOUND")
            if claim["rules_coupon_id"] is None:
                raise ApiError(404, "COUPON_NOT_FOUND")
            if claim["claim_status"] == "redeemed":
                raise ApiError(409, "ALREADY_CLAIMED")
            if claim["claim_status"] != "claimed":
                raise ApiError(409, "ALREADY_CLAIMED")
            if claim["base_status"] != "published":
                raise ApiError(409, "COUPON_ENDED")
            db_coupon_status_error(claim)

            cur.execute(
                "SELECT redemption_id FROM coupon_redemptions "
                "WHERE consumer_coupon_id=%s AND status='pending' AND expires_at>UTC_TIMESTAMP() "
                "FOR UPDATE",
                (claim_id,),
            )
            if cur.fetchone():
                raise ApiError(409, "REDEMPTION_PENDING")
            # Mark stale pending intents expired without changing existing coupon or claim rows.
            cur.execute(
                "UPDATE coupon_redemptions SET status='expired' "
                "WHERE consumer_coupon_id=%s AND status='pending' AND expires_at<=UTC_TIMESTAMP()",
                (claim_id,),
            )
            redemption_id = "rdm_" + secrets.token_hex(12)
            code = verification_code(secret, redemption_id, claim_id)
            code_hash = verification_code_digest(secret, code)
            cur.execute(
                "INSERT INTO coupon_redemptions "
                "(redemption_id, consumer_coupon_id, coupon_id, consumer_ref, merchant_ref, "
                "verification_code_hash, status, expires_at, created_at) "
                "VALUES (%s,%s,%s,%s,%s,%s,'pending',DATE_ADD(UTC_TIMESTAMP(), INTERVAL 2 MINUTE),UTC_TIMESTAMP())",
                (redemption_id, claim_id, claim["coupon_id"], actor_ref, claim["merchant_ref"], code_hash),
            )
            cur.execute("SELECT expires_at FROM coupon_redemptions WHERE redemption_id=%s", (redemption_id,))
            expires_at = cur.fetchone()["expires_at"]
            stored_response = {
                "redemption": {
                    "id": redemption_id,
                    "consumer_coupon_id": int(claim_id),
                    "status": "pending",
                    "expires_at": format_rfc3339(expires_at),
                }
            }
            # response_json deliberately excludes the plaintext code; same-key replay
            # deterministically regenerates it from secret + redemption id + claim id.
            save_idempotency_response(cur, "consumer_redemption_intent_v1", actor_ref, key, 201, stored_response)
            conn.commit()
            response = json.loads(json.dumps(stored_response))
            response["redemption"]["verification_code"] = code
            return self.send_json(201, response)
        except ApiError:
            conn.rollback()
            raise
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def do_PATCH(self):
        parsed = urlsplit(self.path)
        try:
            actor_ref = self.current_actor()
            if extensions.dispatch(self, "PATCH", parsed.path, parsed.query, actor_ref, db):
                return
            return self.send_v1_error(404, "INVALID_REQUEST")
        except ApiError as exc:
            return self.send_v1_error(exc.status, exc.code)
        except Exception:
            return self.send_v1_error(500, "INTERNAL_ERROR")

    def do_DELETE(self):
        parsed = urlsplit(self.path)
        try:
            actor_ref = self.current_actor()
            if extensions.dispatch(self, "DELETE", parsed.path, parsed.query, actor_ref, db):
                return
            return self.send_v1_error(404, "INVALID_REQUEST")
        except ApiError as exc:
            return self.send_v1_error(exc.status, exc.code)
        except Exception:
            return self.send_v1_error(500, "INTERNAL_ERROR")


def main():
    HTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
