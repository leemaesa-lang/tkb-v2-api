#!/usr/bin/env python3
"""Merchant API with business-account JWT authentication and store ownership checks."""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import urllib.request
from urllib.parse import parse_qs, urlencode, urlparse

import mysql.connector

ENV_PATH = os.environ.get("MERCHANT_ENV_PATH", "/opt/tkb-v2/merchant/.env")
ALLOWED_KEYS = {"DB_HOST", "DB_PORT", "DB_USER", "DB_PASS", "DB_NAME", "APP_PORT"}
OPTIONAL_KEYS = {"APP_ENV", "STAGING_GUEST_ENABLED", "JUSO_API_KEY"}
ACCESS_TOKEN_SECONDS = 3600
REFRESH_TOKEN_SECONDS = 30 * 24 * 60 * 60
PUBLISH_UNIT_PRICE_WON = 1000
MAX_REQUEST_BYTES = 65536
MAX_PROFILE_PHOTO_BYTES = 5 * 1024 * 1024


def _valid_profile_photo(content_type, data):
    signatures = {
        "image/jpeg": lambda value: value.startswith(b"\xff\xd8\xff"),
        "image/png": lambda value: value.startswith(b"\x89PNG\r\n\x1a\n"),
        "image/webp": lambda value: len(value) >= 12 and value[:4] == b"RIFF" and value[8:12] == b"WEBP",
    }
    check = signatures.get(content_type)
    return bool(data) and len(data) <= MAX_PROFILE_PHOTO_BYTES and check is not None and check(data)


class DatabaseCouponPinVerifier:
    """Default verifier backed by the store-scoped PIN hash table."""

    def verify(self, cursor, store, pin):
        cursor.execute(
            "SELECT pin_salt, pin_hash, pin_iterations FROM store_coupon_pins WHERE store_public_id = %s",
            (store["store_public_id"],),
        )
        saved = cursor.fetchone()
        if not saved:
            return False
        iterations = int(saved["pin_iterations"])
        salt, expected = bytes(saved["pin_salt"]), bytes(saved["pin_hash"])
        if not 210000 <= iterations <= 1000000 or len(salt) != 16 or len(expected) != 32:
            raise ValueError("invalid stored PIN hash")
        actual = hashlib.pbkdf2_hmac("sha256", pin.encode("ascii"), salt, iterations)
        return hmac.compare_digest(actual, expected)


PIN_VERIFIER = DatabaseCouponPinVerifier()


def load_config():
    config = {}
    with open(ENV_PATH, encoding="utf-8") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip()
            if key not in ALLOWED_KEYS | OPTIONAL_KEYS:
                continue
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            config[key] = value

    missing = [key for key in ALLOWED_KEYS if not config.get(key)]
    if missing:
        raise RuntimeError("Missing required .env keys: " + ", ".join(sorted(missing)))
    db_port, app_port = int(config["DB_PORT"]), int(config["APP_PORT"])
    if not 1 <= db_port <= 65535 or not 1 <= app_port <= 65535:
        raise RuntimeError("Invalid port in .env")
    config["DB_PORT"], config["APP_PORT"] = str(db_port), str(app_port)
    return config


CFG = load_config()
APP_PORT = int(CFG["APP_PORT"])
STAGING_GUEST_PATH = "/api/v1/staging/business/guest-session"
STAGING_GUEST_STORE_PUBLIC_ID = "stg-store-0001"
STAGING_GUEST_BUSINESS_ACCOUNT_ID = "stg-biz-0001"
STAGING_GUEST_TTL_SECONDS = 900


class InternalGuestUnavailable(RuntimeError):
    pass


def _internal_guest_context(handler, role):
    """Return configured internal identity only when every server-side guard passes."""
    try:
        if os.getenv("APP_ENV") != "internal" or os.getenv("INTERNAL_GUEST_ENABLED", "").lower() != "true":
            raise ValueError
        database = CFG.get("DB_NAME", "")
        if os.getenv("DB_NAME") and os.getenv("DB_NAME") != database:
            raise ValueError
        allowed_databases = [item.strip() for item in os.getenv("INTERNAL_GUEST_ALLOWED_DB_NAMES", "").split(",")]
        if (not database or not allowed_databases or any(not item for item in allowed_databases)
                or database not in allowed_databases
                or any(not re.fullmatch(r"[A-Za-z0-9_]+", item) for item in allowed_databases)):
            raise ValueError
        peer = ipaddress.ip_address(getattr(handler, "client_address", ("", 0))[0])
        if not peer.is_loopback:
            raise ValueError
        raw_stores = os.getenv("INTERNAL_GUEST_STORE_PUBLIC_IDS", "")
        stores = [item.strip() for item in raw_stores.split(",")]
        if (not raw_stores.strip() or len(stores) > 100 or any(
                not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,190}", item) for item in stores
        ) or len(set(stores)) != len(stores)):
            raise ValueError
        if role != "business":
            raise ValueError
        account_id = os.getenv("INTERNAL_GUEST_BUSINESS_ACCOUNT_ID", "").strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,35}", account_id):
            raise ValueError
        return {"business_account_id": account_id, "store_public_ids": stores}
    except (ValueError, TypeError, KeyError):
        raise InternalGuestUnavailable("internal guest unavailable") from None


def _staging_guest_request_allowed(handler):
    # Staging identity is selected only by the server's deployment environment and DB.
    # Client address headers are deliberately not an authorization input.
    return (os.getenv("APP_ENV", CFG.get("APP_ENV", "")) == "staging"
            and CFG.get("DB_NAME") == "tkb_v2_staging")


def _staging_guest_store_ref(cursor):
    cursor.execute(
        "SELECT so.merchant_ref FROM store_ownerships so "
        "JOIN business_accounts ba ON ba.business_account_id=so.business_account_id "
        "WHERE so.store_public_id=%s AND so.business_account_id=%s "
        "AND so.status='ACTIVE' AND ba.status='ACTIVE' LIMIT 1",
        (STAGING_GUEST_STORE_PUBLIC_ID, STAGING_GUEST_BUSINESS_ACCOUNT_ID),
    )
    row = cursor.fetchone()
    if not row:
        return None
    merchant_ref = row["merchant_ref"]
    cursor.execute("SELECT COUNT(*) AS store_count FROM store_ownerships WHERE merchant_ref=%s", (merchant_ref,))
    count = cursor.fetchone()
    if not count or int(count["store_count"]) != 1:
        return None
    return merchant_ref


def db():
    return mysql.connector.connect(
        host=CFG["DB_HOST"], port=int(CFG["DB_PORT"]), user=CFG["DB_USER"],
        password=CFG["DB_PASS"], database=CFG["DB_NAME"], autocommit=False,
    )


def _b64url_decode(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("invalid token")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _b64url_encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _jwt_secret():
    secret = os.environ.get("BUSINESS_JWT_SECRET")
    if not isinstance(secret, str) or len(secret.encode("utf-8")) < 32:
        raise RuntimeError("business authentication unavailable")
    return secret.encode("utf-8")


def _encode_segment(value):
    return _b64url_encode(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def _issue_access_token(account_id, *, staging_guest_store_public_id=None):
    secret = _jwt_secret()
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    claims = {
        "sub": str(account_id), "role": "business", "iat": now,
        "exp": now + ACCESS_TOKEN_SECONDS, "jti": _b64url_encode(os.urandom(16)),
    }
    if staging_guest_store_public_id is not None:
        claims["staging_guest"] = True
        claims["store_public_id"] = staging_guest_store_public_id
        claims["exp"] = now + STAGING_GUEST_TTL_SECONDS
    signing_input = _encode_segment(header) + "." + _encode_segment(claims)
    signature = hmac.new(secret, signing_input.encode("ascii"), hashlib.sha256).digest()
    return signing_input + "." + _b64url_encode(signature)


def actor(handler):
    raw = handler.headers.get("Authorization", "")
    if not isinstance(raw, str) or not raw.startswith("Bearer "):
        raise ValueError("unauthorized")
    parts = raw[7:].split(".")
    if len(parts) != 3:
        raise ValueError("unauthorized")
    secret = _jwt_secret()
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    signature = _b64url_decode(parts[2])
    expected = hmac.new(secret, signing_input, hashlib.sha256).digest()
    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("unauthorized")
    if header.get("alg") != "HS256" or not hmac.compare_digest(signature, expected):
        raise ValueError("unauthorized")
    try:
        expires = int(claims.get("exp", 0))
    except (TypeError, ValueError) as exc:
        raise ValueError("unauthorized") from exc
    account_id = claims.get("sub")
    if (claims.get("role") != "business" or expires <= int(time.time())
            or not isinstance(account_id, str) or not account_id or len(account_id) > 36):
        raise ValueError("unauthorized")
    if claims.get("staging_guest") is True:
        try:
            issued = int(claims.get("iat", 0))
        except (TypeError, ValueError):
            raise ValueError("unauthorized") from None
        store_public_id = claims.get("store_public_id")
        if (store_public_id != STAGING_GUEST_STORE_PUBLIC_ID
                or account_id != STAGING_GUEST_BUSINESS_ACCOUNT_ID
                or expires - issued > STAGING_GUEST_TTL_SECONDS
                or issued > int(time.time()) + 60
                or not _staging_guest_request_allowed(handler)):
            raise ValueError("unauthorized")
        handler._staging_guest_store_public_id = STAGING_GUEST_STORE_PUBLIC_ID
    return account_id


def _dashboard_actor(handler):
    """Validate a dashboard-admin HS256 token using its independent secret."""
    raw = handler.headers.get("Authorization", "")
    if not isinstance(raw, str) or not raw.startswith("Bearer "):
        raise ValueError("unauthorized")
    parts = raw[7:].split(".")
    if len(parts) != 3:
        raise ValueError("unauthorized")
    secret = os.environ.get("DASHBOARD_JWT_SECRET")
    if not isinstance(secret, str) or len(secret.encode("utf-8")) < 32:
        raise RuntimeError("dashboard authentication unavailable")
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    signature = _b64url_decode(parts[2])
    expected = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    if (not isinstance(header, dict) or not isinstance(claims, dict)
            or header.get("alg") != "HS256" or not hmac.compare_digest(signature, expected)):
        raise ValueError("unauthorized")
    expires = claims.get("exp")
    if (isinstance(expires, bool) or not isinstance(expires, (int, float))
            or expires <= int(time.time()) or claims.get("role") != "dashboard_admin"):
        raise ValueError("unauthorized")
    scope = claims.get("scope")
    if isinstance(scope, str):
        scopes = scope.split()
    elif isinstance(scope, list) and all(isinstance(item, str) for item in scope):
        scopes = scope
    else:
        scopes = []
    write_stores = claims.get("wallet_write_store_public_ids")
    if not isinstance(write_stores, list) or any(not isinstance(item, str) for item in write_stores):
        write_stores = []
    read_stores = claims.get("wallet_read_store_public_ids")
    if not isinstance(read_stores, list) or any(not isinstance(item, str) for item in read_stores):
        read_stores = []
    store_ids = claims.get("store_public_ids")
    if not isinstance(store_ids, list) or any(not isinstance(item, str) for item in store_ids):
        store_ids = []
    return {
        "scopes": set(scopes),
        "store_public_ids": set(store_ids),
        "sub": claims.get("sub"),
        "wallet_read_stores": set(read_stores),
        "wallet_write_stores": set(write_stores),
    }


def _password_parts(encoded_hash):
    if not isinstance(encoded_hash, str):
        raise ValueError("invalid password hash")
    fields = encoded_hash.split("$")
    if len(fields) != 4 or fields[0] != "pbkdf2_sha256":
        raise ValueError("invalid password hash")
    try:
        iterations = int(fields[1])
        salt = base64.b64decode(fields[2], validate=True)
        digest = base64.b64decode(fields[3], validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid password hash") from exc
    if (iterations < 210000 or iterations > 2000000 or not salt
            or len(digest) != hashlib.sha256().digest_size):
        raise ValueError("invalid password hash")
    return iterations, salt, digest


def _refresh_hash(refresh_token):
    return hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()


def _clean_datetime(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


_NOTIFICATION_ISO8601 = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$"
)


def _notification_datetime(value):
    if not isinstance(value, str) or len(value) > 40 or not _NOTIFICATION_ISO8601.fullmatch(value):
        raise ValueError("timezone-qualified ISO-8601 timestamp required")
    return _clean_datetime(value)


def _notification_iso(value):
    if hasattr(value, "isoformat"):
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        return value.isoformat(timespec="microseconds").rstrip("0").rstrip(".") + "Z"
    return str(value)


def _date_value(value):
    return value.isoformat(timespec="seconds") if isinstance(value, datetime) else value


def _region_catalogue_dto(row):
    sido = row.get("sido_name") or ""
    sigungu = row.get("sigungu_name") or ""
    dong = row.get("dong_name") or ""
    return {
        "regionCode": row["region_code"],
        "parentRegionCode": row.get("parent_region_code"),
        "codeSystem": "MOIS_ADMIN_DONG",
        "level": 3 if dong.strip() else (2 if sigungu.strip() else 1),
        "sidoName": sido,
        "sigunguName": sigungu,
        "dongName": dong,
        "isActive": bool(row["is_active"]),
    }


def _active_categories(cursor):
    cursor.execute(
        "SELECT category_code, category_name FROM category_master "
        "WHERE is_active=1 ORDER BY sort_order, category_code"
    )
    categories = cursor.fetchall()
    cursor.execute(
        "SELECT sm.category_code, sm.subcategory_code, sm.subcategory_name "
        "FROM subcategory_master sm JOIN category_master cm "
        "ON cm.category_code=sm.category_code "
        "WHERE sm.is_active=1 AND cm.is_active=1 "
        "ORDER BY sm.category_code, sm.sort_order, sm.subcategory_code"
    )
    subcategories = cursor.fetchall()
    grouped = {row["category_code"]: [] for row in categories}
    for row in subcategories:
        if row["category_code"] in grouped:
            grouped[row["category_code"]].append({
                "subcategoryCode": row["subcategory_code"],
                "subcategoryName": row["subcategory_name"],
            })
    return {"categories": [{
        "categoryCode": row["category_code"],
        "categoryName": row["category_name"],
        "subcategories": grouped[row["category_code"]],
    } for row in categories]}


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_bytes(self, status, content_type, data):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def error(self, status, code, message):
        return self.send_json(status, {"code": code, "message": message})

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid content length") from exc
        if length < 1 or length > MAX_REQUEST_BYTES:
            raise ValueError("invalid request size")
        value = json.loads(self.rfile.read(length))
        if not isinstance(value, dict):
            raise ValueError("JSON body must be an object")
        return value

    def _body(self):
        try:
            return self.read_json()
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
            self.error(400, "INVALID_REQUEST", "요청 본문이 올바르지 않습니다.")
            return None

    def _actor(self):
        try:
            if "Authorization" not in self.headers:
                if os.getenv("APP_ENV", CFG.get("APP_ENV", "")) in {"staging", "internal"}:
                    if CFG.get("DB_NAME") != "tkb_v2_staging":
                        raise InternalGuestUnavailable("staging database mismatch")
                    self._internal_guest_store_public_ids = [STAGING_GUEST_STORE_PUBLIC_ID]
                    self._staging_guest_store_public_id = STAGING_GUEST_STORE_PUBLIC_ID
                    return STAGING_GUEST_BUSINESS_ACCOUNT_ID
            return actor(self)
        except InternalGuestUnavailable:
            self.error(503, "GUEST_UNAVAILABLE", "내부 게스트 기능을 사용할 수 없습니다.")
        except RuntimeError:
            self.error(503, "SERVICE_UNAVAILABLE", "인증 서비스를 사용할 수 없습니다.")
        except Exception:
            self.error(401, "UNAUTHORIZED", "인증이 필요합니다.")
        return None

    def _dashboard_authorized(self, store_public_id, required_scope="wallet:write"):
        try:
            dashboard = _dashboard_actor(self)
        except RuntimeError:
            self.error(503, "SERVICE_UNAVAILABLE", "인증 서비스를 사용할 수 없습니다.")
            return False
        except Exception:
            self.error(401, "UNAUTHORIZED", "인증이 필요합니다.")
            return False
        allowed_stores = (dashboard["wallet_read_stores"] if required_scope == "wallet:read"
                          else dashboard["wallet_write_stores"])
        if (required_scope not in dashboard["scopes"]
                or store_public_id not in allowed_stores):
            self.error(403, "FORBIDDEN", "해당 매장 지갑에 대한 권한이 없습니다.")
            return False
        return True

    def _wallet_idempotency_key(self):
        key = self.headers.get("Idempotency-Key", "")
        if not isinstance(key, str) or not key.strip() or len(key.strip()) > 128:
            self.error(400, "IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key 헤더가 필요합니다.")
            return None
        return key.strip()

    def _event_credit_grant(self, conn, cursor, store_public_id, key, amount_won, validity_days):
        cursor.execute(
            "SELECT entry_public_id, entry_type, amount_won, occurred_at, expires_at "
            "FROM wallet_deposits WHERE store_public_id = %s AND idempotency_key = %s FOR UPDATE",
            (store_public_id, key),
        )
        prior = cursor.fetchone()
        if prior:
            cursor.execute(
                "SELECT lot_uuid, amount_won, expires_at FROM wallet_credit_lots "
                "WHERE source_entry_public_id = %s FOR UPDATE",
                (prior["entry_public_id"],),
            )
            lot = cursor.fetchone()
            same_request = (prior["entry_type"] == "EVENT_CREDIT_GRANT"
                            and int(prior["amount_won"]) == amount_won and lot is not None
                            and int(lot["amount_won"]) == amount_won)
            if same_request:
                expected_expiry = prior["occurred_at"] + timedelta(days=validity_days)
                same_request = lot["expires_at"] == expected_expiry
            if not same_request:
                conn.rollback()
                return self.error(409, "CONFLICT", "Idempotency-Key가 다른 요청에 사용되었습니다.")
            result = {"entryPublicId": prior["entry_public_id"], "lotUUID": str(lot["lot_uuid"]),
                      "amountWon": amount_won, "expiresAt": _date_value(lot["expires_at"])}
            conn.commit()
            return self.send_json(201, result)

        cursor.execute("SELECT NOW(6) AS grant_time")
        grant_time = cursor.fetchone()["grant_time"]
        expires_at = grant_time + timedelta(days=validity_days)
        cursor.execute(
            "SELECT COALESCE(SUM(amount_won), 0) AS balance FROM wallet_deposits "
            "WHERE store_public_id = %s",
            (store_public_id,),
        )
        balance_after = int(cursor.fetchone()["balance"] or 0) + amount_won
        entry_id, lot_uuid = str(uuid.uuid4()), str(uuid.uuid4())
        cursor.execute(
            "INSERT INTO wallet_deposits (entry_public_id, store_public_id, entry_type, amount_won, "
            "balance_after_won, idempotency_key, memo, occurred_at, expires_at, clawback_at) "
            "VALUES (%s, %s, 'EVENT_CREDIT_GRANT', %s, %s, %s, %s, %s, %s, NULL)",
            (entry_id, store_public_id, amount_won, balance_after, key,
             "행사 크레딧 지급", grant_time, expires_at),
        )
        cursor.execute(
            "INSERT INTO wallet_credit_lots (lot_uuid, store_public_id, source_entry_public_id, "
            "amount_won, remaining_won, expires_at, clawback_at, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, NULL, %s)",
            (lot_uuid, store_public_id, entry_id, amount_won, amount_won, expires_at, grant_time),
        )
        conn.commit()
        return self.send_json(201, {"entryPublicId": entry_id, "lotUUID": lot_uuid,
                                    "amountWon": amount_won, "expiresAt": _date_value(expires_at)})

    def _clawback_lot(self, conn, cursor, store_public_id, lot_uuid, key, *, commit=True, allow_empty=False):
        memo = "event credit clawback lot:" + str(lot_uuid)
        cursor.execute(
            "SELECT entry_public_id, entry_type, amount_won, memo, occurred_at "
            "FROM wallet_deposits WHERE store_public_id = %s AND idempotency_key = %s FOR UPDATE",
            (store_public_id, key),
        )
        prior = cursor.fetchone()
        if prior:
            if prior["entry_type"] != "EVENT_CREDIT_CLAWBACK" or prior["memo"] != memo:
                return None, (409, "CONFLICT", "Idempotency-Key가 다른 요청에 사용되었습니다.")
            return {"lotUUID": str(lot_uuid), "amountWon": -int(prior["amount_won"]),
                    "clawbackAt": _date_value(prior["occurred_at"]), "status": "clawed_back"}, None

        cursor.execute(
            "SELECT lot_uuid, remaining_won, clawback_at FROM wallet_credit_lots "
            "WHERE store_public_id = %s AND lot_uuid = %s FOR UPDATE",
            (store_public_id, str(lot_uuid)),
        )
        lot = cursor.fetchone()
        if not lot:
            return None, (404, "NOT_FOUND", "크레딧 lot을 찾을 수 없습니다.")
        if lot["clawback_at"] is not None:
            return None, (409, "CONFLICT", "이미 회수된 크레딧 lot입니다.")
        remaining = int(lot["remaining_won"])
        if remaining <= 0:
            if not allow_empty:
                return None, (409, "CONFLICT", "회수할 잔여 크레딧이 없습니다.")
            cursor.execute("SELECT NOW(6) AS clawback_time")
            clawback_time = cursor.fetchone()["clawback_time"]
            cursor.execute(
                "UPDATE wallet_credit_lots SET remaining_won = 0, clawback_at = %s "
                "WHERE store_public_id = %s AND lot_uuid = %s AND clawback_at IS NULL",
                (clawback_time, store_public_id, str(lot_uuid)),
            )
            return {"lotUUID": str(lot_uuid), "amountWon": 0,
                    "clawbackAt": _date_value(clawback_time), "status": "expired"}, None
        cursor.execute(
            "SELECT COALESCE(SUM(amount_won), 0) AS balance FROM wallet_deposits "
            "WHERE store_public_id = %s",
            (store_public_id,),
        )
        balance_after = int(cursor.fetchone()["balance"] or 0) - remaining
        entry_id = str(uuid.uuid4())
        cursor.execute(
            "SELECT NOW(6) AS clawback_time")
        clawback_time = cursor.fetchone()["clawback_time"]
        cursor.execute(
            "INSERT INTO wallet_deposits (entry_public_id, store_public_id, entry_type, amount_won, "
            "balance_after_won, idempotency_key, memo, occurred_at, expires_at, clawback_at) "
            "VALUES (%s, %s, 'EVENT_CREDIT_CLAWBACK', %s, %s, %s, %s, %s, NULL, %s)",
            (entry_id, store_public_id, -remaining, balance_after, key, memo, clawback_time, clawback_time),
        )
        cursor.execute(
            "UPDATE wallet_credit_lots SET remaining_won = 0, clawback_at = %s "
            "WHERE store_public_id = %s AND lot_uuid = %s AND clawback_at IS NULL",
            (clawback_time, store_public_id, str(lot_uuid)),
        )
        if cursor.rowcount != 1:
            return None, (409, "CONFLICT", "크레딧 lot 상태가 변경되었습니다.")
        result = {"lotUUID": str(lot_uuid), "amountWon": remaining,
                  "clawbackAt": _date_value(clawback_time), "status": "clawed_back"}
        if commit:
            conn.commit()
        return result, None

    def _verify_coupon_pin(self, cursor, store, pin):
        verifier = PIN_VERIFIER
        if verifier is None or not callable(getattr(verifier, "verify", None)):
            raise RuntimeError("PIN verifier unavailable")
        return bool(verifier.verify(cursor, store, pin))

    def _owned_store(self, cursor, account_id, store_public_id, *, lock=False):
        guest_store_id = getattr(self, "_staging_guest_store_public_id", None)
        if guest_store_id and account_id != STAGING_GUEST_BUSINESS_ACCOUNT_ID:
            return None
        internal_store_ids = getattr(self, "_internal_guest_store_public_ids", None)
        if internal_store_ids is not None and store_public_id not in internal_store_ids:
            return None
        suffix = " FOR UPDATE" if lock else ""
        cursor.execute(
            "SELECT so.store_public_id, so.business_account_id, so.merchant_ref, so.store_name, so.industry, so.phone, so.status, "
            "so.road_address, so.detail_address, so.postal_code, so.province, so.district, "
            "so.administrative_district, so.administrative_code, so.latitude, so.longitude, "
            "so.location_confirmed, so.extra_address, so.business_type, so.business_kind, "
            "so.representative, so.business_number, so.referrer_number, so.owner_phone, so.photo_count, "
            "so.operating, so.coupon_publish_on, so.coupon_exposure_on, "
            "so.region_code, so.category_code, so.subcategory_code "
            "FROM store_ownerships AS so "
            "JOIN business_accounts AS ba ON ba.business_account_id = so.business_account_id "
            "WHERE so.business_account_id = %s AND so.store_public_id = %s "
            "AND so.status = 'ACTIVE' AND ba.status = 'ACTIVE'" + suffix,
            (account_id, store_public_id),
        )
        store = cursor.fetchone()
        if store and guest_store_id:
            cursor.execute(
                "SELECT COUNT(*) AS store_count FROM store_ownerships WHERE merchant_ref=%s",
                (store["merchant_ref"],),
            )
            count = cursor.fetchone()
            if not count or int(count["store_count"]) != 1:
                return None
        return store

    def _store_profile_dto(self, row):
        return {
            "storePublicId": row["store_public_id"], "name": row["store_name"],
            "industry": row.get("industry") or "", "phone": row.get("phone") or "",
            "roadAddress": row.get("road_address") or "", "detailAddress": row.get("detail_address") or "",
            "postalCode": row.get("postal_code"), "province": row.get("province"),
            "district": row.get("district"), "administrativeDistrict": row.get("administrative_district"),
            "region": " ".join(part for part in (row.get("province"), row.get("district"), row.get("administrative_district")) if part),
            "administrativeCode": row.get("administrative_code"),
            "latitude": float(row["latitude"]) if row.get("latitude") is not None else None,
            "longitude": float(row["longitude"]) if row.get("longitude") is not None else None,
            "locationConfirmed": bool(row.get("location_confirmed")),
            "extraAddress": row.get("extra_address"), "businessType": row.get("business_type"),
            "businessKind": row.get("business_kind") or row.get("industry") or "",
            "representative": row.get("representative") or "", "bizNumber": row.get("business_number") or "",
            "referrerNumber": row.get("referrer_number") or "", "ownerPhone": row.get("owner_phone") or "",
            "photoCount": int(row.get("photo_count") or 0), "operating": bool(row.get("operating")),
            "couponPublishOn": bool(row.get("coupon_publish_on")),
            "couponExposureOn": bool(row.get("coupon_exposure_on")), "certStatus": "UNVERIFIED",
            "regionCode": row.get("region_code"), "categoryCode": row.get("category_code"),
            "subcategoryCode": row.get("subcategory_code"),
        }

    def _update_store_profile(self, conn, cursor, store, store_public_id, body):
        if "storePublicId" in body or "merchant_ref" in body:
            conn.rollback()
            return self.error(400, "INVALID_REQUEST", "매장 식별 정보는 변경할 수 없습니다.")
        string_fields = {
            "name": ("store_name", 191), "industry": ("industry", 120), "phone": ("phone", 32),
            "roadAddress": ("road_address", 500), "detailAddress": ("detail_address", 300),
            "postalCode": ("postal_code", 20), "province": ("province", 80),
            "district": ("district", 120), "administrativeDistrict": ("administrative_district", 120),
            "administrativeCode": ("administrative_code", 10), "extraAddress": ("extra_address", 300),
            "businessType": ("business_type", 120), "businessKind": ("business_kind", 120),
            "representative": ("representative", 120), "bizNumber": ("business_number", 20),
            "referrerNumber": ("referrer_number", 120), "ownerPhone": ("owner_phone", 32),
        }
        updates, values = [], []
        for key, (column, limit) in string_fields.items():
            if key not in body:
                continue
            value = body[key]
            if value is not None and (not isinstance(value, str) or len(value.strip()) > limit):
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "매장 정보를 확인해 주세요.")
            if key == "administrativeCode" and value is not None and not re.fullmatch(r"[0-9]{10}", value.strip()):
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "행정동 코드를 확인해 주세요.")
            updates.append(column + " = %s")
            values.append(value.strip() if isinstance(value, str) else None)
        if "regionCode" in body:
            region_code = body["regionCode"]
            if not isinstance(region_code, str) or not re.fullmatch(r"[0-9]{10}", region_code):
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "활성 MOIS 행정동 코드를 확인해 주세요.")
            cursor.execute(
                "SELECT region_code FROM region_master WHERE region_code=%s "
                "AND code_system='MOIS_ADMIN_DONG' AND is_active=1 AND level=3 LIMIT 1",
                (region_code,),
            )
            if not cursor.fetchone():
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "활성 MOIS 행정동 코드를 확인해 주세요.")
            updates.extend(("region_code = %s", "region_code_system = %s"))
            values.extend((region_code, "MOIS_ADMIN_DONG"))
        has_category_code = "categoryCode" in body
        has_subcategory_code = "subcategoryCode" in body
        if has_category_code != has_subcategory_code:
            conn.rollback()
            return self.error(400, "INVALID_REQUEST", "대분류와 소분류를 함께 지정해 주세요.")
        if has_category_code:
            category_code = body["categoryCode"]
            subcategory_code = body["subcategoryCode"]
            if (not isinstance(category_code, str) or not category_code.strip() or len(category_code.strip()) > 64
                    or not isinstance(subcategory_code, str) or not subcategory_code.strip()
                    or len(subcategory_code.strip()) > 64):
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "활성 대분류와 소분류를 확인해 주세요.")
            category_code = category_code.strip()
            subcategory_code = subcategory_code.strip()
            cursor.execute(
                "SELECT cm.category_code FROM category_master cm JOIN subcategory_master sm "
                "ON sm.category_code=cm.category_code WHERE cm.category_code=%s AND sm.subcategory_code=%s "
                "AND cm.is_active=1 AND sm.is_active=1 LIMIT 1",
                (category_code, subcategory_code),
            )
            if not cursor.fetchone():
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "활성 대분류와 소분류 조합을 확인해 주세요.")
            updates.extend(("category_code = %s", "subcategory_code = %s"))
            values.extend((category_code, subcategory_code))
        for key, low, high in (("latitude", -90, 90), ("longitude", -180, 180)):
            if key not in body:
                continue
            value = body[key]
            if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))
                                      or not low <= value <= high):
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "매장 좌표를 확인해 주세요.")
            updates.append(key + " = %s")
            values.append(value)
        if "locationConfirmed" in body:
            value = body["locationConfirmed"]
            if not isinstance(value, bool):
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "매장 위치 확인 상태를 확인해 주세요.")
            updates.append("location_confirmed = %s")
            values.append(1 if value else 0)
        for key, column in (("operating", "operating"), ("couponPublishOn", "coupon_publish_on"),
                            ("couponExposureOn", "coupon_exposure_on")):
            if key in body:
                value = body[key]
                if not isinstance(value, bool):
                    conn.rollback()
                    return self.error(400, "INVALID_REQUEST", "매장 설정을 확인해 주세요.")
                updates.append(column + " = %s")
                values.append(1 if value else 0)
        if "photoCount" in body:
            value = body["photoCount"]
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 1000:
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "매장 사진 수를 확인해 주세요.")
            updates.append("photo_count = %s")
            values.append(value)
        if updates:
            cursor.execute(
                "UPDATE store_ownerships SET " + ", ".join(updates) +
                " WHERE store_public_id = %s AND business_account_id = %s AND status = 'ACTIVE'",
                (*values, store_public_id, store["business_account_id"]),
            )
        cursor.execute(
            "SELECT so.store_public_id, so.merchant_ref, so.store_name, so.industry, so.phone, so.status, "
            "so.road_address, so.detail_address, so.postal_code, so.province, so.district, "
            "so.administrative_district, so.administrative_code, so.latitude, so.longitude, "
            "so.location_confirmed, so.extra_address, so.business_type, so.business_kind, "
            "so.representative, so.business_number, so.referrer_number, so.owner_phone, so.photo_count, "
            "so.operating, so.coupon_publish_on, so.coupon_exposure_on, "
            "so.region_code, so.category_code, so.subcategory_code "
            "FROM store_ownerships so WHERE so.store_public_id = %s AND so.business_account_id = %s "
            "AND so.status = 'ACTIVE' FOR UPDATE",
            (store_public_id, store["business_account_id"]),
        )
        updated = cursor.fetchone()
        if not updated:
            conn.rollback()
            return self.error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
        conn.commit()
        return self.send_json(200, self._store_profile_dto(updated))

    def _coupon_dto(self, row, store_public_id):
        rules_json = row.get("rules_json")
        if isinstance(rules_json, str):
            rules_json = json.loads(rules_json)
        target_region_codes = row.get("target_region_codes")
        if isinstance(target_region_codes, str):
            target_region_codes = json.loads(target_region_codes)
        return {
            "couponPublicId": row["coupon_public_id"],
            "storePublicId": store_public_id,
            "title": row["title"],
            "status": row["status"],
            "discountType": row["discount_type"],
            "discountValue": row["discount_value"],
            "expiresAt": _date_value(row["expires_at"]),
            "issuedCount": row["issued_count"],
            "claimedCount": row["claimed_count"],
            "rulesJson": rules_json,
            "targetRegionCodes": target_region_codes if row.get("target_region_code_system") == "MOIS_ADMIN_DONG" else None,
            "targetRegionCodeSystem": row.get("target_region_code_system"),
            "categoryCode": row.get("category_code"),
            "subcategoryCode": row.get("subcategory_code"),
        }

    def _address_search(self, raw_query):
        params = parse_qs(raw_query, keep_blank_values=True)
        if (set(params) - {"keyword", "page", "pageSize"}
                or any(len(params.get(key, [])) != 1 for key in ("keyword", "page", "pageSize") if key in params)
                or "keyword" not in params):
            return self.error(400, "INVALID_REQUEST", "주소 검색 조건을 확인해 주세요.")
        keyword = params["keyword"][0].strip()
        if not keyword or len(keyword) > 120:
            return self.error(400, "INVALID_REQUEST", "주소 검색 조건을 확인해 주세요.")
        page, page_size = 1, 20
        for key, default, low, high in (
            ("page", 1, 1, None), ("pageSize", 20, 1, 100),
        ):
            if key not in params:
                value = default
            else:
                raw = params[key][0]
                if not re.fullmatch(r"[0-9]+", raw):
                    return self.error(400, "INVALID_REQUEST", "주소 검색 조건을 확인해 주세요.")
                try:
                    value = int(raw)
                except ValueError:
                    return self.error(400, "INVALID_REQUEST", "주소 검색 조건을 확인해 주세요.")
            if value < low or (high is not None and value > high):
                return self.error(400, "INVALID_REQUEST", "주소 검색 조건을 확인해 주세요.")
            if key == "page":
                page = value
            else:
                page_size = value

        api_key = CFG.get("JUSO_API_KEY") or os.environ.get("JUSO_API_KEY")
        if not api_key:
            return self.error(503, "SERVICE_UNAVAILABLE", "주소 검색 서비스를 사용할 수 없습니다.")
        request_url = "https://business.juso.go.kr/addrlink/addrLinkApi.do?" + urlencode({
            "confmKey": api_key,
            "currentPage": page,
            "countPerPage": page_size,
            "keyword": keyword,
            "resultType": "json",
        })
        try:
            request = urllib.request.Request(request_url, headers={"Accept": "application/json"}, method="GET")
            with urllib.request.urlopen(request, timeout=5) as response:
                provider_payload = json.loads(response.read().decode("utf-8"))
            provider_results = provider_payload["results"]
            common = provider_results["common"]
            if str(common.get("errorCode")) != "0":
                raise ValueError("provider error")
            provider_items = provider_results.get("juso")
            if not isinstance(provider_items, list):
                raise ValueError("invalid provider response")
            total_count = int(common["totalCount"] or 0)
            if total_count < 0:
                raise ValueError("invalid provider count")

            def provider_text(item, key, allow_empty=False):
                value = item.get(key)
                if not isinstance(value, str) or (not allow_empty and not value):
                    raise ValueError("missing provider field")
                return value

            def provider_optional_text(item, key):
                value = item.get(key)
                if value is None or value == "":
                    return None
                if not isinstance(value, str):
                    raise ValueError("invalid optional provider field")
                return value

            for item in provider_items:
                if not isinstance(item, dict):
                    raise ValueError("invalid provider address")
                for key in ("roadAddr", "roadAddrPart1", "jibunAddr", "zipNo", "siNm", "admCd"):
                    provider_text(item, key)
                provider_text(item, "sggNm", allow_empty=True)
                provider_text(item, "emdNm", allow_empty=True)
                provider_optional_text(item, "roadAddrPart2")
                provider_optional_text(item, "rnMgtSn")
                provider_optional_text(item, "bdMgtSn")

            adm_codes = sorted({
                item.get("admCd") for item in provider_items
                if isinstance(item, dict) and isinstance(item.get("admCd"), str) and item.get("admCd")
            })
            mapped_regions = {}
            if adm_codes:
                conn = db()
                try:
                    cursor = conn.cursor(dictionary=True)
                    placeholders = ",".join(["%s"] * len(adm_codes))
                    cursor.execute(
                        "SELECT mapping.source_code, mapping.region_code FROM region_code_mappings AS mapping "
                        "JOIN region_master AS destination ON destination.region_code=mapping.region_code "
                        "AND destination.code_system='MOIS_ADMIN_DONG' AND destination.is_active=1 "
                        "AND CHAR_LENGTH(destination.region_code)=10 "
                        "AND BINARY destination.region_code REGEXP BINARY '^[0-9]{10}$' "
                        "WHERE mapping.source_system=%s AND mapping.source_code IN (" + placeholders + ") "
                        "AND mapping.is_verified=1 AND mapping.source_revision IS NOT NULL "
                        "AND mapping.source_revision<>'' AND mapping.valid_from<=CURRENT_TIMESTAMP(6) "
                        "AND (mapping.valid_to IS NULL OR mapping.valid_to>CURRENT_TIMESTAMP(6)) "
                        "ORDER BY mapping.source_code, mapping.valid_from DESC",
                        ("JUSO_ADM_CD", *adm_codes),
                    )
                    candidates = {}
                    for mapping in cursor.fetchall():
                        candidates.setdefault(mapping["source_code"], set()).add(mapping["region_code"])
                    mapped_regions = {
                        code: next(iter(regions)) for code, regions in candidates.items() if len(regions) == 1
                    }
                    cursor.close()
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    conn.close()

            items = []
            for item in provider_items:
                adm_code = provider_text(item, "admCd")
                region_code = mapped_regions.get(adm_code)
                items.append({
                    "roadAddress": provider_text(item, "roadAddr"),
                    "roadAddressBase": provider_text(item, "roadAddrPart1"),
                    "roadAddressExtra": provider_optional_text(item, "roadAddrPart2"),
                    "jibunAddress": provider_text(item, "jibunAddr"),
                    "postalCode": provider_text(item, "zipNo"),
                    "sidoName": provider_text(item, "siNm"),
                    "sigunguName": provider_text(item, "sggNm", allow_empty=True),
                    "emdName": provider_text(item, "emdNm", allow_empty=True),
                    "providerAdmCd": adm_code,
                    "regionCode": region_code,
                    "regionMappingStatus": "MAPPED" if region_code is not None else "UNMAPPED",
                    "roadCode": provider_optional_text(item, "rnMgtSn"),
                    "buildingManagementNumber": provider_optional_text(item, "bdMgtSn"),
                })
            return self.send_json(200, {
                "items": items, "page": page, "pageSize": page_size, "totalCount": total_count,
            })
        except Exception:
            return self.error(503, "SERVICE_UNAVAILABLE", "주소 검색 서비스를 사용할 수 없습니다.")

    def _active_business_account(self, cursor, account_id, *, lock=False):
        cursor.execute(
            "SELECT business_account_id FROM business_accounts "
            "WHERE business_account_id = %s AND status = 'ACTIVE'" + (" FOR UPDATE" if lock else ""),
            (account_id,),
        )
        return cursor.fetchone()

    def _get_business_profile_photo(self):
        account_id = self._actor()
        if account_id is None:
            return
        conn = None
        try:
            conn = db()
            cursor = conn.cursor(dictionary=True)
            if not self._active_business_account(cursor, account_id):
                conn.rollback()
                return self.error(404, "NOT_FOUND", "사업자 계정을 찾을 수 없습니다.")
            cursor.execute(
                "SELECT content_type, content_bytes FROM member_profile_photos "
                "WHERE member_type = 'business' AND member_ref = %s LIMIT 1",
                (account_id,),
            )
            photo = cursor.fetchone()
            if not photo:
                conn.commit()
                return self.error(404, "NOT_FOUND", "등록된 프로필 사진이 없습니다.")
            content_type = photo.get("content_type")
            content_bytes = photo.get("content_bytes")
            if not _valid_profile_photo(content_type, content_bytes):
                conn.rollback()
                return self.error(503, "SERVICE_UNAVAILABLE", "프로필 사진을 불러올 수 없습니다.")
            conn.commit()
            return self.send_bytes(200, content_type, bytes(content_bytes))
        except Exception:
            if conn:
                conn.rollback()
            return self.error(503, "SERVICE_UNAVAILABLE", "프로필 사진을 불러올 수 없습니다.")
        finally:
            if conn:
                conn.close()

    def _put_business_profile_photo(self):
        account_id = self._actor()
        if account_id is None:
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except (TypeError, ValueError):
            return self.error(400, "INVALID_PROFILE_PHOTO", "사진 크기가 올바르지 않습니다.")
        if length < 1 or length > MAX_PROFILE_PHOTO_BYTES:
            return self.error(400, "INVALID_PROFILE_PHOTO", "사진은 5 MiB 이하의 이미지여야 합니다.")
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        data = self.rfile.read(length)
        if len(data) != length or not _valid_profile_photo(content_type, data):
            return self.error(400, "INVALID_PROFILE_PHOTO", "JPEG, PNG 또는 WebP 이미지 바이트를 확인해 주세요.")
        conn = None
        try:
            conn = db()
            cursor = conn.cursor(dictionary=True)
            if not self._active_business_account(cursor, account_id, lock=True):
                conn.rollback()
                return self.error(404, "NOT_FOUND", "사업자 계정을 찾을 수 없습니다.")
            cursor.execute(
                "SELECT photo_id FROM member_profile_photos "
                "WHERE member_type = 'business' AND member_ref = %s FOR UPDATE",
                (account_id,),
            )
            existing = cursor.fetchone()
            photo_id = str(existing["photo_id"]) if existing else str(uuid.uuid4())
            cursor.execute(
                "INSERT INTO member_profile_photos "
                "(photo_id, member_type, member_ref, content_type, content_bytes, content_sha256, byte_length) "
                "VALUES (%s, 'business', %s, %s, %s, %s, %s) "
                "ON DUPLICATE KEY UPDATE content_type = VALUES(content_type), "
                "content_bytes = VALUES(content_bytes), content_sha256 = VALUES(content_sha256), "
                "byte_length = VALUES(byte_length), updated_at = NOW(6)",
                (photo_id, account_id, content_type, data, hashlib.sha256(data).hexdigest(), len(data)),
            )
            conn.commit()
            return self.send_json(200, {"profilePhotoId": photo_id})
        except Exception:
            if conn:
                conn.rollback()
            return self.error(503, "SERVICE_UNAVAILABLE", "프로필 사진을 저장할 수 없습니다.")
        finally:
            if conn:
                conn.close()

    def _delete_business_profile_photo(self):
        account_id = self._actor()
        if account_id is None:
            return
        conn = None
        try:
            conn = db()
            cursor = conn.cursor(dictionary=True)
            if not self._active_business_account(cursor, account_id, lock=True):
                conn.rollback()
                return self.error(404, "NOT_FOUND", "사업자 계정을 찾을 수 없습니다.")
            cursor.execute(
                "DELETE FROM member_profile_photos "
                "WHERE member_type = 'business' AND member_ref = %s",
                (account_id,),
            )
            conn.commit()
            return self.send_json(200, {"deleted": True})
        except Exception:
            if conn:
                conn.rollback()
            return self.error(503, "SERVICE_UNAVAILABLE", "프로필 사진을 삭제할 수 없습니다.")

    def _campaign_dto(self, row):
        target_codes = row["target_region_codes"]
        metadata = row["campaign_json"]
        if isinstance(target_codes, str):
            target_codes = json.loads(target_codes)
        if isinstance(metadata, str):
            metadata = json.loads(metadata)
        if not isinstance(metadata, dict) or not isinstance(target_codes, list):
            raise ValueError("invalid campaign JSON")
        return {
            "id": str(row["campaign_public_id"]),
            "storePublicId": row["store_public_id"],
            "kind": row["kind"],
            "title": row["title"],
            "status": row["status"],
            "targetRegionCodes": target_codes,
            "createdAt": _date_value(row["created_at"]),
            "metadata": metadata,
        }

    def _validated_campaign(self, body):
        allowed = {"kind", "title", "status", "targetRegionCodes", "metadata"}
        if set(body) - allowed:
            return None
        kind = body.get("kind")
        title = body.get("title")
        status = body.get("status", "off")
        codes = body.get("targetRegionCodes")
        metadata = body.get("metadata", {})
        if (kind not in {"JOB", "EXPERIENCE"} or not isinstance(title, str)
                or not 1 <= len(title.strip()) <= 120
                or status not in {"published", "off"}
                or not isinstance(codes, list) or not 1 <= len(codes) <= 4000
                or any(not isinstance(code, str) or not re.fullmatch(r"[0-9]{10}", code) for code in codes)
                or len(set(codes)) != len(codes) or not isinstance(metadata, dict)):
            return None

        forbidden_coordinate_keys = {
            "lat", "latitude", "lng", "lon", "longitude", "coordinates", "gps", "geolocation"
        }

        def has_coordinates(value):
            if isinstance(value, dict):
                return any(str(key).casefold() in forbidden_coordinate_keys or has_coordinates(item)
                           for key, item in value.items())
            if isinstance(value, list):
                return any(has_coordinates(item) for item in value)
            return False

        if has_coordinates(metadata):
            return None
        return {
            "kind": kind,
            "title": title.strip(),
            "status": status,
            "target_region_codes": codes,
            "metadata": metadata,
        }

    def _campaign_collection(self, method, store_public_id, body=None, account_id=None):
        if account_id is None:
            account_id = self._actor()
        if account_id is None:
            return
        validated = self._validated_campaign(body) if method == "POST" else None
        if method == "POST" and validated is None:
            return self.error(400, "INVALID_REQUEST", "캠페인 정보를 확인해 주세요.")
        key = None
        if method == "POST":
            key = self.headers.get("Idempotency-Key", "")
            if not isinstance(key, str) or not key.strip() or len(key.strip()) > 128:
                return self.error(400, "IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key 헤더가 필요합니다.")
            key = key.strip()
        conn = None
        try:
            conn = db()
            cursor = conn.cursor(dictionary=True)
            store = self._owned_store(cursor, account_id, store_public_id, lock=method == "POST")
            if not store:
                conn.rollback()
                return self.error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
            if method == "GET":
                cursor.execute(
                    "SELECT campaign_public_id, store_public_id, kind, title, status, "
                    "target_region_codes, campaign_json, created_at FROM business_campaigns "
                    "WHERE store_public_id = %s ORDER BY created_at DESC, campaign_public_id",
                    (store_public_id,),
                )
                campaigns = [self._campaign_dto(row) for row in cursor.fetchall()]
                cursor.close()
                conn.commit()
                return self.send_json(200, {"campaigns": campaigns})

            cursor.execute(
                "SELECT campaign_public_id, store_public_id, kind, title, status, "
                "target_region_codes, campaign_json, created_at FROM business_campaigns "
                "WHERE store_public_id = %s AND idempotency_key = %s FOR UPDATE",
                (store_public_id, key),
            )
            prior = cursor.fetchone()
            if prior:
                prior_dto = self._campaign_dto(prior)
                same = (prior_dto["kind"] == validated["kind"]
                        and prior_dto["title"] == validated["title"]
                        and prior_dto["status"] == validated["status"]
                        and prior_dto["targetRegionCodes"] == validated["target_region_codes"]
                        and prior_dto["metadata"] == validated["metadata"])
                if not same:
                    conn.rollback()
                    return self.error(409, "CONFLICT", "Idempotency-Key가 다른 요청에 사용되었습니다.")
                cursor.close()
                conn.commit()
                return self.send_json(200, {"campaign": prior_dto})

            campaign_id = str(uuid.uuid4())
            cursor.execute(
                "INSERT INTO business_campaigns (campaign_public_id, store_public_id, kind, status, title, "
                "target_region_codes, campaign_json, idempotency_key) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                (campaign_id, store_public_id, validated["kind"], validated["status"], validated["title"],
                 json.dumps(validated["target_region_codes"], separators=(",", ":")),
                 json.dumps(validated["metadata"], ensure_ascii=False, separators=(",", ":")), key),
            )
            cursor.execute(
                "SELECT campaign_public_id, store_public_id, kind, title, status, target_region_codes, "
                "campaign_json, created_at FROM business_campaigns WHERE campaign_public_id = %s",
                (campaign_id,),
            )
            created = self._campaign_dto(cursor.fetchone())
            cursor.close()
            conn.commit()
            return self.send_json(201, {"campaign": created})
        except Exception:
            if conn:
                conn.rollback()
            return self.error(503, "SERVICE_UNAVAILABLE", "캠페인을 처리할 수 없습니다.")
        finally:
            if conn:
                conn.close()

    def _campaign_item(self, method, store_public_id, campaign_public_id, body=None, account_id=None):
        if account_id is None:
            account_id = self._actor()
        if account_id is None:
            return
        if method == "PUT" and isinstance(body, dict) and body.get("status") == "ended":
            return self.error(409, "CONFLICT", "종료된 캠페인 상태는 직접 설정할 수 없습니다.")
        validated = self._validated_campaign(body) if method == "PUT" else None
        if method == "PUT" and validated is None:
            return self.error(400, "INVALID_REQUEST", "캠페인 정보를 확인해 주세요.")
        conn = None
        try:
            conn = db()
            cursor = conn.cursor(dictionary=True)
            store = self._owned_store(cursor, account_id, store_public_id, lock=True)
            if not store:
                conn.rollback()
                return self.error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
            cursor.execute(
                "SELECT campaign_public_id, store_public_id, kind, title, status, target_region_codes, "
                "campaign_json, created_at FROM business_campaigns "
                "WHERE campaign_public_id = %s AND store_public_id = %s FOR UPDATE",
                (campaign_public_id, store_public_id),
            )
            current = cursor.fetchone()
            if not current:
                conn.rollback()
                return self.error(404, "NOT_FOUND", "캠페인을 찾을 수 없습니다.")
            if current["status"] == "ended":
                conn.rollback()
                return self.error(409, "CONFLICT", "종료된 캠페인은 변경할 수 없습니다.")
            if method == "DELETE":
                if current["status"] != "off":
                    cursor.execute(
                        "UPDATE business_campaigns SET status = 'off' WHERE campaign_public_id = %s "
                        "AND store_public_id = %s AND status <> 'ended'",
                        (campaign_public_id, store_public_id),
                    )
                conn.commit()
                return self.send_json(200, {"id": str(current["campaign_public_id"]), "status": "off"})
            cursor.execute(
                "UPDATE business_campaigns SET kind = %s, title = %s, status = %s, "
                "target_region_codes = %s, campaign_json = %s "
                "WHERE campaign_public_id = %s AND store_public_id = %s AND status <> 'ended'",
                (validated["kind"], validated["title"], validated["status"],
                 json.dumps(validated["target_region_codes"], separators=(",", ":")),
                 json.dumps(validated["metadata"], ensure_ascii=False, separators=(",", ":")),
                 campaign_public_id, store_public_id),
            )
            cursor.execute(
                "SELECT campaign_public_id, store_public_id, kind, title, status, target_region_codes, "
                "campaign_json, created_at FROM business_campaigns "
                "WHERE campaign_public_id = %s AND store_public_id = %s",
                (campaign_public_id, store_public_id),
            )
            updated = self._campaign_dto(cursor.fetchone())
            cursor.close()
            conn.commit()
            return self.send_json(200, {"campaign": updated})
        except Exception:
            if conn:
                conn.rollback()
            return self.error(503, "SERVICE_UNAVAILABLE", "캠페인을 처리할 수 없습니다.")
        finally:
            if conn:
                conn.close()

    def _dashboard_notification_auth(self, scope):
        try:
            dashboard = _dashboard_actor(self)
        except RuntimeError:
            self.error(503, "SERVICE_UNAVAILABLE", "인증 서비스를 사용할 수 없습니다.")
            return None
        except Exception:
            self.error(401, "UNAUTHORIZED", "인증이 필요합니다.")
            return None
        if scope not in dashboard["scopes"] or not dashboard["store_public_ids"]:
            self.error(403, "FORBIDDEN", "알림 이벤트에 대한 권한이 없습니다.")
            return None
        return dashboard

    @staticmethod
    def _notification_event_dto(row):
        return {
            "id": str(row["event_uuid"]),
            "storePublicId": str(row["store_public_id"]),
            "couponPublicId": str(row["coupon_public_id"]),
            "title": row["title"],
            "body": row["body"],
            "startsAt": _notification_iso(row["starts_at"]),
            "expiresAt": _notification_iso(row["expires_at"]),
            "createdAt": _notification_iso(row["created_at"]),
        }

    def _dashboard_notification_events(self, method, body=None):
        required_scope = "notification_events:write" if method == "POST" else "notification_events:read"
        dashboard = self._dashboard_notification_auth(required_scope)
        if dashboard is None:
            return

        validated = None
        key = None
        if method == "POST":
            if body is None:
                body = self._body()
                if body is None:
                    return
            if not isinstance(body, dict) or set(body) != {
                "storePublicId", "couponPublicId", "title", "body", "startsAt", "expiresAt"
            }:
                return self.error(400, "INVALID_REQUEST", "알림 이벤트 정보를 확인해 주세요.")
            store_id, coupon_id = body["storePublicId"], body["couponPublicId"]
            title, message = body["title"], body["body"]
            if (not isinstance(store_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,190}", store_id)
                    or not isinstance(coupon_id, str) or not 1 <= len(coupon_id) <= 191 or "/" in coupon_id
                    or not isinstance(title, str) or title != title.strip() or not 1 <= len(title) <= 120
                    or any(ord(char) < 32 or ord(char) == 127 for char in title)
                    or not isinstance(message, str) or message != message.strip() or not 1 <= len(message) <= 4000
                    or any((ord(char) < 32 and char not in "\n\t") or ord(char) == 127 for char in message)):
                return self.error(400, "INVALID_REQUEST", "알림 이벤트 정보를 확인해 주세요.")
            if store_id not in dashboard["store_public_ids"]:
                return self.error(403, "FORBIDDEN", "해당 매장 알림 이벤트에 대한 권한이 없습니다.")
            try:
                title.encode("utf-8")
                message.encode("utf-8")
                starts_at = _notification_datetime(body["startsAt"])
                expires_at = _notification_datetime(body["expiresAt"])
            except (UnicodeEncodeError, ValueError, TypeError):
                return self.error(400, "INVALID_REQUEST", "알림 기간은 시간대가 포함된 ISO-8601 형식이어야 합니다.")
            if starts_at >= expires_at:
                return self.error(400, "INVALID_REQUEST", "알림 시작 시각은 만료 시각보다 빨라야 합니다.")
            key = self.headers.get("Idempotency-Key", "")
            if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", key):
                return self.error(400, "IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key 헤더가 필요합니다.")
            validated = (store_id, coupon_id, title, message, starts_at, expires_at)

        conn = None
        try:
            conn = db()
            cursor = conn.cursor(dictionary=True)
            cursor.execute("DELETE FROM coupon_notification_events WHERE expires_at <= UTC_TIMESTAMP(6)")
            if method == "GET":
                allowed = sorted(dashboard["store_public_ids"])
                placeholders = ",".join(["%s"] * len(allowed))
                cursor.execute(
                    "SELECT event_uuid, store_public_id, coupon_public_id, title, body, starts_at, expires_at, created_at "
                    "FROM coupon_notification_events WHERE store_public_id IN (" + placeholders + ") "
                    "AND expires_at > UTC_TIMESTAMP(6) ORDER BY created_at DESC, event_uuid",
                    tuple(allowed),
                )
                events = [self._notification_event_dto(row) for row in cursor.fetchall()]
                cursor.close()
                conn.commit()
                return self.send_json(200, {"events": events})

            store_id, coupon_id, title, message, starts_at, expires_at = validated
            cursor.execute(
                "SELECT event_uuid, store_public_id, coupon_public_id, title, body, starts_at, expires_at, created_at "
                "FROM coupon_notification_events WHERE idempotency_key=%s FOR UPDATE",
                (key,),
            )
            prior = cursor.fetchone()
            if prior:
                same = (
                    prior["store_public_id"] == store_id and prior["coupon_public_id"] == coupon_id
                    and prior["title"] == title and prior["body"] == message
                    and _clean_datetime(prior["starts_at"].isoformat() if hasattr(prior["starts_at"], "isoformat") else str(prior["starts_at"])) == starts_at
                    and _clean_datetime(prior["expires_at"].isoformat() if hasattr(prior["expires_at"], "isoformat") else str(prior["expires_at"])) == expires_at
                )
                if not same:
                    conn.rollback()
                    return self.error(409, "CONFLICT", "Idempotency-Key가 다른 요청에 사용되었습니다.")
                event = self._notification_event_dto(prior)
                cursor.close()
                conn.commit()
                return self.send_json(200, {"event": event})

            cursor.execute(
                "SELECT coupon_public_id, expires_at, target_region_codes FROM coupons "
                "WHERE coupon_public_id=%s AND store_public_id=%s AND status='published' LIMIT 1 FOR UPDATE",
                (coupon_id, store_id),
            )
            coupon = cursor.fetchone()
            if not coupon:
                conn.rollback()
                return self.error(404, "NOT_FOUND", "발행된 매장 쿠폰을 찾을 수 없습니다.")
            coupon_expires = coupon["expires_at"]
            if hasattr(coupon_expires, "tzinfo") and coupon_expires.tzinfo is not None:
                coupon_expires = coupon_expires.astimezone(timezone.utc).replace(tzinfo=None)
            if expires_at > coupon_expires:
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "알림 만료 시각은 쿠폰 만료 시각보다 늦을 수 없습니다.")
            target_codes = coupon.get("target_region_codes")
            if isinstance(target_codes, (bytes, bytearray)):
                target_codes = bytes(target_codes).decode("utf-8")
            if isinstance(target_codes, str):
                target_codes = json.loads(target_codes)
            if target_codes is None:
                target_codes = []
            if (not isinstance(target_codes, list) or len(target_codes) > 4000
                    or any(not isinstance(code, str) or not re.fullmatch(r"[0-9]{10}", code) for code in target_codes)
                    or len(set(target_codes)) != len(target_codes)):
                conn.rollback()
                return self.error(503, "SERVICE_UNAVAILABLE", "쿠폰 지역 정보를 확인할 수 없습니다.")

            event_uuid = str(uuid.uuid4())
            created_at = datetime.now(timezone.utc).replace(tzinfo=None)
            cursor.execute(
                "INSERT INTO coupon_notification_events "
                "(event_uuid, store_public_id, coupon_public_id, title, body, starts_at, expires_at, "
                "target_region_codes, idempotency_key, created_by) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (event_uuid, store_id, coupon_id, title, message, starts_at, expires_at,
                 json.dumps(target_codes, separators=(",", ":")), key,
                 str(dashboard.get("sub") or "dashboard-admin")),
            )
            event = {
                "id": event_uuid, "storePublicId": store_id, "couponPublicId": coupon_id,
                "title": title, "body": message, "startsAt": _notification_iso(starts_at),
                "expiresAt": _notification_iso(expires_at), "createdAt": _notification_iso(created_at),
            }
            cursor.close()
            conn.commit()
            return self.send_json(201, {"event": event})
        except Exception as exc:
            if conn:
                conn.rollback()
            if method == "POST" and getattr(exc, "errno", None) == 1062:
                try:
                    cursor = conn.cursor(dictionary=True)
                    cursor.execute(
                        "SELECT event_uuid, store_public_id, coupon_public_id, title, body, starts_at, expires_at, created_at "
                        "FROM coupon_notification_events WHERE idempotency_key=%s",
                        (key,),
                    )
                    raced = cursor.fetchone()
                    if raced:
                        same = (raced["store_public_id"] == validated[0] and raced["coupon_public_id"] == validated[1]
                                and raced["title"] == validated[2] and raced["body"] == validated[3]
                                and _clean_datetime(str(raced["starts_at"])) == validated[4]
                                and _clean_datetime(str(raced["expires_at"])) == validated[5])
                        if same:
                            event = self._notification_event_dto(raced)
                            conn.commit()
                            return self.send_json(200, {"event": event})
                        return self.error(409, "CONFLICT", "Idempotency-Key가 다른 요청에 사용되었습니다.")
                except Exception:
                    pass
            return self.error(503, "SERVICE_UNAVAILABLE", "알림 이벤트를 처리할 수 없습니다.")
        finally:
            if conn:
                conn.close()

    def do_GET(self):
        parsed_url = urlparse(self.path)
        path = parsed_url.path
        if path == "/health":
            return self.send_json(200, {"ok": True})
        if path == "/api/v1/addresses/search":
            return self._address_search(parsed_url.query)
        if path == "/api/v1/regions":
            params = parse_qs(parsed_url.query, keep_blank_values=True)
            if any(len(params.get(key, [])) != 1 for key in ("parentCode", "level") if key in params):
                return self.error(400, "INVALID_REQUEST", "지역 조회 조건을 확인해 주세요.")
            level = None
            if "level" in params:
                if not re.fullmatch(r"[1-3]", params["level"][0]):
                    return self.error(400, "INVALID_REQUEST", "지역 조회 조건을 확인해 주세요.")
                level = int(params["level"][0])
            parent_code = params.get("parentCode", [None])[0]
            conn = None
            try:
                conn = db()
                cursor = conn.cursor(dictionary=True)
                cursor.execute(
                    "SELECT region_code, parent_region_code, sido_name, sigungu_name, dong_name, is_active "
                    "FROM region_master WHERE code_system='MOIS_ADMIN_DONG' AND is_active=1 "
                    "AND CHAR_LENGTH(region_code)=10 "
                    "AND BINARY region_code REGEXP BINARY '^[0-9]{10}$' "
                    "ORDER BY region_code"
                )
                regions = [_region_catalogue_dto(row) for row in cursor.fetchall()
                           if isinstance(row.get("region_code"), str)
                           and re.fullmatch(r"[0-9]{10}", row["region_code"])]
                if parent_code is not None:
                    regions = [row for row in regions if row["parentRegionCode"] == parent_code]
                if level is not None:
                    regions = [row for row in regions if row["level"] == level]
                cursor.close()
                conn.commit()
                return self.send_json(200, {"regions": regions})
            except Exception:
                if conn:
                    conn.rollback()
                return self.error(503, "SERVICE_UNAVAILABLE", "지역 정보를 불러올 수 없습니다.")
            finally:
                if conn:
                    conn.close()
        if path == "/api/v1/region-code-mappings":
            params = parse_qs(parsed_url.query, keep_blank_values=True)
            if (set(params) != {"sourceSystem"} or len(params.get("sourceSystem", [])) != 1
                    or params["sourceSystem"][0] != "JUSO_ADM_CD"):
                return self.error(400, "INVALID_REQUEST", "지역 매핑 조회 조건을 확인해 주세요.")
            conn = None
            try:
                conn = db()
                cursor = conn.cursor(dictionary=True)
                cursor.execute(
                    "SELECT mapping.source_code, mapping.region_code, mapping.valid_from, "
                    "mapping.valid_to, mapping.source_revision "
                    "FROM region_code_mappings AS mapping "
                    "JOIN region_master AS destination ON destination.region_code=mapping.region_code "
                    "AND destination.code_system='MOIS_ADMIN_DONG' AND destination.is_active=1 "
                    "WHERE mapping.source_system=%s AND mapping.is_verified=1 "
                    "AND mapping.source_revision IS NOT NULL AND mapping.source_revision<>'' "
                    "AND mapping.valid_from<=CURRENT_TIMESTAMP(6) "
                    "AND (mapping.valid_to IS NULL OR mapping.valid_to>CURRENT_TIMESTAMP(6)) "
                    "ORDER BY mapping.source_code, mapping.valid_from DESC, mapping.region_code",
                    ("JUSO_ADM_CD",),
                )
                mappings = [{
                    "sourceSystem": "JUSO_ADM_CD", "sourceCode": row["source_code"],
                    "regionCode": row["region_code"], "validFrom": _date_value(row["valid_from"]),
                    "validTo": _date_value(row["valid_to"]), "sourceRevision": row["source_revision"],
                    "isVerified": True,
                } for row in cursor.fetchall()
                    if isinstance(row.get("source_code"), str) and row.get("source_code")
                    and isinstance(row.get("region_code"), str)
                    and re.fullmatch(r"[0-9]{10}", row["region_code"])]
                cursor.close()
                conn.commit()
                return self.send_json(200, {"mappings": mappings})
            except Exception:
                if conn:
                    conn.rollback()
                return self.error(503, "SERVICE_UNAVAILABLE", "지역 매핑 정보를 불러올 수 없습니다.")
            finally:
                if conn:
                    conn.close()
        if path == "/api/v1/categories":
            conn = None
            try:
                conn = db()
                cursor = conn.cursor(dictionary=True)
                payload = _active_categories(cursor)
                cursor.close()
                conn.commit()
                return self.send_json(200, payload)
            except Exception:
                if conn:
                    conn.rollback()
                return self.error(503, "SERVICE_UNAVAILABLE", "카테고리 정보를 불러올 수 없습니다.")
            finally:
                if conn:
                    conn.close()

        if path == "/api/v1/business/account/profile/photo":
            return self._get_business_profile_photo()

        campaign_collection_match = re.fullmatch(r"/api/v1/business/stores/([^/]+)/campaigns", path)
        if campaign_collection_match:
            return self._campaign_collection("GET", campaign_collection_match.group(1))
        wallet_lots_match = re.fullmatch(
            r"/api/v1/dashboard/stores/([^/]+)/wallet/lots", path
        )
        if wallet_lots_match:
            store_public_id = wallet_lots_match.group(1)
            if not self._dashboard_authorized(store_public_id, required_scope="wallet:read"):
                return
            conn = None
            try:
                conn = db()
                cursor = conn.cursor(dictionary=True)
                cursor.execute(
                    "SELECT store_public_id FROM store_ownerships "
                    "WHERE store_public_id = %s LIMIT 1",
                    (store_public_id,),
                )
                if not cursor.fetchone():
                    conn.rollback()
                    return self.error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
                cursor.execute(
                    "SELECT lot_uuid, amount_won, remaining_won, expires_at, clawback_at, created_at "
                    "FROM wallet_credit_lots WHERE store_public_id = %s "
                    "ORDER BY expires_at, lot_uuid",
                    (store_public_id,),
                )
                lots = [{
                    "lotUUID": str(row["lot_uuid"]),
                    "amountWon": int(row["amount_won"]),
                    "remainingWon": int(row["remaining_won"]),
                    "expiresAt": _date_value(row["expires_at"]),
                    "clawbackAt": _date_value(row["clawback_at"]),
                    "createdAt": _date_value(row["created_at"]),
                } for row in cursor.fetchall()]
                cursor.close()
                conn.commit()
                return self.send_json(200, {"storePublicId": store_public_id, "lots": lots})
            except Exception:
                if conn:
                    conn.rollback()
                return self.error(503, "SERVICE_UNAVAILABLE", "크레딧 lot 정보를 불러올 수 없습니다.")
            finally:
                if conn:
                    conn.close()
        if path == "/api/v1/business/membership":
            account_id = self._actor()
            if account_id is None:
                return
            conn = None
            try:
                conn = db()
                cursor = conn.cursor(dictionary=True)
                cursor.execute(
                    "SELECT bm.signup_at, bm.promotion_days, bm.promotion_expires_at "
                    "FROM business_accounts ba LEFT JOIN business_memberships bm "
                    "ON bm.business_account_id = ba.business_account_id "
                    "WHERE ba.business_account_id = %s AND ba.status = 'ACTIVE'",
                    (account_id,),
                )
                membership = cursor.fetchone()
                if not membership:
                    conn.rollback()
                    return self.error(404, "NOT_FOUND", "사업자 계정을 찾을 수 없습니다.")
                result = {"signup_at": _date_value(membership["signup_at"]),
                          "promotion_days": membership["promotion_days"],
                          "promotion_expires_at": _date_value(membership["promotion_expires_at"])}
                cursor.close()
                conn.commit()
                return self.send_json(200, result)
            except Exception:
                if conn:
                    conn.rollback()
                return self.error(503, "SERVICE_UNAVAILABLE", "멤버십 정보를 불러올 수 없습니다.")
            finally:
                if conn:
                    conn.close()
        profile_match = re.fullmatch(r"/api/v1/business/stores/([^/]+)/profile", path)
        if profile_match:
            account_id = self._actor()
            if account_id is None:
                return
            conn = None
            try:
                conn = db()
                cursor = conn.cursor(dictionary=True)
                store = self._owned_store(cursor, account_id, profile_match.group(1))
                if not store:
                    conn.rollback()
                    return self.error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
                cursor.close()
                conn.commit()
                return self.send_json(200, self._store_profile_dto(store))
            except Exception:
                if conn:
                    conn.rollback()
                return self.error(503, "SERVICE_UNAVAILABLE", "매장 설정을 불러올 수 없습니다.")
            finally:
                if conn:
                    conn.close()
        if path == "/api/v1/business/stores":
            account_id = self._actor()
            if account_id is None:
                return
            conn = None
            try:
                conn = db()
                cursor = conn.cursor(dictionary=True)
                guest_store_id = getattr(self, "_staging_guest_store_public_id", None)
                internal_store_ids = getattr(self, "_internal_guest_store_public_ids", None)
                if internal_store_ids:
                    placeholders = ",".join(["%s"] * len(internal_store_ids))
                    cursor.execute(
                        "SELECT so.store_public_id, so.store_name, so.industry, so.phone, so.status, "
                        "so.region_code, so.category_code, so.subcategory_code "
                        "FROM store_ownerships AS so "
                        "JOIN business_accounts AS ba ON ba.business_account_id = so.business_account_id "
                        "WHERE so.business_account_id = %s AND so.store_public_id IN (" + placeholders + ") "
                        "AND so.status = 'ACTIVE' AND ba.status = 'ACTIVE' ORDER BY store_public_id",
                        (account_id, *internal_store_ids),
                    )
                elif guest_store_id:
                    cursor.execute(
                        "SELECT so.store_public_id, so.store_name, so.industry, so.phone, so.status, "
                        "so.region_code, so.category_code, so.subcategory_code "
                        "FROM store_ownerships AS so "
                        "JOIN business_accounts AS ba ON ba.business_account_id = so.business_account_id "
                        "WHERE so.business_account_id = %s "
                        "AND so.status = 'ACTIVE' AND ba.status = 'ACTIVE' ORDER BY store_public_id",
                        (account_id,),
                    )
                else:
                    cursor.execute(
                        "SELECT so.store_public_id, so.store_name, so.industry, so.phone, so.status, "
                        "so.region_code, so.category_code, so.subcategory_code "
                        "FROM store_ownerships AS so "
                        "JOIN business_accounts AS ba ON ba.business_account_id = so.business_account_id "
                        "WHERE so.business_account_id = %s AND so.status = 'ACTIVE' AND ba.status = 'ACTIVE' "
                        "ORDER BY store_public_id",
                        (account_id,),
                    )
                rows = cursor.fetchall()
                cursor.close()
                conn.commit()
                return self.send_json(200, [
                    {"storePublicId": r["store_public_id"], "name": r["store_name"],
                     "industry": r["industry"], "phone": r["phone"], "status": r["status"],
                     "regionCode": r["region_code"], "categoryCode": r["category_code"],
                     "subcategoryCode": r["subcategory_code"]}
                    for r in rows
                ])
            except Exception:
                if conn:
                    conn.rollback()
                return self.error(503, "SERVICE_UNAVAILABLE", "매장 정보를 불러올 수 없습니다.")
            finally:
                if conn:
                    conn.close()

        claims_match = re.fullmatch(
            r"/api/v1/business/stores/([^/]+)/coupons/([^/]+)/claims", path
        )
        match = re.fullmatch(r"/api/v1/business/stores/([^/]+)/(coupons|wallet|ledger)", path)
        if not match and not claims_match:
            if path.startswith("/api/coupons") or path.startswith("/api/merchant/coupon-claims/"):
                return self.send_json(404, {"error": "not_found"})
            return self.error(404, "NOT_FOUND", "요청한 경로를 찾을 수 없습니다.")
        if claims_match:
            store_public_id, coupon_public_id = claims_match.groups()
            resource = "claims"
        else:
            store_public_id, resource = match.groups()
        account_id = self._actor()
        if account_id is None:
            return
        conn = None
        try:
            conn = db()
            cursor = conn.cursor(dictionary=True)
            store = self._owned_store(cursor, account_id, store_public_id)
            if not store:
                conn.rollback()
                return self.error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
            if resource == "claims":
                coupon_public_id = claims_match.group(2)
                cursor.execute(
                    "SELECT id FROM coupons WHERE store_public_id = %s AND coupon_public_id = %s",
                    (store_public_id, coupon_public_id),
                )
                coupon = cursor.fetchone()
                if not coupon:
                    conn.rollback()
                    return self.error(404, "NOT_FOUND", "쿠폰을 찾을 수 없습니다.")
                cursor.execute(
                    "SELECT id, claim_public_id, status, claimed_at, redeemed_at FROM coupon_claims "
                    "WHERE coupon_id = %s ORDER BY claimed_at DESC, id DESC",
                    (coupon["id"],),
                )
                claims = []
                for row in cursor.fetchall():
                    status = str(row["status"]).lower()
                    if status not in {"claimed", "redeemed", "cancelled"}:
                        conn.rollback()
                        return self.error(503, "INVALID_CLAIM_STATUS", "청구 상태를 확인할 수 없습니다.")
                    claims.append({
                        "claimPublicId": str(row["claim_public_id"]), "claimId": str(row["id"]), "status": status,
                        "claimedAt": _date_value(row["claimed_at"]),
                        "redeemedAt": _date_value(row["redeemed_at"]) if row["redeemed_at"] else None,
                    })
                result = claims
            elif resource == "coupons":
                cursor.execute(
                    "SELECT coupon_public_id, title, status, discount_type, discount_value, expires_at, "
                    "issued_count, claimed_count, rules_json, target_region_codes, target_region_code_system, "
                    "category_code, subcategory_code "
                    "FROM coupons WHERE store_public_id = %s ORDER BY created_at DESC",
                    (store_public_id,),
                )
                result = {"coupons": [self._coupon_dto(row, store_public_id)
                                      for row in cursor.fetchall()]}
            elif resource == "wallet":
                cursor.execute(
                    "SELECT COALESCE(SUM(amount_won), 0) AS available_balance_won "
                    "FROM wallet_deposits WHERE store_public_id = %s",
                    (store_public_id,),
                )
                balance = int(cursor.fetchone()["available_balance_won"] or 0)
                cursor.execute(
                    "SELECT COALESCE(SUM(remaining_won), 0) AS remaining_won, COUNT(*) AS lot_count, "
                    "MIN(expires_at) AS next_expiry_at FROM wallet_credit_lots "
                    "WHERE store_public_id = %s AND remaining_won > 0 AND expires_at > NOW(6) "
                    "AND clawback_at IS NULL",
                    (store_public_id,),
                )
                credits = cursor.fetchone()
                result = {"storePublicId": store_public_id, "availableBalanceWon": balance,
                          "couponPublishUnitPriceWon": PUBLISH_UNIT_PRICE_WON,
                          "eventCreditSummary": {
                              "availableWon": int(credits["remaining_won"] or 0),
                              "lotCount": int(credits["lot_count"] or 0),
                              "nextExpiryAt": _date_value(credits["next_expiry_at"]),
                          }}
            else:
                cursor.execute(
                    "SELECT entry_public_id, entry_type, amount_won, balance_after_won, memo, occurred_at, "
                    "expires_at, clawback_at "
                    "FROM wallet_deposits WHERE store_public_id = %s ORDER BY occurred_at DESC, entry_public_id DESC",
                    (store_public_id,),
                )
                result = [
                    {"entryPublicId": row["entry_public_id"],
                     "kind": "DEPOSIT_DEDUCTION" if row["entry_type"] == "COUPON_AD_DEDUCTION" else row["entry_type"],
                     "amount": row["amount_won"], "balanceAfter": row["balance_after_won"],
                     "memo": row["memo"], "occurredAt": _date_value(row["occurred_at"]),
                     "expiresAt": _date_value(row["expires_at"]),
                     "clawbackAt": _date_value(row["clawback_at"])}
                    for row in cursor.fetchall()
                ]
            cursor.close()
            conn.commit()
            return self.send_json(200, result)
        except Exception:
            if conn:
                conn.rollback()
            return self.error(503, "SERVICE_UNAVAILABLE", "매장 정보를 불러올 수 없습니다.")
        finally:
            if conn:
                conn.close()

    def do_PUT(self):
        path = urlparse(self.path).path
        if path == "/api/v1/business/account/profile/photo":
            return self._put_business_profile_photo()

        campaign_match = re.fullmatch(
            r"/api/v1/business/stores/([^/]+)/campaigns/([^/]+)", path
        )
        if campaign_match:
            account_id = self._actor()
            if account_id is None:
                return
            body = self._body()
            if body is None:
                return
            return self._campaign_item("PUT", campaign_match.group(1), campaign_match.group(2), body,
                                       account_id=account_id)
        profile_match = re.fullmatch(r"/api/v1/business/stores/([^/]+)/profile", path)
        if not profile_match:
            return self.send_json(404, {"error": "not_found"})
        account_id = self._actor()
        if account_id is None:
            return
        body = self._body()
        if body is None:
            return
        conn = None
        try:
            conn = db()
            cursor = conn.cursor(dictionary=True)
            store = self._owned_store(cursor, account_id, profile_match.group(1), lock=True)
            if not store:
                conn.rollback()
                return self.error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
            return self._update_store_profile(conn, cursor, store, profile_match.group(1), body)
        except Exception:
            if conn:
                conn.rollback()
            return self.error(503, "SERVICE_UNAVAILABLE", "매장 설정을 저장할 수 없습니다.")
        finally:
            if conn:
                conn.close()

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/v1/business/auth/register":
            return self._business_account_registration()

        campaign_match = re.fullmatch(r"/api/v1/business/stores/([^/]+)/campaigns", path)
        if campaign_match:
            account_id = self._actor()
            if account_id is None:
                return
            body = self._body()
            if body is None:
                return
            return self._campaign_collection("POST", campaign_match.group(1), body, account_id=account_id)
        if path == STAGING_GUEST_PATH:
            if not _staging_guest_request_allowed(self):
                return self.error(403, "GUEST_UNAVAILABLE", "스테이징 게스트 기능을 사용할 수 없습니다.")
            if self.headers.get("Content-Length", "0") not in {"", "0"}:
                return self.error(400, "INVALID_REQUEST", "요청 본문은 비워야 합니다.")
            conn = None
            try:
                conn = db()
                cursor = conn.cursor(dictionary=True)
                if not _staging_guest_store_ref(cursor):
                    conn.rollback()
                    return self.error(503, "GUEST_UNAVAILABLE", "테스트 매장 상태를 확인할 수 없습니다.")
                conn.commit()
                token = _issue_access_token(
                    STAGING_GUEST_BUSINESS_ACCOUNT_ID,
                    staging_guest_store_public_id=STAGING_GUEST_STORE_PUBLIC_ID,
                )
                return self.send_json(200, {
                    "accessToken": token, "tokenType": "Bearer",
                    "expiresInSeconds": STAGING_GUEST_TTL_SECONDS,
                    "storePublicId": STAGING_GUEST_STORE_PUBLIC_ID,
                })
            except Exception:
                if conn:
                    conn.rollback()
                return self.error(503, "GUEST_UNAVAILABLE", "스테이징 게스트 세션을 발급할 수 없습니다.")
            finally:
                if conn:
                    conn.close()
        if path in {
            "/api/v1/business/auth/login", "/api/v1/business/auth/refresh",
            "/api/v1/business/auth/logout", "/api/v1/business/account/withdraw",
        }:
            return self._auth_or_account_post(path)
        if path == "/api/v1/business/stores":
            account_id = self._actor()
            if account_id is None:
                return
            body = self._body()
            if body is None:
                return
            return self._create_store(account_id, body)
        event_grant_match = re.fullmatch(
            r"/api/v1/dashboard/stores/([^/]+)/wallet/event-credits", path
        )
        event_clawback_match = re.fullmatch(
            r"/api/v1/dashboard/stores/([^/]+)/wallet/event-credits/([0-9a-fA-F-]{36})/clawback", path
        )
        automatic_clawback_match = re.fullmatch(
            r"/api/v1/dashboard/stores/([^/]+)/wallet/clawbacks/automatic", path
        )
        dashboard_match = event_grant_match or event_clawback_match or automatic_clawback_match
        if dashboard_match:
            store_public_id = dashboard_match.group(1)
            if not self._dashboard_authorized(store_public_id):
                return
            body = self._body() if event_grant_match else None
            if event_grant_match and body is None:
                return
            key = self._wallet_idempotency_key() if (event_grant_match or event_clawback_match) else None
            if (event_grant_match or event_clawback_match) and key is None:
                return
            amount_won = body.get("amountWon") if event_grant_match else None
            validity_days = body.get("validityDays") if event_grant_match else None
            if event_grant_match and (
                isinstance(amount_won, bool) or not isinstance(amount_won, int) or amount_won <= 0
                or isinstance(validity_days, bool) or not isinstance(validity_days, int) or validity_days <= 0
            ):
                return self.error(400, "INVALID_REQUEST", "금액과 유효 일수를 확인해 주세요.")
            conn = None
            try:
                conn = db()
                cursor = conn.cursor(dictionary=True)
                cursor.execute(
                    "SELECT store_public_id FROM store_ownerships WHERE store_public_id = %s "
                    "LIMIT 1 FOR UPDATE",
                    (store_public_id,),
                )
                if not cursor.fetchone():
                    conn.rollback()
                    return self.error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
                if event_grant_match:
                    return self._event_credit_grant(
                        conn, cursor, store_public_id, key, amount_won, validity_days
                    )
                if event_clawback_match:
                    result, error = self._clawback_lot(
                        conn, cursor, store_public_id, event_clawback_match.group(2).lower(), key
                    )
                    if error:
                        conn.rollback()
                        return self.error(error[0], error[1], error[2])
                    conn.commit()
                    return self.send_json(200, result)

                cursor.execute(
                    "SELECT lot_uuid FROM wallet_credit_lots WHERE store_public_id = %s "
                    "AND expires_at <= NOW(6) AND (clawback_at IS NULL OR EXISTS ("
                    "SELECT 1 FROM wallet_deposits AS wd WHERE wd.store_public_id = %s "
                    "AND wd.idempotency_key = CONCAT('auto-clawback:', wallet_credit_lots.lot_uuid) "
                    "AND wd.entry_type = 'EVENT_CREDIT_CLAWBACK')) "
                    "ORDER BY expires_at, lot_uuid FOR UPDATE",
                    (store_public_id, store_public_id),
                )
                due_lots = cursor.fetchall()
                results = []
                for due_lot in due_lots:
                    lot_uuid = str(due_lot["lot_uuid"])
                    result, error = self._clawback_lot(
                        conn, cursor, store_public_id, lot_uuid,
                        "auto-clawback:" + lot_uuid, commit=False, allow_empty=True,
                    )
                    if error:
                        conn.rollback()
                        return self.error(error[0], error[1], error[2])
                    results.append(result)
                conn.commit()
                return self.send_json(200, {
                    "results": results,
                    "processedLotCount": len(results),
                    "reclaimedTotalWon": sum(
                        int(result.get("amountWon", 0))
                        for result in results if result.get("status") == "clawed_back"
                    ),
                })
            except Exception:
                if conn:
                    conn.rollback()
                return self.error(503, "SERVICE_UNAVAILABLE", "요청을 처리할 수 없습니다.")
            finally:
                if conn:
                    conn.close()
        create_match = re.fullmatch(r"/api/v1/business/stores/([^/]+)/coupons", path)
        pin_match = re.fullmatch(r"/api/v1/business/stores/([^/]+)/coupon-pin", path)
        publish_match = re.fullmatch(
            r"/api/v1/business/stores/([^/]+)/coupons/([^/]+)/publish", path
        )
        redeem_match = re.fullmatch(
            r"/api/v1/business/stores/([^/]+)/coupons/([^/]+)/claims/(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/redeem",
            path,
        )
        if not create_match and not publish_match and not redeem_match and not pin_match:
            return self.send_json(404, {"error": "not_found"})

        account_id = self._actor()
        if account_id is None:
            return
        body = self._body() if create_match or redeem_match or pin_match else {}
        if body is None:
            return
        store_public_id = (create_match or publish_match or redeem_match or pin_match).group(1)
        conn = None
        try:
            conn = db()
            cursor = conn.cursor(dictionary=True)
            store = self._owned_store(
                cursor, account_id, store_public_id, lock=bool(publish_match or redeem_match)
            )
            if not store:
                conn.rollback()
                return self.error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
            if pin_match:
                pin = body.get("pin")
                if not isinstance(pin, str) or not re.fullmatch(r"\d{4}", pin):
                    conn.rollback()
                    return self.error(400, "INVALID_REQUEST", "PIN은 숫자 4자리여야 합니다.")
                salt = os.urandom(16)
                iterations = 310000
                digest = hashlib.pbkdf2_hmac("sha256", pin.encode("ascii"), salt, iterations)
                cursor.execute(
                    "INSERT INTO store_coupon_pins (store_public_id, pin_salt, pin_hash, pin_iterations) "
                    "VALUES (%s, %s, %s, %s) ON DUPLICATE KEY UPDATE "
                    "pin_salt=VALUES(pin_salt), pin_hash=VALUES(pin_hash), pin_iterations=VALUES(pin_iterations)",
                    (store_public_id, salt, digest, iterations),
                )
                conn.commit()
                return self.send_json(200, {"updated": True})
            if create_match:
                return self._create_coupon(conn, cursor, store, store_public_id, body)
            if redeem_match:
                return self._redeem_claim(
                    conn, cursor, store, redeem_match.group(2), redeem_match.group(3), body
                )
            coupon_public_id = publish_match.group(2)
            idempotency_key = self.headers.get("Idempotency-Key", "")
            if not isinstance(idempotency_key, str) or not idempotency_key.strip() or len(idempotency_key) > 128:
                conn.rollback()
                return self.error(400, "IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key 헤더가 필요합니다.")
            return self._publish_coupon(conn, cursor, store, store_public_id, coupon_public_id, idempotency_key.strip())
        except Exception:
            if conn:
                conn.rollback()
            return self.error(503, "SERVICE_UNAVAILABLE", "요청을 처리할 수 없습니다.")
        finally:
            if conn:
                conn.close()

    def _business_registration_context(self):
        """Allow anonymous registration only on an explicitly isolated internal/staging runtime."""
        if "Authorization" in self.headers:
            self.error(401, "UNAUTHORIZED", "인증이 필요합니다.")
            return None
        environment = os.getenv("APP_ENV", CFG.get("APP_ENV", ""))
        if environment == "internal":
            if os.getenv("INTERNAL_BUSINESS_REGISTRATION_ENABLED", "").lower() != "true":
                self.error(404, "NOT_FOUND", "요청한 경로를 찾을 수 없습니다.")
                return None
            try:
                context = _internal_guest_context(self, "business")
            except InternalGuestUnavailable:
                self.error(503, "REGISTRATION_UNAVAILABLE", "내부 등록 기능을 사용할 수 없습니다.")
                return None
            return context["business_account_id"], set(context["store_public_ids"])
        if environment == "staging":
            if os.getenv("STAGING_BUSINESS_REGISTRATION_ENABLED", "").lower() != "true":
                self.error(404, "NOT_FOUND", "요청한 경로를 찾을 수 없습니다.")
                return None
            if not _staging_guest_request_allowed(self):
                self.error(403, "REGISTRATION_UNAVAILABLE", "스테이징 등록 기능을 사용할 수 없습니다.")
                return None
            return STAGING_GUEST_BUSINESS_ACCOUNT_ID, {STAGING_GUEST_STORE_PUBLIC_ID}
        self.error(404, "NOT_FOUND", "요청한 경로를 찾을 수 없습니다.")
        return None

    def _business_account_registration(self):
        if self._business_registration_context() is None:
            return
        body = self._body()
        if body is None:
            return
        if set(body) != {"email", "password"}:
            return self.error(400, "INVALID_REQUEST", "이메일과 비밀번호를 확인해 주세요.")
        email, password = body.get("email"), body.get("password")
        if (not isinstance(email, str) or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email.strip())
                or len(email.strip()) > 254 or not isinstance(password, str)
                or not password or len(password) > 1024):
            return self.error(400, "INVALID_REQUEST", "이메일과 비밀번호를 확인해 주세요.")
        iterations, salt = 310000, os.urandom(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        password_hash = "pbkdf2_sha256${}${}${}".format(
            iterations, base64.b64encode(salt).decode("ascii"), base64.b64encode(digest).decode("ascii")
        )
        account_id = str(uuid.uuid4())
        conn = None
        try:
            conn = db()
            cursor = conn.cursor(dictionary=True)
            cursor.execute("INSERT INTO business_accounts (business_account_id, email, password_hash, status) "
                           "VALUES (%s, %s, %s, 'ACTIVE')", (account_id, email.strip(), password_hash))
            conn.commit()
            return self.send_json(201, {"businessAccountId": account_id, "status": "ACTIVE"})
        except mysql.connector.IntegrityError:
            if conn:
                conn.rollback()
            return self.error(409, "CONFLICT", "이메일이 이미 등록되어 있습니다.")
        except Exception:
            if conn:
                conn.rollback()
            return self.error(503, "SERVICE_UNAVAILABLE", "사업자 가입을 완료할 수 없습니다.")
        finally:
            if conn:
                conn.close()

    def _create_store(self, account_id, body):
        fields = {
            "name", "businessNumber", "representative", "industry", "phone", "ownerPhone",
            "businessType", "businessKind", "roadAddress", "detailAddress", "postalCode",
            "province", "district", "administrativeDistrict", "administrativeCode", "extraAddress",
            "latitude", "longitude", "locationConfirmed", "regionCode", "categoryCode", "subcategoryCode",
        }
        required = {"name", "businessNumber", "phone", "regionCode", "categoryCode", "subcategoryCode"}
        if set(body) - fields or required - set(body):
            return self.error(400, "INVALID_REQUEST", "매장 정보를 확인해 주세요.")

        def text_value(key, limit, *, required_value=False):
            value = body.get(key)
            if value is None and not required_value:
                return None
            if not isinstance(value, str) or len(value.strip()) > limit:
                raise ValueError("invalid store text")
            normalized = value.strip()
            if required_value and not normalized:
                raise ValueError("missing store text")
            return normalized or None

        try:
            store_name = text_value("name", 191, required_value=True)
            business_number = text_value("businessNumber", 20, required_value=True)
            phone = text_value("phone", 32, required_value=True)
            if not re.fullmatch(r"(?:[0-9]{10}|[0-9]{3}-[0-9]{2}-[0-9]{5})", business_number):
                raise ValueError("invalid business number")
            region_code = body.get("regionCode")
            category_code = text_value("categoryCode", 64, required_value=True)
            subcategory_code = text_value("subcategoryCode", 64, required_value=True)
            if not isinstance(region_code, str) or not re.fullmatch(r"[0-9]{10}", region_code):
                raise ValueError("invalid canonical region")
            administrative_code = text_value("administrativeCode", 10)
            if administrative_code is not None and not re.fullmatch(r"[0-9]{10}", administrative_code):
                raise ValueError("invalid legacy administrative code")
            latitude, longitude = body.get("latitude"), body.get("longitude")
            for value in (latitude, longitude):
                if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))):
                    raise ValueError("invalid coordinate")
            if latitude is not None and not -90 <= latitude <= 90:
                raise ValueError("invalid latitude")
            if longitude is not None and not -180 <= longitude <= 180:
                raise ValueError("invalid longitude")
            location_confirmed = body.get("locationConfirmed", False)
            if not isinstance(location_confirmed, bool) or (location_confirmed and (latitude is None or longitude is None)):
                raise ValueError("invalid location confirmation")
            text_fields = {
                "representative": 120, "industry": 120, "ownerPhone": 32, "businessType": 120,
                "businessKind": 120, "roadAddress": 500, "detailAddress": 300, "postalCode": 20,
                "province": 80, "district": 120, "administrativeDistrict": 120, "extraAddress": 300,
            }
            values = {key: text_value(key, limit) for key, limit in text_fields.items()}
        except ValueError:
            return self.error(400, "INVALID_REQUEST", "매장 정보를 확인해 주세요.")

        conn = None
        try:
            conn = db()
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT business_account_id FROM business_accounts WHERE business_account_id=%s "
                           "AND status='ACTIVE' LIMIT 1 FOR UPDATE", (account_id,))
            if not cursor.fetchone():
                conn.rollback()
                return self.error(403, "FORBIDDEN", "활성 사업자 계정이 아닙니다.")

            internal_store_ids = getattr(self, "_internal_guest_store_public_ids", None)
            if internal_store_ids is not None:
                placeholders = ",".join(["%s"] * len(internal_store_ids))
                cursor.execute("SELECT store_public_id FROM store_ownerships WHERE store_public_id IN (" + placeholders + ")",
                               tuple(internal_store_ids))
                used_store_ids = {row["store_public_id"] for row in cursor.fetchall()}
                available_ids = sorted(internal_store_ids - used_store_ids)
                if not available_ids:
                    conn.rollback()
                    return self.error(403, "STORE_SCOPE_DENIED", "내부 게스트에 허용된 미사용 매장 식별자가 없습니다.")
                store_public_id = available_ids[0]
            else:
                store_public_id = str(uuid.uuid4())

            cursor.execute("SELECT region_code FROM region_master WHERE region_code=%s "
                           "AND code_system='MOIS_ADMIN_DONG' AND is_active=1 AND level=3 LIMIT 1", (region_code,))
            if not cursor.fetchone():
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "활성 MOIS 행정동 코드를 확인해 주세요.")
            cursor.execute(
                "SELECT cm.category_code FROM category_master cm JOIN subcategory_master sm "
                "ON sm.category_code=cm.category_code WHERE cm.category_code=%s AND sm.subcategory_code=%s "
                "AND cm.is_active=1 AND sm.is_active=1 LIMIT 1", (category_code, subcategory_code),
            )
            if not cursor.fetchone():
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "활성 대분류와 소분류 조합을 확인해 주세요.")
            cursor.execute(
                "INSERT INTO store_ownerships (store_public_id, business_account_id, merchant_ref, store_name, "
                "industry, phone, status, road_address, detail_address, postal_code, province, district, "
                "administrative_district, administrative_code, latitude, longitude, location_confirmed, extra_address, "
                "business_type, business_kind, representative, business_number, owner_phone, region_code, "
                "region_code_system, category_code, subcategory_code) "
                "VALUES (%s, %s, %s, %s, %s, %s, 'ACTIVE', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'MOIS_ADMIN_DONG', %s, %s)",
                (store_public_id, account_id, store_public_id, store_name, values["industry"], phone,
                 values["roadAddress"], values["detailAddress"], values["postalCode"], values["province"],
                 values["district"], values["administrativeDistrict"], administrative_code, latitude, longitude,
                 int(location_confirmed), values["extraAddress"], values["businessType"], values["businessKind"],
                 values["representative"], business_number, values["ownerPhone"], region_code, category_code,
                 subcategory_code),
            )
            conn.commit()
            row = {
                "store_public_id": store_public_id, "store_name": store_name, "industry": values["industry"],
                "phone": phone, "road_address": values["roadAddress"], "detail_address": values["detailAddress"],
                "postal_code": values["postalCode"], "province": values["province"], "district": values["district"],
                "administrative_district": values["administrativeDistrict"], "administrative_code": administrative_code,
                "latitude": latitude, "longitude": longitude, "location_confirmed": int(location_confirmed),
                "extra_address": values["extraAddress"], "business_type": values["businessType"],
                "business_kind": values["businessKind"], "representative": values["representative"],
                "business_number": business_number, "owner_phone": values["ownerPhone"], "photo_count": 0,
                "operating": 1, "coupon_publish_on": 1, "coupon_exposure_on": 1, "region_code": region_code,
                "category_code": category_code, "subcategory_code": subcategory_code,
            }
            return self.send_json(201, self._store_profile_dto(row))
        except Exception:
            if conn:
                conn.rollback()
            return self.error(503, "SERVICE_UNAVAILABLE", "매장 등록을 완료할 수 없습니다.")
        finally:
            if conn:
                conn.close()

    def _business_registration(self):
        context = self._business_registration_context()
        if context is None:
            return
        account_id, scoped_store_ids = context
        body = self._body()
        if body is None:
            return
        if set(body) != {"email", "password", "store"} or not isinstance(body.get("store"), dict):
            return self.error(400, "INVALID_REQUEST", "이메일, 비밀번호와 매장 정보를 확인해 주세요.")
        email, password, store = body["email"], body["password"], body["store"]
        if (not isinstance(email, str) or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email.strip())
                or len(email.strip()) > 254 or not isinstance(password, str)
                or not password or len(password) > 1024):
            return self.error(400, "INVALID_REQUEST", "이메일과 비밀번호를 확인해 주세요.")

        store_fields = {
            "storePublicId", "name", "businessNumber", "representative", "industry", "phone",
            "ownerPhone", "businessType", "businessKind", "roadAddress", "detailAddress",
            "postalCode", "province", "district", "administrativeDistrict", "regionCode",
            "categoryCode", "subcategoryCode",
        }
        required_store_fields = {
            "storePublicId", "name", "businessNumber", "regionCode", "categoryCode", "subcategoryCode",
        }
        if set(store) - store_fields or required_store_fields - set(store):
            return self.error(400, "INVALID_REQUEST", "매장 정보를 확인해 주세요.")
        store_public_id = store.get("storePublicId")
        if (not isinstance(store_public_id, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,190}", store_public_id)
                or store_public_id not in scoped_store_ids):
            return self.error(403, "STORE_SCOPE_DENIED", "등록 가능한 매장 범위가 아닙니다.")

        def normalized_text(key, limit, *, required=False):
            value = store.get(key)
            if value is None and not required:
                return None
            if not isinstance(value, str) or len(value.strip()) > limit:
                raise ValueError("invalid store text")
            value = value.strip()
            if required and not value:
                raise ValueError("missing store text")
            return value or None

        try:
            name = normalized_text("name", 191, required=True)
            business_number = normalized_text("businessNumber", 20, required=True)
            if not re.fullmatch(r"(?:[0-9]{10}|[0-9]{3}-[0-9]{2}-[0-9]{5})", business_number):
                raise ValueError("invalid business number")
            region_code = store.get("regionCode")
            category_code = store.get("categoryCode")
            subcategory_code = store.get("subcategoryCode")
            if (not isinstance(region_code, str) or not re.fullmatch(r"[0-9]{10}", region_code)
                    or not isinstance(category_code, str) or not category_code.strip()
                    or len(category_code.strip()) > 64
                    or not isinstance(subcategory_code, str) or not subcategory_code.strip()
                    or len(subcategory_code.strip()) > 64):
                raise ValueError("invalid store classification")
            category_code, subcategory_code = category_code.strip(), subcategory_code.strip()
            text_fields = {
                "representative": ("representative", 120), "industry": ("industry", 120),
                "phone": ("phone", 32), "ownerPhone": ("owner_phone", 32),
                "businessType": ("business_type", 120), "businessKind": ("business_kind", 120),
                "roadAddress": ("road_address", 500), "detailAddress": ("detail_address", 300),
                "postalCode": ("postal_code", 20), "province": ("province", 80),
                "district": ("district", 120), "administrativeDistrict": ("administrative_district", 120),
            }
            store_values = {column: normalized_text(key, limit)
                            for key, (column, limit) in text_fields.items()}
        except ValueError:
            return self.error(400, "INVALID_REQUEST", "매장 정보를 확인해 주세요.")

        iterations, salt = 310000, os.urandom(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        password_hash = "pbkdf2_sha256${}${}${}".format(
            iterations, base64.b64encode(salt).decode("ascii"), base64.b64encode(digest).decode("ascii")
        )
        conn = None
        try:
            conn = db()
            cursor = conn.cursor(dictionary=True)
            cursor.execute(
                "SELECT business_account_id FROM business_accounts WHERE business_account_id=%s OR email=%s "
                "LIMIT 1 FOR UPDATE",
                (account_id, email.strip()),
            )
            if cursor.fetchone():
                conn.rollback()
                return self.error(409, "CONFLICT", "사업자 계정 또는 이메일이 이미 등록되어 있습니다.")
            cursor.execute(
                "SELECT store_public_id FROM store_ownerships WHERE store_public_id=%s LIMIT 1 FOR UPDATE",
                (store_public_id,),
            )
            if cursor.fetchone():
                conn.rollback()
                return self.error(409, "CONFLICT", "매장 식별자가 이미 등록되어 있습니다.")
            cursor.execute(
                "SELECT region_code FROM region_master WHERE region_code=%s AND is_active=1 "
                "AND CHAR_LENGTH(region_code)=10 AND BINARY region_code REGEXP BINARY '^[0-9]{10}$' LIMIT 1",
                (region_code,),
            )
            if not cursor.fetchone():
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "활성 TKB_REGION10 지역 코드를 확인해 주세요.")
            cursor.execute(
                "SELECT cm.category_code FROM category_master cm JOIN subcategory_master sm "
                "ON sm.category_code=cm.category_code WHERE cm.category_code=%s AND sm.subcategory_code=%s "
                "AND cm.is_active=1 AND sm.is_active=1 LIMIT 1",
                (category_code, subcategory_code),
            )
            if not cursor.fetchone():
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "활성 카테고리와 하위 카테고리 조합을 확인해 주세요.")
            cursor.execute(
                "INSERT INTO business_accounts (business_account_id, email, password_hash, status) "
                "VALUES (%s, %s, %s, 'ACTIVE')",
                (account_id, email.strip(), password_hash),
            )
            cursor.execute(
                "INSERT INTO store_ownerships (store_public_id, business_account_id, merchant_ref, store_name, "
                "industry, phone, status, road_address, detail_address, postal_code, province, district, "
                "administrative_district, business_type, business_kind, representative, business_number, owner_phone, "
                "region_code, category_code, subcategory_code) "
                "VALUES (%s, %s, %s, %s, %s, %s, 'ACTIVE', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (store_public_id, account_id, store_public_id, name, store_values["industry"],
                 store_values["phone"], store_values["road_address"], store_values["detail_address"],
                 store_values["postal_code"], store_values["province"], store_values["district"],
                 store_values["administrative_district"], store_values["business_type"],
                 store_values["business_kind"], store_values["representative"], business_number,
                 store_values["owner_phone"], region_code, category_code, subcategory_code),
            )
            conn.commit()
            row = {
                "store_public_id": store_public_id, "store_name": name,
                "industry": store_values["industry"], "phone": store_values["phone"],
                "road_address": store_values["road_address"], "detail_address": store_values["detail_address"],
                "postal_code": store_values["postal_code"], "province": store_values["province"],
                "district": store_values["district"], "administrative_district": store_values["administrative_district"],
                "administrative_code": None, "latitude": None, "longitude": None,
                "location_confirmed": 0, "extra_address": None,
                "business_type": store_values["business_type"], "business_kind": store_values["business_kind"],
                "representative": store_values["representative"], "business_number": business_number,
                "referrer_number": None, "owner_phone": store_values["owner_phone"], "photo_count": 0,
                "operating": 1, "coupon_publish_on": 1, "coupon_exposure_on": 1,
                "region_code": region_code, "category_code": category_code,
                "subcategory_code": subcategory_code,
            }
            return self.send_json(201, {
                "businessAccountId": account_id, "store": self._store_profile_dto(row),
            })
        except Exception:
            if conn:
                conn.rollback()
            return self.error(503, "SERVICE_UNAVAILABLE", "사업자 등록을 완료할 수 없습니다.")
        finally:
            if conn:
                conn.close()


    def _auth_or_account_post(self, path):
        if path == "/api/v1/business/auth/login":
            return self._login()
        if path == "/api/v1/business/auth/refresh":
            return self._refresh()
        account_id = self._actor()
        if account_id is None:
            return
        if getattr(self, "_staging_guest_store_public_id", None):
            return self.error(403, "GUEST_SCOPE_DENIED", "게스트 세션에서 계정 변경은 허용되지 않습니다.")
        conn = None
        try:
            conn = db()
            cursor = conn.cursor(dictionary=True)
            if path.endswith("/logout"):
                cursor.execute(
                    "UPDATE business_accounts SET refresh_token_hash = NULL, refresh_expires_at = NULL "
                    "WHERE business_account_id = %s",
                    (account_id,),
                )
                conn.commit()
                return self.send_json(200, {"status": "logged_out"})

            cursor.execute(
                "SELECT business_account_id FROM business_accounts "
                "WHERE business_account_id = %s AND status = 'ACTIVE' FOR UPDATE",
                (account_id,),
            )
            if not cursor.fetchone():
                conn.rollback()
                return self.error(404, "NOT_FOUND", "사업자 계정을 찾을 수 없습니다.")
            cursor.execute(
                "SELECT withdrawal_public_id FROM account_withdrawals "
                "WHERE business_account_id = %s AND status = 'PENDING_SETTLEMENT' LIMIT 1",
                (account_id,),
            )
            existing = cursor.fetchone()
            if not existing:
                withdrawal_id = str(uuid.uuid4())
                cursor.execute(
                    "INSERT INTO account_withdrawals (withdrawal_public_id, business_account_id, status, requested_at) "
                    "VALUES (%s, %s, 'PENDING_SETTLEMENT', NOW(6))",
                    (withdrawal_id, account_id),
                )
            cursor.execute(
                "UPDATE business_accounts SET status = 'WITHDRAWAL_PENDING', "
                "refresh_token_hash = NULL, refresh_expires_at = NULL WHERE business_account_id = %s",
                (account_id,),
            )
            conn.commit()
            return self.send_json(202, {"status": "PENDING_SETTLEMENT"})
        except Exception:
            if conn:
                conn.rollback()
            return self.error(503, "SERVICE_UNAVAILABLE", "요청을 처리할 수 없습니다.")
        finally:
            if conn:
                conn.close()

    def _login(self):
        body = self._body()
        if body is None:
            return
        email, password = body.get("email"), body.get("password")
        if (not isinstance(email, str) or not isinstance(password, str) or not email.strip()
                or len(email) > 254 or not password or len(password) > 1024):
            return self.error(400, "INVALID_REQUEST", "이메일과 비밀번호를 확인해 주세요.")
        try:
            secret = _jwt_secret()
            conn = db()
            try:
                cursor = conn.cursor(dictionary=True)
                cursor.execute(
                    "SELECT business_account_id, password_hash FROM business_accounts "
                    "WHERE email = %s AND status = 'ACTIVE'",
                    (email.strip(),),
                )
                account = cursor.fetchone()
                if not account:
                    conn.rollback()
                    return self.error(401, "UNAUTHORIZED", "이메일 또는 비밀번호가 올바르지 않습니다.")
                iterations, salt, expected = _password_parts(account["password_hash"])
                actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
                if not hmac.compare_digest(actual, expected):
                    conn.rollback()
                    return self.error(401, "UNAUTHORIZED", "이메일 또는 비밀번호가 올바르지 않습니다.")
                refresh_token = _b64url_encode(os.urandom(32))
                refresh_expiry = int(time.time()) + REFRESH_TOKEN_SECONDS
                cursor.execute(
                    "UPDATE business_accounts SET refresh_token_hash = %s, "
                    "refresh_expires_at = FROM_UNIXTIME(%s) WHERE business_account_id = %s",
                    (_refresh_hash(refresh_token), refresh_expiry, account["business_account_id"]),
                )
                access_token = _issue_access_token(account["business_account_id"])
                conn.commit()
                return self.send_json(200, {
                    "accessToken": access_token, "refreshToken": refresh_token,
                    "expiresInSeconds": ACCESS_TOKEN_SECONDS,
                })
            finally:
                conn.close()
        except RuntimeError:
            return self.error(503, "SERVICE_UNAVAILABLE", "인증 서비스를 사용할 수 없습니다.")
        except ValueError:
            return self.error(503, "SERVICE_UNAVAILABLE", "인증 정보를 확인할 수 없습니다.")
        except Exception:
            return self.error(503, "SERVICE_UNAVAILABLE", "인증 서비스를 사용할 수 없습니다.")

    def _refresh(self):
        body = self._body()
        if body is None:
            return
        refresh_token = body.get("refreshToken")
        if not isinstance(refresh_token, str) or not refresh_token or len(refresh_token) > 256:
            return self.error(400, "INVALID_REQUEST", "갱신 토큰이 필요합니다.")
        try:
            _jwt_secret()
            conn = db()
            try:
                cursor = conn.cursor(dictionary=True)
                cursor.execute(
                    "SELECT business_account_id FROM business_accounts "
                    "WHERE refresh_token_hash = %s AND refresh_expires_at > NOW(6) AND status = 'ACTIVE' FOR UPDATE",
                    (_refresh_hash(refresh_token),),
                )
                account = cursor.fetchone()
                if not account:
                    conn.rollback()
                    return self.error(401, "UNAUTHORIZED", "갱신 토큰이 유효하지 않습니다.")
                rotated_token = _b64url_encode(os.urandom(32))
                refresh_expiry = int(time.time()) + REFRESH_TOKEN_SECONDS
                cursor.execute(
                    "UPDATE business_accounts SET refresh_token_hash = %s, "
                    "refresh_expires_at = FROM_UNIXTIME(%s) WHERE business_account_id = %s",
                    (_refresh_hash(rotated_token), refresh_expiry, account["business_account_id"]),
                )
                access_token = _issue_access_token(account["business_account_id"])
                conn.commit()
                return self.send_json(200, {
                    "accessToken": access_token, "refreshToken": rotated_token,
                    "expiresInSeconds": ACCESS_TOKEN_SECONDS,
                })
            finally:
                conn.close()
        except RuntimeError:
            return self.error(503, "SERVICE_UNAVAILABLE", "인증 서비스를 사용할 수 없습니다.")
        except Exception:
            return self.error(503, "SERVICE_UNAVAILABLE", "인증 서비스를 사용할 수 없습니다.")

    def _redeem_claim(self, conn, cursor, store, coupon_public_id, claim_identifier, body):
        key = self.headers.get("Idempotency-Key", "")
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", key):
            conn.rollback()
            return self.error(400, "IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key 헤더가 필요합니다.")
        pin = body.get("pin")
        if not isinstance(pin, str) or not re.fullmatch(r"\d{4}", pin):
            conn.rollback()
            return self.error(400, "INVALID_REQUEST", "쿠폰 PIN을 확인해 주세요.")
        cursor.execute(
            "SELECT id FROM coupons WHERE store_public_id = %s AND coupon_public_id = %s FOR UPDATE",
            (store["store_public_id"], coupon_public_id),
        )
        coupon = cursor.fetchone()
        if not coupon:
            conn.rollback()
            return self.error(404, "NOT_FOUND", "쿠폰을 찾을 수 없습니다.")
        if re.fullmatch(r"\d+", str(claim_identifier)):
            cursor.execute(
                "SELECT id, claim_public_id, status FROM coupon_claims WHERE id = %s AND coupon_id = %s FOR UPDATE",
                (claim_identifier, coupon["id"]),
            )
        else:
            cursor.execute(
                "SELECT id, claim_public_id, status FROM coupon_claims WHERE claim_public_id = %s AND coupon_id = %s FOR UPDATE",
                (str(claim_identifier).lower(), coupon["id"]),
            )
        claim = cursor.fetchone()
        if not claim:
            conn.rollback()
            return self.error(404, "NOT_FOUND", "쿠폰 청구를 찾을 수 없습니다.")
        cursor.execute(
            "SELECT coupon_public_id, claim_id, redeemed_at FROM coupon_redemption_idempotency "
            "WHERE store_public_id = %s AND idempotency_key = %s FOR UPDATE",
            (store["store_public_id"], key),
        )
        prior = cursor.fetchone()
        if prior:
            if prior["coupon_public_id"] != coupon_public_id or int(prior["claim_id"]) != int(claim["id"]):
                conn.rollback()
                return self.error(409, "CONFLICT", "Idempotency-Key가 다른 청구에 사용되었습니다.")
            redeemed_at = _date_value(prior["redeemed_at"])
            conn.commit()
            return self.send_json(200, {
                "claimPublicId": str(claim["claim_public_id"]), "claimId": str(claim["id"]),
                "couponPublicId": coupon_public_id, "status": "redeemed", "redeemedAt": redeemed_at,
            })
        if str(claim["status"]).lower() != "claimed":
            conn.rollback()
            return self.error(409, "CONFLICT", "현재 청구 상태에서는 사용할 수 없습니다.")
        try:
            pin_valid = self._verify_coupon_pin(cursor, store, pin)
        except Exception:
            conn.rollback()
            return self.error(503, "PIN_VERIFIER_UNAVAILABLE", "쿠폰 PIN 검증기를 사용할 수 없습니다.")
        if not pin_valid:
            conn.rollback()
            return self.error(403, "INVALID_COUPON_PIN", "쿠폰 PIN이 올바르지 않습니다.")
        cursor.execute(
            "UPDATE coupon_claims SET status = 'redeemed', redeemed_at = NOW(6) "
            "WHERE id = %s AND coupon_id = %s AND status = 'claimed'",
            (claim["id"], coupon["id"]),
        )
        if cursor.rowcount != 1:
            conn.rollback()
            return self.error(409, "CONFLICT", "쿠폰 청구 상태가 변경되었습니다.")
        cursor.execute("SELECT redeemed_at FROM coupon_claims WHERE id = %s", (claim["id"],))
        redeemed_at = cursor.fetchone()["redeemed_at"]
        cursor.execute(
            "INSERT INTO coupon_redemption_idempotency "
            "(store_public_id, idempotency_key, coupon_public_id, claim_id, redeemed_at) "
            "VALUES (%s, %s, %s, %s, %s)",
            (store["store_public_id"], key, coupon_public_id, claim["id"], redeemed_at),
        )
        conn.commit()
        return self.send_json(200, {
            "claimPublicId": str(claim["claim_public_id"]), "claimId": str(claim["id"]),
            "couponPublicId": coupon_public_id,
            "status": "redeemed", "redeemedAt": _date_value(redeemed_at),
        })

    def _target_region_codes_are_active(self, cursor, target_region_codes):
        if target_region_codes is None:
            return True
        if (not isinstance(target_region_codes, list) or len(target_region_codes) > 4000
                or any(not isinstance(code, str) or not re.fullmatch(r"[0-9]{10}", code)
                       for code in target_region_codes)
                or len(set(target_region_codes)) != len(target_region_codes)):
            return False
        if not target_region_codes:
            return True
        placeholders = ",".join(["%s"] * len(target_region_codes))
        cursor.execute(
            "SELECT region_code FROM region_master WHERE is_active=1 AND CHAR_LENGTH(region_code)=10 "
            "AND BINARY region_code REGEXP BINARY '^[0-9]{10}$' "
            "AND region_code IN (" + placeholders + ")",
            tuple(target_region_codes),
        )
        active_codes = {
            row["region_code"] if isinstance(row, dict) else row[0]
            for row in cursor.fetchall()
        }
        return active_codes == set(target_region_codes)

    def _create_coupon(self, conn, cursor, store, store_public_id, body):
        title = body.get("title")
        discount_type = body.get("discountType")
        discount_value = body.get("discountValue")
        expires_at = body.get("expiresAt")
        issued_count = body.get("issuedCount")
        rules = body.get("rulesJson")
        target_region_codes = body.get("targetRegionCodes")
        target_region_code_system = body.get("targetRegionCodeSystem")
        category_code = body.get("categoryCode")
        subcategory_code = body.get("subcategoryCode")
        if (not isinstance(title, str) or not title.strip() or len(title.strip()) > 120
                or not isinstance(discount_type, str) or not discount_type or len(discount_type) > 32
                or isinstance(discount_value, bool) or not isinstance(discount_value, int) or discount_value <= 0
                or not isinstance(expires_at, str) or not expires_at
                or isinstance(issued_count, bool) or not isinstance(issued_count, int) or not 1 <= issued_count <= 2147483647
                or not isinstance(rules, (dict, list))
                or (target_region_codes is None and target_region_code_system not in (None,))
                or (target_region_codes is not None and target_region_code_system != "MOIS_ADMIN_DONG")
                or (target_region_codes is not None and (
                    not isinstance(target_region_codes, list) or len(target_region_codes) > 4000
                    or any(not isinstance(code, str) or not re.fullmatch(r"[0-9]{10}", code)
                           for code in target_region_codes)
                    or len(set(target_region_codes)) != len(target_region_codes)
                ))):
            conn.rollback()
            return self.error(400, "INVALID_REQUEST", "쿠폰 정보를 확인해 주세요.")
        if not self._target_region_codes_are_active(cursor, target_region_codes):
            conn.rollback()
            return self.error(400, "INVALID_REQUEST", "쿠폰 지역을 확인해 주세요.")
        category_pair_present = category_code is not None or subcategory_code is not None
        if category_pair_present:
            if (not isinstance(category_code, str) or not category_code or len(category_code) > 64
                    or not isinstance(subcategory_code, str) or not subcategory_code
                    or len(subcategory_code) > 64):
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "쿠폰 카테고리를 확인해 주세요.")
            cursor.execute(
                "SELECT cm.category_code FROM category_master cm "
                "JOIN subcategory_master sm ON sm.category_code=cm.category_code "
                "WHERE cm.category_code=%s AND cm.is_active=1 "
                "AND sm.subcategory_code=%s AND sm.is_active=1 LIMIT 1",
                (category_code, subcategory_code),
            )
            if not cursor.fetchone():
                conn.rollback()
                return self.error(400, "INVALID_REQUEST", "쿠폰 카테고리를 확인해 주세요.")
        try:
            expires_value = _clean_datetime(expires_at)
        except (ValueError, TypeError):
            conn.rollback()
            return self.error(400, "INVALID_REQUEST", "만료 일시 형식이 올바르지 않습니다.")
        coupon_id = str(uuid.uuid4())
        cursor.execute(
            "INSERT INTO coupons (coupon_public_id, merchant_ref, store_public_id, title, status, discount_type, discount_value, "
            "expires_at, issued_count, claimed_count, rules_json, category_code, subcategory_code, target_region_codes, "
            "target_region_code_system, created_at) "
            "VALUES (%s, %s, %s, %s, 'draft', %s, %s, %s, %s, 0, %s, %s, %s, %s, %s, NOW(6))",
            (coupon_id, store["merchant_ref"], store_public_id, title.strip(), discount_type, discount_value,
             expires_value, issued_count, json.dumps(rules, ensure_ascii=False, separators=(",", ":")),
             category_code, subcategory_code,
             json.dumps(target_region_codes, separators=(",", ":")) if target_region_codes is not None else None,
             target_region_code_system),
        )
        conn.commit()
        return self.send_json(201, {
            "couponPublicId": coupon_id, "storePublicId": store_public_id,
            "title": title.strip(), "status": "draft", "discountType": discount_type,
            "discountValue": discount_value, "expiresAt": expires_value.isoformat(timespec="seconds"),
            "issuedCount": issued_count, "claimedCount": 0,
            "targetRegionCodes": target_region_codes, "targetRegionCodeSystem": target_region_code_system,
            "categoryCode": category_code, "subcategoryCode": subcategory_code,
        })

    def _publish_coupon(self, conn, cursor, store, store_public_id, coupon_public_id, idempotency_key):
        cursor.execute(
            "SELECT coupon_public_id, title, status, issued_count, target_region_codes, "
            "category_code, subcategory_code FROM coupons "
            "WHERE store_public_id = %s AND coupon_public_id = %s FOR UPDATE",
            (store_public_id, coupon_public_id),
        )
        coupon = cursor.fetchone()
        if not coupon:
            conn.rollback()
            return self.error(404, "NOT_FOUND", "쿠폰을 찾을 수 없습니다.")
        target_region_codes = coupon.get("target_region_codes")
        if isinstance(target_region_codes, str):
            try:
                target_region_codes = json.loads(target_region_codes)
            except (TypeError, ValueError):
                target_region_codes = False
        if not self._target_region_codes_are_active(cursor, target_region_codes):
            conn.rollback()
            return self.error(400, "INVALID_REQUEST", "쿠폰 지역을 확인해 주세요.")
        cursor.execute(
            "SELECT coupon_public_id, entry_type FROM wallet_deposits "
            "WHERE store_public_id = %s AND idempotency_key = %s",
            (store_public_id, idempotency_key),
        )
        prior = cursor.fetchone()
        if prior:
            if (prior["coupon_public_id"] == coupon_public_id
                    and prior["entry_type"] == "COUPON_AD_DEDUCTION"):
                conn.commit()
                return self.send_json(200, {"couponPublicId": coupon_public_id, "status": "published"})
            conn.rollback()
            return self.error(409, "CONFLICT", "Idempotency-Key가 이미 다른 요청에 사용되었습니다.")
        if coupon["status"] == "published":
            conn.commit()
            return self.send_json(200, {"couponPublicId": coupon_public_id, "status": "published"})
        if coupon["status"] != "draft":
            conn.rollback()
            return self.error(409, "CONFLICT", "현재 쿠폰 상태에서는 게시할 수 없습니다.")
        category_code = coupon.get("category_code")
        subcategory_code = coupon.get("subcategory_code")
        if (not isinstance(category_code, str) or not category_code
                or not isinstance(subcategory_code, str) or not subcategory_code):
            conn.rollback()
            return self.error(400, "INVALID_REQUEST", "쿠폰 카테고리를 확인해 주세요.")
        cursor.execute(
            "SELECT cm.category_code FROM category_master cm "
            "JOIN subcategory_master sm ON sm.category_code=cm.category_code "
            "WHERE cm.category_code=%s AND cm.is_active=1 "
            "AND sm.subcategory_code=%s AND sm.is_active=1 LIMIT 1 FOR UPDATE",
            (category_code, subcategory_code),
        )
        if not cursor.fetchone():
            conn.rollback()
            return self.error(400, "INVALID_REQUEST", "쿠폰 카테고리를 확인해 주세요.")
        cursor.execute(
            "SELECT lot_uuid FROM wallet_credit_lots WHERE store_public_id = %s "
            "AND expires_at <= NOW(6) AND clawback_at IS NULL "
            "ORDER BY expires_at, lot_uuid FOR UPDATE",
            (store_public_id,),
        )
        for due_lot in cursor.fetchall():
            lot_uuid = str(due_lot["lot_uuid"])
            _, error = self._clawback_lot(
                conn, cursor, store_public_id, lot_uuid,
                "auto-clawback:" + lot_uuid, commit=False, allow_empty=True,
            )
            if error:
                conn.rollback()
                return self.error(error[0], error[1], error[2])
        amount = int(coupon["issued_count"]) * PUBLISH_UNIT_PRICE_WON
        cursor.execute(
            "SELECT COALESCE(SUM(amount_won), 0) AS available_balance_won "
            "FROM wallet_deposits WHERE store_public_id = %s",
            (store_public_id,),
        )
        balance = int(cursor.fetchone()["available_balance_won"] or 0)
        if balance < amount:
            conn.rollback()
            return self.error(402, "INSUFFICIENT_WALLET_BALANCE", "예치금 잔액이 부족합니다.")
        balance_after = balance - amount
        entry_id = str(uuid.uuid4())
        cursor.execute(
            "SELECT lot_uuid, remaining_won FROM wallet_credit_lots "
            "WHERE store_public_id = %s AND remaining_won > 0 AND expires_at > NOW(6) "
            "AND clawback_at IS NULL ORDER BY expires_at, lot_uuid FOR UPDATE",
            (store_public_id,),
        )
        allocations = []
        to_allocate = amount
        for credit_lot in cursor.fetchall():
            if to_allocate <= 0:
                break
            applied = min(int(credit_lot["remaining_won"]), to_allocate)
            allocations.append((str(credit_lot["lot_uuid"]), applied))
            to_allocate -= applied
        cursor.execute(
            "UPDATE coupons SET status = 'published', published_at = NOW(6) "
            "WHERE coupon_public_id = %s AND store_public_id = %s AND status = 'draft'",
            (coupon_public_id, store_public_id),
        )
        if cursor.rowcount != 1:
            conn.rollback()
            return self.error(409, "CONFLICT", "현재 쿠폰 상태에서는 게시할 수 없습니다.")
        cursor.execute(
            "INSERT INTO wallet_deposits (entry_public_id, store_public_id, entry_type, amount_won, "
            "balance_after_won, coupon_public_id, idempotency_key, memo, occurred_at) "
            "VALUES (%s, %s, 'COUPON_AD_DEDUCTION', %s, %s, %s, %s, %s, NOW(6))",
            (entry_id, store_public_id, -amount, balance_after, coupon_public_id,
             idempotency_key, "쿠폰 발행 광고비 차감"),
        )
        for lot_uuid, applied in allocations:
            cursor.execute(
                "UPDATE wallet_credit_lots SET remaining_won = remaining_won - %s "
                "WHERE store_public_id = %s AND lot_uuid = %s AND remaining_won >= %s "
                "AND clawback_at IS NULL",
                (applied, store_public_id, lot_uuid, applied),
            )
            if cursor.rowcount != 1:
                conn.rollback()
                return self.error(409, "CONFLICT", "크레딧 lot 상태가 변경되었습니다.")
            cursor.execute(
                "INSERT INTO wallet_credit_allocations (wallet_entry_public_id, lot_uuid, amount_won) "
                "VALUES (%s, %s, %s)",
                (entry_id, lot_uuid, applied),
            )
        conn.commit()
        return self.send_json(200, {"couponPublicId": coupon_public_id, "status": "published"})

    def log_message(self, *_args):
        # Avoid emitting request headers or credentials through the default access logger.
        pass

    def do_DELETE(self):
        path = urlparse(self.path).path
        if path == "/api/v1/business/account/profile/photo":
            return self._delete_business_profile_photo()
        campaign_match = re.fullmatch(
            r"/api/v1/business/stores/([^/]+)/campaigns/([^/]+)", path
        )
        if campaign_match:
            return self._campaign_item("DELETE", campaign_match.group(1), campaign_match.group(2))
        return self.send_json(404, {"error": "not_found"})


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", APP_PORT), Handler).serve_forever()
