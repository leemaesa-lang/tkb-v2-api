#!/usr/bin/env python3
"""Merchant API with business-account JWT authentication and store ownership checks."""

import base64
import hashlib
import hmac
import json
import os
import re
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

import mysql.connector

ENV_PATH = os.environ.get("MERCHANT_ENV_PATH", "/opt/tkb-v2/merchant/.env")
ALLOWED_KEYS = {"DB_HOST", "DB_PORT", "DB_USER", "DB_PASS", "DB_NAME", "APP_PORT"}
ACCESS_TOKEN_SECONDS = 3600
REFRESH_TOKEN_SECONDS = 30 * 24 * 60 * 60
PUBLISH_UNIT_PRICE_WON = 1000
MAX_REQUEST_BYTES = 65536


def load_config():
    config = {}
    with open(ENV_PATH, encoding="utf-8") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip()
            if key not in ALLOWED_KEYS:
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


def _issue_access_token(account_id):
    secret = _jwt_secret()
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    claims = {
        "sub": str(account_id), "role": "business", "iat": now,
        "exp": now + ACCESS_TOKEN_SECONDS, "jti": _b64url_encode(os.urandom(16)),
    }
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
    return account_id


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


def _date_value(value):
    return value.isoformat(timespec="seconds") if isinstance(value, datetime) else value


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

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
            return actor(self)
        except RuntimeError:
            self.error(503, "SERVICE_UNAVAILABLE", "인증 서비스를 사용할 수 없습니다.")
        except Exception:
            self.error(401, "UNAUTHORIZED", "인증이 필요합니다.")
        return None

    def _verify_coupon_pin(self, cursor, store, pin):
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

    def _owned_store(self, cursor, account_id, store_public_id, *, lock=False):
        suffix = " FOR UPDATE" if lock else ""
        cursor.execute(
            "SELECT so.store_public_id, so.merchant_ref, so.store_name, so.industry, so.phone, so.status "
            "FROM store_ownerships AS so "
            "JOIN business_accounts AS ba ON ba.business_account_id = so.business_account_id "
            "WHERE so.business_account_id = %s AND so.store_public_id = %s "
            "AND so.status = 'ACTIVE' AND ba.status = 'ACTIVE'" + suffix,
            (account_id, store_public_id),
        )
        return cursor.fetchone()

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
            "targetRegionCodes": target_region_codes,
        }

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/health":
            return self.send_json(200, {"ok": True})
        if path == "/api/v1/business/stores":
            account_id = self._actor()
            if account_id is None:
                return
            conn = None
            try:
                conn = db()
                cursor = conn.cursor(dictionary=True)
                cursor.execute(
                    "SELECT so.store_public_id, so.store_name, so.industry, so.phone, so.status "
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
                     "industry": r["industry"], "phone": r["phone"], "status": r["status"]}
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
                    "SELECT id FROM coupons WHERE merchant_ref = %s AND coupon_public_id = %s",
                    (store["merchant_ref"], coupon_public_id),
                )
                coupon = cursor.fetchone()
                if not coupon:
                    conn.rollback()
                    return self.error(404, "NOT_FOUND", "쿠폰을 찾을 수 없습니다.")
                cursor.execute(
                    "SELECT id, status, claimed_at, redeemed_at FROM coupon_claims "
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
                        "claimPublicId": str(row["id"]), "status": status,
                        "claimedAt": _date_value(row["claimed_at"]),
                        "redeemedAt": _date_value(row["redeemed_at"]) if row["redeemed_at"] else None,
                    })
                result = claims
            elif resource == "coupons":
                cursor.execute(
                    "SELECT coupon_public_id, title, status, discount_type, discount_value, expires_at, "
                    "issued_count, claimed_count, rules_json, target_region_codes FROM coupons WHERE merchant_ref = %s ORDER BY created_at DESC",
                    (store["merchant_ref"],),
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
                result = {"storePublicId": store_public_id, "availableBalanceWon": balance,
                          "couponPublishUnitPriceWon": PUBLISH_UNIT_PRICE_WON}
            else:
                cursor.execute(
                    "SELECT entry_public_id, entry_type, amount_won, balance_after_won, memo, occurred_at "
                    "FROM wallet_deposits WHERE store_public_id = %s ORDER BY occurred_at DESC, entry_public_id DESC",
                    (store_public_id,),
                )
                result = [
                    {"entryPublicId": row["entry_public_id"],
                     "kind": "DEPOSIT_DEDUCTION" if row["entry_type"] == "COUPON_AD_DEDUCTION" else row["entry_type"],
                     "amount": row["amount_won"], "balanceAfter": row["balance_after_won"],
                     "memo": row["memo"], "occurredAt": _date_value(row["occurred_at"])}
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

    def do_POST(self):
        path = urlparse(self.path).path
        if path in {
            "/api/v1/business/auth/login", "/api/v1/business/auth/refresh",
            "/api/v1/business/auth/logout", "/api/v1/business/account/withdraw",
        }:
            return self._auth_or_account_post(path)
        create_match = re.fullmatch(r"/api/v1/business/stores/([^/]+)/coupons", path)
        pin_match = re.fullmatch(r"/api/v1/business/stores/([^/]+)/coupon-pin", path)
        publish_match = re.fullmatch(
            r"/api/v1/business/stores/([^/]+)/coupons/([^/]+)/publish", path
        )
        redeem_match = re.fullmatch(
            r"/api/v1/business/stores/([^/]+)/coupons/([^/]+)/claims/(\d+)/redeem", path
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

    def _auth_or_account_post(self, path):
        if path == "/api/v1/business/auth/login":
            return self._login()
        if path == "/api/v1/business/auth/refresh":
            return self._refresh()
        account_id = self._actor()
        if account_id is None:
            return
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

    def _redeem_claim(self, conn, cursor, store, coupon_public_id, claim_id, body):
        key = self.headers.get("Idempotency-Key", "")
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", key):
            conn.rollback()
            return self.error(400, "IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key 헤더가 필요합니다.")
        pin = body.get("pin")
        if not isinstance(pin, str) or not re.fullmatch(r"\d{4}", pin):
            conn.rollback()
            return self.error(400, "INVALID_REQUEST", "쿠폰 PIN을 확인해 주세요.")
        cursor.execute(
            "SELECT coupon_public_id, claim_id, redeemed_at FROM coupon_redemption_idempotency "
            "WHERE store_public_id = %s AND idempotency_key = %s FOR UPDATE",
            (store["store_public_id"], key),
        )
        prior = cursor.fetchone()
        if prior:
            if prior["coupon_public_id"] != coupon_public_id or int(prior["claim_id"]) != int(claim_id):
                conn.rollback()
                return self.error(409, "CONFLICT", "Idempotency-Key가 다른 청구에 사용되었습니다.")
            redeemed_at = _date_value(prior["redeemed_at"])
            conn.commit()
            return self.send_json(200, {
                "claimPublicId": str(claim_id), "couponPublicId": coupon_public_id,
                "status": "redeemed", "redeemedAt": redeemed_at,
            })
        cursor.execute(
            "SELECT id FROM coupons WHERE merchant_ref = %s AND coupon_public_id = %s FOR UPDATE",
            (store["merchant_ref"], coupon_public_id),
        )
        coupon = cursor.fetchone()
        if not coupon:
            conn.rollback()
            return self.error(404, "NOT_FOUND", "쿠폰을 찾을 수 없습니다.")
        cursor.execute(
            "SELECT id, status FROM coupon_claims WHERE id = %s AND coupon_id = %s FOR UPDATE",
            (claim_id, coupon["id"]),
        )
        claim = cursor.fetchone()
        if not claim:
            conn.rollback()
            return self.error(404, "NOT_FOUND", "쿠폰 청구를 찾을 수 없습니다.")
        if str(claim["status"]).lower() != "claimed":
            conn.rollback()
            return self.error(409, "CONFLICT", "현재 청구 상태에서는 사용할 수 없습니다.")
        if not self._verify_coupon_pin(cursor, store, pin):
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
            "claimPublicId": str(claim["id"]), "couponPublicId": coupon_public_id,
            "status": "redeemed", "redeemedAt": _date_value(redeemed_at),
        })

    def _create_coupon(self, conn, cursor, store, store_public_id, body):
        title = body.get("title")
        discount_type = body.get("discountType")
        discount_value = body.get("discountValue")
        expires_at = body.get("expiresAt")
        issued_count = body.get("issuedCount")
        rules = body.get("rulesJson")
        target_region_codes = body.get("targetRegionCodes")
        if (not isinstance(title, str) or not title.strip() or len(title.strip()) > 120
                or not isinstance(discount_type, str) or not discount_type or len(discount_type) > 32
                or isinstance(discount_value, bool) or not isinstance(discount_value, int) or discount_value <= 0
                or not isinstance(expires_at, str) or not expires_at
                or isinstance(issued_count, bool) or not isinstance(issued_count, int) or not 1 <= issued_count <= 2147483647
                or not isinstance(rules, (dict, list))
                or (target_region_codes is not None and (
                    not isinstance(target_region_codes, list) or len(target_region_codes) > 4000
                    or any(not isinstance(code, str) or not re.fullmatch(r"[0-9]{10}", code)
                           for code in target_region_codes)
                    or len(set(target_region_codes)) != len(target_region_codes)
                ))):
            conn.rollback()
            return self.error(400, "INVALID_REQUEST", "쿠폰 정보를 확인해 주세요.")
        try:
            expires_value = _clean_datetime(expires_at)
        except (ValueError, TypeError):
            conn.rollback()
            return self.error(400, "INVALID_REQUEST", "만료 일시 형식이 올바르지 않습니다.")
        coupon_id = str(uuid.uuid4())
        cursor.execute(
            "INSERT INTO coupons (coupon_public_id, merchant_ref, title, status, discount_type, discount_value, "
            "expires_at, issued_count, claimed_count, rules_json, target_region_codes, created_at) "
            "VALUES (%s, %s, %s, 'draft', %s, %s, %s, %s, 0, %s, %s, NOW(6))",
            (coupon_id, store["merchant_ref"], title.strip(), discount_type, discount_value,
             expires_value, issued_count, json.dumps(rules, ensure_ascii=False, separators=(",", ":")),
             json.dumps(target_region_codes, separators=(",", ":")) if target_region_codes is not None else None),
        )
        conn.commit()
        return self.send_json(201, {
            "couponPublicId": coupon_id, "storePublicId": store_public_id,
            "title": title.strip(), "status": "draft", "discountType": discount_type,
            "discountValue": discount_value, "expiresAt": expires_value.isoformat(timespec="seconds"),
            "issuedCount": issued_count, "claimedCount": 0,
            "targetRegionCodes": target_region_codes,
        })

    def _publish_coupon(self, conn, cursor, store, store_public_id, coupon_public_id, idempotency_key):
        cursor.execute(
            "SELECT coupon_public_id, title, status, issued_count FROM coupons "
            "WHERE merchant_ref = %s AND coupon_public_id = %s FOR UPDATE",
            (store["merchant_ref"], coupon_public_id),
        )
        coupon = cursor.fetchone()
        if not coupon:
            conn.rollback()
            return self.error(404, "NOT_FOUND", "쿠폰을 찾을 수 없습니다.")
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
            "UPDATE coupons SET status = 'published', published_at = NOW(6) "
            "WHERE coupon_public_id = %s AND merchant_ref = %s AND status = 'draft'",
            (coupon_public_id, store["merchant_ref"]),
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
        conn.commit()
        return self.send_json(200, {"couponPublicId": coupon_public_id, "status": "published"})

    def log_message(self, *_args):
        # Avoid emitting request headers or credentials through the default access logger.
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", APP_PORT), Handler).serve_forever()
