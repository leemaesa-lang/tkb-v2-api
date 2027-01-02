import base64, hashlib, hmac, ipaddress, json, os, re, secrets, subprocess, threading, time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ENV = {}
ENV_PATH = os.environ.get("DASHBOARD_ENV_PATH", "/opt/tkb-v2/dashboard/.env")
with open(ENV_PATH, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if line and "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            ENV[k] = v

PORT = int(ENV.get("APP_PORT", "5103"))
DASHBOARD_LOGIN_PATH = "/api/v1/dashboard/auth/login"
DASHBOARD_TOKEN_TTL_SECONDS = 900
DASHBOARD_LOGIN_WINDOW_SECONDS = 300
DASHBOARD_LOGIN_MAX_FAILURES = 5
DASHBOARD_LOGIN_MAX_BODY_BYTES = 4096
DASHBOARD_MEMBERSHIP_MAX_BODY_BYTES = 8192
_dashboard_login_failures = {}
_dashboard_login_lock = threading.Lock()


def _internal_guest_context(handler):
    """Resolve explicitly configured internal read scope or fail closed."""
    try:
        if os.getenv("APP_ENV") in {"internal", "staging"}:
            database = ENV.get("DB_NAME", "")
            requested_database = os.getenv("DB_NAME")
            if database != "tkb_v2_staging" or (requested_database and requested_database != database):
                raise ValueError
            return {"store_public_ids": ["stg-store-0001"]}
        if os.getenv("APP_ENV") != "internal" or os.getenv("INTERNAL_GUEST_ENABLED", "").lower() != "true":
            raise ValueError
        database = ENV.get("DB_NAME", "")
        requested_database = os.getenv("DB_NAME")
        if requested_database and requested_database != database:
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
        return {"store_public_ids": stores}
    except (ValueError, TypeError, KeyError):
        raise RuntimeError("internal guest unavailable") from None


def _internal_runtime_mode(handler):
    if os.getenv("APP_ENV") not in {"internal", "staging"}:
        return {"mode": "external", "loginRequired": True, "storePublicIds": []}
    try:
        context = _internal_guest_context(handler)
    except RuntimeError:
        return {"mode": "external", "loginRequired": True, "storePublicIds": []}
    return {"mode": os.getenv("APP_ENV"), "loginRequired": False,
            "storePublicIds": context["store_public_ids"]}


def query_ro(sql):
    env = os.environ.copy()
    env["MYSQL_PWD"] = ENV["DB_PASS"]
    cmd = [
        "mariadb", "-h", ENV["DB_HOST"], "-P", ENV["DB_PORT"],
        "-u", ENV["DB_USER"], "-N", "-B", ENV["DB_NAME"], "-e", sql
    ]
    out = subprocess.check_output(cmd, env=env, text=True)
    return [r.split("\t") for r in out.splitlines() if r.strip()]


def _sql_text(value):
    encoded = str(value).encode("utf-8").hex()
    return "CONVERT(X'" + encoded + "' USING utf8mb4) COLLATE utf8mb4_unicode_ci"


def business_actor(headers):
    raw = headers.get("Authorization", "")
    if not isinstance(raw, str) or not raw.startswith("Bearer "):
        raise ValueError("unauthorized")
    parts = raw[7:].split(".")
    if len(parts) != 3:
        raise ValueError("unauthorized")
    secret = os.environ.get("BUSINESS_JWT_SECRET")
    if not isinstance(secret, str) or len(secret.encode("utf-8")) < 32:
        raise RuntimeError("business authentication unavailable")
    if any(not re.fullmatch(r"[A-Za-z0-9_-]+", item) for item in parts):
        raise ValueError("unauthorized")
    decode = lambda item: base64.urlsafe_b64decode(item + "=" * (-len(item) % 4))
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    signature = decode(parts[2])
    expected = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    header = json.loads(decode(parts[0]).decode("utf-8"))
    claims = json.loads(decode(parts[1]).decode("utf-8"))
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


def _dashboard_bearer_claims(headers, required_scope=None):
    raw = headers.get("Authorization", "")
    if not isinstance(raw, str) or not raw.startswith("Bearer "):
        raise ValueError("unauthorized")
    parts = raw[7:].split(".")
    if len(parts) != 3 or any(not re.fullmatch(r"[A-Za-z0-9_-]+", item) for item in parts):
        raise ValueError("unauthorized")
    secret = os.environ.get("DASHBOARD_JWT_SECRET")
    if not isinstance(secret, str) or len(secret.encode("utf-8")) < 32:
        raise RuntimeError("dashboard authentication unavailable")
    decode = lambda item: base64.urlsafe_b64decode(item + "=" * (-len(item) % 4))
    try:
        signed = (parts[0] + "." + parts[1]).encode("ascii")
        signature = decode(parts[2])
        expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).digest()
        header = json.loads(decode(parts[0]).decode("utf-8"))
        claims = json.loads(decode(parts[1]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("unauthorized") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("unauthorized")
    if header.get("alg") != "HS256" or not hmac.compare_digest(signature, expected):
        raise ValueError("unauthorized")
    try:
        expires = int(claims.get("exp", 0))
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("unauthorized") from exc
    if claims.get("role") != "dashboard_admin" or expires <= int(time.time()):
        raise ValueError("unauthorized")
    scopes = claims.get("scope", [])
    if isinstance(scopes, str):
        scopes = scopes.split()
    if not isinstance(scopes, list) or any(not isinstance(item, str) for item in scopes):
        raise ValueError("unauthorized")
    if required_scope and required_scope not in scopes:
        raise PermissionError("insufficient scope")
    return claims


def dashboard_actor(headers):
    try:
        claims = _dashboard_bearer_claims(headers, "coupon_aggregate:read")
    except PermissionError as exc:
        raise ValueError("unauthorized") from exc
    stores = claims.get("store_public_ids")
    if not isinstance(stores, list) or any(not isinstance(item, str) or not item for item in stores):
        raise ValueError("unauthorized")
    return set(stores)


def _dashboard_read_scope(handler, store_public_id, scope, allowlist_claim):
    if "Authorization" not in handler.headers and os.getenv("APP_ENV") in {"internal", "staging"}:
        try:
            store_ids = _internal_guest_context(handler)["store_public_ids"]
        except RuntimeError:
            return 503, None
        return (None, store_ids) if store_public_id in store_ids else (404, None)
    try:
        claims = _dashboard_bearer_claims(handler.headers, scope)
    except RuntimeError:
        return 503, None
    except PermissionError:
        return 403, None
    except Exception:
        return 401, None
    store_ids = claims.get("store_public_ids")
    read_ids = claims.get(allowlist_claim)
    if (not isinstance(store_ids, list) or not isinstance(read_ids, list)
            or any(not isinstance(item, str) for item in store_ids + read_ids)):
        return 401, None
    if store_public_id not in store_ids:
        return 404, None
    if store_public_id not in read_ids:
        return 403, None
    return None, [store_public_id]


def _parse_optional_allowlist(name, allowed_store_ids=None):
    raw = os.environ.get(name)
    if not isinstance(raw, str) or not raw.strip():
        return []
    items = [item.strip() for item in raw.split(",")]
    if (len(items) > 100 or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,190}", item) for item in items)
            or len(set(items)) != len(items)):
        return []
    if allowed_store_ids is not None and any(item not in allowed_store_ids for item in items):
        return []
    return items


def _dashboard_admin_write_allowlists(store_ids):
    return {
        "membership_read_store_public_ids": _parse_optional_allowlist(
            "DASHBOARD_ADMIN_MEMBERSHIP_READ_STORE_PUBLIC_IDS", set(store_ids)
        ),
        "membership_write_store_public_ids": _parse_optional_allowlist(
            "DASHBOARD_ADMIN_MEMBERSHIP_WRITE_STORE_PUBLIC_IDS", set(store_ids)
        ),
        "membership_write_consumer_refs": _parse_optional_allowlist(
            "DASHBOARD_ADMIN_MEMBERSHIP_WRITE_CONSUMER_REFS"
        ),
        "wallet_write_store_public_ids": _parse_optional_allowlist(
            "DASHBOARD_ADMIN_WALLET_WRITE_STORE_PUBLIC_IDS", set(store_ids)
        ),
        "wallet_read_store_public_ids": _parse_optional_allowlist(
            "DASHBOARD_ADMIN_WALLET_READ_STORE_PUBLIC_IDS", set(store_ids)
        ),
    }


def _parse_membership_payload(raw_body):
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid request") from exc
    if not isinstance(payload, dict) or set(payload) != {"signupAt", "promotionDays"}:
        raise ValueError("invalid request")
    signup_at = payload["signupAt"]
    promotion_days = payload["promotionDays"]
    parsed_signup = None
    if signup_at is not None:
        if not isinstance(signup_at, str) or not signup_at or len(signup_at) > 64 or "T" not in signup_at.upper():
            raise ValueError("invalid request")
        try:
            parsed_signup = datetime.fromisoformat(signup_at[:-1] + "+00:00" if signup_at.endswith("Z") else signup_at)
        except ValueError as exc:
            raise ValueError("invalid request") from exc
        if parsed_signup.tzinfo is None:
            parsed_signup = parsed_signup.replace(tzinfo=timezone.utc)
        parsed_signup = parsed_signup.astimezone(timezone.utc)
    if promotion_days is not None and (type(promotion_days) is not int or promotion_days <= 0):
        raise ValueError("invalid request")
    expires_at = None
    if parsed_signup is not None and promotion_days is not None:
        try:
            expires_at = parsed_signup + timedelta(days=promotion_days)
        except OverflowError as exc:
            raise ValueError("invalid request") from exc
    return parsed_signup, promotion_days, expires_at


def _membership_iso(value):
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _dashboard_db_connect():
    import mysql.connector

    settings = {key: os.environ.get(key) or ENV.get(key) for key in
                ("DB_HOST", "DB_PORT", "DB_USER", "DB_PASS", "DB_NAME")}
    if any(not value for value in settings.values()):
        raise RuntimeError("dashboard database unavailable")
    return mysql.connector.connect(
        host=settings["DB_HOST"], port=int(settings["DB_PORT"]), user=settings["DB_USER"],
        password=settings["DB_PASS"], database=settings["DB_NAME"], autocommit=False,
    )


def _write_membership(member_type, member_id, signup_at, promotion_days, expires_at, store_ids=None):
    connection = None
    cursor = None
    signup_db = signup_at.replace(tzinfo=None) if signup_at is not None else None
    expires_db = expires_at.replace(tzinfo=None) if expires_at is not None else None
    try:
        connection = _dashboard_db_connect()
        cursor = connection.cursor()
        if member_type == "business":
            cursor.execute(
                "SELECT business_account_id FROM business_accounts "
                "WHERE business_account_id=%s LIMIT 1 FOR UPDATE",
                (member_id,),
            )
            if not cursor.fetchone():
                connection.rollback()
                return 404, None
            placeholders = ",".join(["%s"] * len(store_ids))
            cursor.execute(
                "SELECT so.store_public_id FROM store_ownerships AS so "
                "JOIN business_accounts AS ba ON ba.business_account_id=so.business_account_id "
                "WHERE so.business_account_id=%s AND so.status='ACTIVE' AND ba.status='ACTIVE' "
                "AND so.store_public_id IN (" + placeholders + ") LIMIT 1 FOR UPDATE",
                (member_id, *store_ids),
            )
            if not cursor.fetchone():
                connection.rollback()
                return 403, None
            cursor.execute(
                "INSERT INTO business_memberships "
                "(business_account_id, signup_at, promotion_days, promotion_expires_at) "
                "VALUES (%s, %s, %s, %s) ON DUPLICATE KEY UPDATE "
                "signup_at=VALUES(signup_at), promotion_days=VALUES(promotion_days), "
                "promotion_expires_at=VALUES(promotion_expires_at)",
                (member_id, signup_db, promotion_days, expires_db),
            )
        else:
            cursor.execute(
                "INSERT INTO consumer_memberships "
                "(consumer_ref, signup_at, promotion_days, promotion_expires_at) "
                "VALUES (%s, %s, %s, %s) ON DUPLICATE KEY UPDATE "
                "signup_at=VALUES(signup_at), promotion_days=VALUES(promotion_days), "
                "promotion_expires_at=VALUES(promotion_expires_at)",
                (member_id, signup_db, promotion_days, expires_db),
            )
        connection.commit()
        return 200, {
            "memberType": member_type,
            "memberId": member_id,
            "signup_at": _membership_iso(signup_at),
            "promotion_days": promotion_days,
            "promotion_expires_at": _membership_iso(expires_at),
        }
    except Exception:
        if connection is not None:
            try:
                connection.rollback()
            except Exception:
                pass
        raise
    finally:
        if cursor is not None:
            try:
                cursor.close()
            except Exception:
                pass
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass


def _dashboard_admin_config():
    secret = os.environ.get("DASHBOARD_JWT_SECRET")
    username = os.environ.get("DASHBOARD_ADMIN_USERNAME")
    encoded_password = os.environ.get("DASHBOARD_ADMIN_PASSWORD_HASH")
    raw_store_ids = os.environ.get("DASHBOARD_ADMIN_STORE_PUBLIC_IDS")
    if not isinstance(secret, str) or len(secret.encode("utf-8")) < 32:
        raise RuntimeError("dashboard authentication unavailable")
    if not isinstance(username, str) or not username or len(username) > 128:
        raise RuntimeError("dashboard authentication unavailable")
    if not isinstance(encoded_password, str) or len(encoded_password) > 512:
        raise RuntimeError("dashboard authentication unavailable")
    if not isinstance(raw_store_ids, str) or not raw_store_ids.strip():
        raise RuntimeError("dashboard authentication unavailable")
    store_ids = list(dict.fromkeys(item.strip() for item in raw_store_ids.split(",")))
    if (not store_ids or len(store_ids) > 100
            or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,190}", item) for item in store_ids)):
        raise RuntimeError("dashboard authentication unavailable")
    parts = encoded_password.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        raise RuntimeError("dashboard authentication unavailable")
    try:
        iterations = int(parts[1])
        salt = base64.b64decode(parts[2], validate=True)
        expected = base64.b64decode(parts[3], validate=True)
    except (ValueError, TypeError):
        raise RuntimeError("dashboard authentication unavailable") from None
    if iterations < 210000 or iterations > 2000000 or not salt or len(expected) != hashlib.sha256().digest_size:
        raise RuntimeError("dashboard authentication unavailable")
    write_allowlists = _dashboard_admin_write_allowlists(store_ids)
    return secret, username, iterations, salt, expected, store_ids, write_allowlists


def _normalize_dashboard_origin(origin):
    if not isinstance(origin, str) or not origin or len(origin) > 512 or "*" in origin:
        return None
    try:
        parsed = urlparse(origin)
        hostname = parsed.hostname
        parsed.port
    except ValueError:
        return None
    if (parsed.scheme.lower() != "https" or not parsed.netloc or not hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        return None
    return "https://" + parsed.netloc.lower()


def _dashboard_allowed_origins():
    raw = os.environ.get("DASHBOARD_ALLOWED_ORIGINS", "")
    if not raw.strip():
        return set()
    values = [item.strip() for item in raw.split(",")]
    if len(values) > 20 or any(not item for item in values):
        return set()
    origins = [_normalize_dashboard_origin(item) for item in values]
    return set(origins) if all(origins) else set()


def _dashboard_cors_origin(headers):
    origin = headers.get("Origin", "")
    normalized = _normalize_dashboard_origin(origin)
    if normalized and normalized in _dashboard_allowed_origins():
        return normalized
    return None


def _dashboard_login_is_limited(client_ip, now=None):
    current = int(time.time() if now is None else now)
    cutoff = current - DASHBOARD_LOGIN_WINDOW_SECONDS
    with _dashboard_login_lock:
        attempts = [stamp for stamp in _dashboard_login_failures.get(client_ip, []) if stamp > cutoff]
        if attempts:
            _dashboard_login_failures[client_ip] = attempts
        else:
            _dashboard_login_failures.pop(client_ip, None)
        if len(_dashboard_login_failures) > 10000:
            for key in list(_dashboard_login_failures)[:1000]:
                if not _dashboard_login_failures[key]:
                    _dashboard_login_failures.pop(key, None)
            while len(_dashboard_login_failures) > 10000:
                _dashboard_login_failures.pop(next(iter(_dashboard_login_failures)))
        return len(attempts) >= DASHBOARD_LOGIN_MAX_FAILURES


def _dashboard_login_record_failure(client_ip, now=None):
    current = int(time.time() if now is None else now)
    cutoff = current - DASHBOARD_LOGIN_WINDOW_SECONDS
    with _dashboard_login_lock:
        attempts = [stamp for stamp in _dashboard_login_failures.get(client_ip, []) if stamp > cutoff]
        attempts.append(current)
        _dashboard_login_failures[client_ip] = attempts


def _dashboard_login_clear_failures(client_ip):
    with _dashboard_login_lock:
        _dashboard_login_failures.pop(client_ip, None)


def _dashboard_issue_token(secret, store_ids, now=None, write_allowlists=None):
    issued_at = int(time.time() if now is None else now)
    write_allowlists = write_allowlists or {
        "membership_read_store_public_ids": [],
        "membership_write_store_public_ids": [],
        "membership_write_consumer_refs": [],
        "wallet_write_store_public_ids": [],
        "wallet_read_store_public_ids": [],
    }
    scopes = ["coupon_aggregate:read"]
    if write_allowlists["membership_read_store_public_ids"]:
        scopes.append("membership:read")
    if (write_allowlists["membership_write_store_public_ids"]
            or write_allowlists["membership_write_consumer_refs"]):
        scopes.append("membership:write")
    if write_allowlists["wallet_read_store_public_ids"]:
        scopes.append("wallet:read")
    if write_allowlists["wallet_write_store_public_ids"]:
        scopes.append("wallet:write")
    claims = {
        "role": "dashboard_admin",
        "scope": scopes,
        "store_public_ids": store_ids,
        "membership_read_store_public_ids": write_allowlists["membership_read_store_public_ids"],
        "membership_write_store_public_ids": write_allowlists["membership_write_store_public_ids"],
        "membership_write_consumer_refs": write_allowlists["membership_write_consumer_refs"],
        "wallet_read_store_public_ids": write_allowlists["wallet_read_store_public_ids"],
        "wallet_write_store_public_ids": write_allowlists["wallet_write_store_public_ids"],
        "sub": "dashboard-admin",
        "iat": issued_at,
        "exp": issued_at + DASHBOARD_TOKEN_TTL_SECONDS,
        "jti": secrets.token_urlsafe(18),
    }
    encode = lambda value: base64.urlsafe_b64encode(
        json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    signed = encode({"alg": "HS256", "typ": "JWT"}) + "." + encode(claims)
    signature = hmac.new(secret.encode("utf-8"), signed.encode("ascii"), hashlib.sha256).digest()
    token = signed + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    return {
        "accessToken": token,
        "tokenType": "Bearer",
        "expiresIn": DASHBOARD_TOKEN_TTL_SECONDS,
        "storePublicIds": store_ids,
    }


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Pragma", "no-cache")
        if urlparse(self.path).path.startswith("/api/v1/dashboard/"):
            allowed_origin = _dashboard_cors_origin(self.headers)
            if allowed_origin:
                self.send_header("Access-Control-Allow-Origin", allowed_origin)
                self.send_header("Vary", "Origin")
                if getattr(self, "command", "") == "OPTIONS":
                    self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                    self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key")
                    self.send_header("Access-Control-Max-Age", "600")
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status, code, message):
        return self._send(status, {"code": code, "message": message})

    def _register_membership(self, member_type, member_id):
        try:
            claims = _dashboard_bearer_claims(self.headers, "membership:write")
        except RuntimeError:
            return self._send(503, {"error": "auth_unavailable"})
        except PermissionError:
            return self._send(403, {"error": "forbidden"})
        except Exception:
            return self._send(401, {"error": "unauthorized"})

        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,190}", member_id):
            return self._send(400, {"error": "invalid_request"})
        if member_type == "business":
            if len(member_id) > 36:
                return self._send(400, {"error": "invalid_request"})
            allowed_stores = claims.get("membership_write_store_public_ids")
            if (not isinstance(allowed_stores, list)
                    or any(not isinstance(item, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,190}", item)
                           for item in allowed_stores)
                    or not allowed_stores):
                return self._send(403, {"error": "forbidden"})
        else:
            consumer_refs = claims.get("membership_write_consumer_refs")
            if (not isinstance(consumer_refs, list)
                    or any(not isinstance(item, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,190}", item)
                           for item in consumer_refs)
                    or member_id not in consumer_refs):
                return self._send(403, {"error": "forbidden"})

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            if content_length < 1 or content_length > DASHBOARD_MEMBERSHIP_MAX_BODY_BYTES:
                return self._send(400, {"error": "invalid_request"})
            signup_at, promotion_days, expires_at = _parse_membership_payload(self.rfile.read(content_length))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return self._send(400, {"error": "invalid_request"})

        try:
            status, dto = _write_membership(
                member_type, member_id, signup_at, promotion_days, expires_at,
                allowed_stores if member_type == "business" else None,
            )
        except Exception:
            return self._send(503, {"error": "service_unavailable"})
        if status == 404:
            return self._send(404, {"error": "not_found"})
        if status == 403:
            return self._send(403, {"error": "forbidden"})
        return self._send(200, dto)

    def do_POST(self):
        path = urlparse(self.path).path
        business_membership = re.fullmatch(r"/api/v1/dashboard/memberships/business/([^/]+)", path)
        consumer_membership = re.fullmatch(r"/api/v1/dashboard/memberships/consumer/([^/]+)", path)
        if business_membership:
            return self._register_membership("business", business_membership.group(1))
        if consumer_membership:
            return self._register_membership("consumer", consumer_membership.group(1))
        if path != DASHBOARD_LOGIN_PATH:
            return self._send(404, {"ok": False, "error": "not_found"})
        peer = self.client_address[0] if getattr(self, "client_address", None) else ""
        forwarded_proto = self.headers.get("X-Forwarded-Proto", "").split(",", 1)[0].strip().lower()
        if peer not in {"127.0.0.1", "::1"} or forwarded_proto != "https":
            return self._send(403, {"error": "secure_transport_required"})
        if _dashboard_login_is_limited(peer):
            return self._send(429, {"error": "too_many_attempts"})
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            if content_length < 1 or content_length > DASHBOARD_LOGIN_MAX_BODY_BYTES:
                return self._send(400, {"error": "invalid_request"})
            payload = json.loads(self.rfile.read(content_length).decode("utf-8"))
            if (not isinstance(payload, dict) or set(payload) != {"username", "password"}
                    or not isinstance(payload.get("username"), str)
                    or not isinstance(payload.get("password"), str)
                    or not payload["username"].strip() or len(payload["username"]) > 128
                    or not payload["password"] or len(payload["password"]) > 1024):
                return self._send(400, {"error": "invalid_request"})
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return self._send(400, {"error": "invalid_request"})
        try:
            secret, configured_username, iterations, salt, expected, store_ids, write_allowlists = _dashboard_admin_config()
        except RuntimeError:
            return self._send(503, {"error": "auth_unavailable"})
        candidate = hashlib.pbkdf2_hmac(
            "sha256", payload["password"].encode("utf-8"), salt, iterations
        )
        username_ok = hmac.compare_digest(payload["username"].encode("utf-8"), configured_username.encode("utf-8"))
        password_ok = hmac.compare_digest(candidate, expected)
        if not username_ok or not password_ok:
            _dashboard_login_record_failure(peer)
            return self._send(401, {"error": "unauthorized"})
        _dashboard_login_clear_failures(peer)
        return self._send(200, _dashboard_issue_token(secret, store_ids, write_allowlists=write_allowlists))

    def do_OPTIONS(self):
        path = urlparse(self.path).path
        if not path.startswith("/api/v1/dashboard/"):
            return self._send(404, {"ok": False, "error": "not_found"})
        if not _dashboard_cors_origin(self.headers):
            return self._send(403, {"error": "cors_origin_not_allowed"})
        requested_method = self.headers.get("Access-Control-Request-Method", "").upper()
        requested_headers = {
            item.strip().lower()
            for item in self.headers.get("Access-Control-Request-Headers", "").split(",")
            if item.strip()
        }
        if requested_method not in {"GET", "POST"} or requested_headers - {
            "authorization", "content-type", "idempotency-key"
        }:
            return self._send(403, {"error": "cors_request_not_allowed"})
        return self._send(200, {"ok": True})

    def do_GET(self):
        parsed_url = urlparse(self.path)
        path = parsed_url.path
        try:
            if path == "/api/v1/dashboard/runtime-mode":
                return self._send(200, _internal_runtime_mode(self))
            if path in {"/api/v1/dashboard/stores", "/api/v1/dashboard/stores/"}:
                if os.getenv("APP_ENV") not in {"internal", "staging"}:
                    return self._send(404, {"ok": False, "error": "not_found"})
                if "Authorization" in self.headers:
                    try:
                        admin_claims = _dashboard_bearer_claims(self.headers, "coupon_aggregate:read")
                    except RuntimeError:
                        return self._send(503, {"error": "auth_unavailable"})
                    except Exception:
                        return self._send(401, {"error": "unauthorized"})
                try:
                    internal_context = _internal_guest_context(self)
                except RuntimeError:
                    return self._send(503, {"error": "guest_unavailable"})
                store_ids = internal_context["store_public_ids"]
                if "Authorization" in self.headers:
                    token_store_ids = admin_claims.get("store_public_ids")
                    if not isinstance(token_store_ids, list):
                        return self._send(401, {"error": "unauthorized"})
                    store_ids = [item for item in store_ids if item in token_store_ids]
                if not store_ids:
                    return self._send(200, {"stores": []})
                ids_sql = ",".join(_sql_text(item) for item in store_ids)
                rows = query_ro(
                    "SELECT JSON_OBJECT("
                    "'storePublicId', so.store_public_id, 'name', so.store_name, "
                    "'industry', so.industry, 'phone', so.phone, 'status', so.status, "
                    "'roadAddress', so.road_address, 'detailAddress', so.detail_address, "
                    "'postalCode', so.postal_code, 'province', so.province, 'district', so.district, "
                    "'administrativeDistrict', so.administrative_district, "
                    "'administrativeCode', so.administrative_code, 'latitude', so.latitude, "
                    "'longitude', so.longitude, 'locationConfirmed', so.location_confirmed, "
                    "'extraAddress', so.extra_address, 'businessType', so.business_type, "
                    "'businessKind', so.business_kind, 'regionCode', so.region_code, "
                    "'regionCodeSystem', so.region_code_system, "
                    "'categoryCode', so.category_code, 'subcategoryCode', so.subcategory_code) "
                    "FROM store_ownerships AS so JOIN business_accounts AS ba "
                    "ON ba.business_account_id=so.business_account_id "
                    "WHERE so.status='ACTIVE' AND ba.status='ACTIVE' "
                    "AND so.store_public_id IN (" + ids_sql + ") ORDER BY so.store_public_id;"
                )
                return self._send(200, {"stores": [json.loads(row[0]) for row in rows]})
            if path == "/health":
                rows = query_ro("SELECT COUNT(*) FROM region_master WHERE is_active=1;")
                return self._send(200, {"ok": True, "service": "dashboard-v2", "region_active": int(rows[0][0])})
            if path == "/api/public/coupons":
                rows = query_ro(
                    "SELECT JSON_OBJECT('id', c.coupon_public_id, 'title', c.title, 'status', c.status, "
                    "'image_url', NULL, 'video_url', NULL, 'thumbnail_url', NULL, "
                    "'discount_type', c.discount_type, 'discount_value', c.discount_value, "
                    "'expires_at', c.expires_at, 'issued_count', c.issued_count, 'claimed_count', c.claimed_count, "
                    "'categoryCode', c.category_code, 'subcategoryCode', c.subcategory_code, "
                    "'store_name', (SELECT MAX(so.store_name) FROM store_ownerships so "
                    "WHERE so.merchant_ref=c.merchant_ref AND so.status='ACTIVE'), "
                    "'rules', JSON_EXTRACT(c.rules_json, '$')) "
                    "FROM coupons c WHERE c.status = 'published' ORDER BY c.created_at DESC;"
                )
                return self._send(200, {"coupons": [json.loads(r[0]) for r in rows]})
            public_detail = re.fullmatch(r"/api/public/coupons/([^/]+)", path)
            if public_detail:
                rows = query_ro(
                    "SELECT JSON_OBJECT('id', c.coupon_public_id, 'title', c.title, 'status', c.status, "
                    "'image_url', NULL, 'video_url', NULL, 'thumbnail_url', NULL, "
                    "'discount_type', c.discount_type, 'discount_value', c.discount_value, "
                    "'expires_at', c.expires_at, 'issued_count', c.issued_count, 'claimed_count', c.claimed_count, "
                    "'categoryCode', c.category_code, 'subcategoryCode', c.subcategory_code, "
                    "'store_name', (SELECT MAX(so.store_name) FROM store_ownerships so "
                    "WHERE so.merchant_ref=c.merchant_ref AND so.status='ACTIVE'), "
                    "'rules', JSON_EXTRACT(c.rules_json, '$')) FROM coupons c "
                    "WHERE c.status='published' AND c.coupon_public_id=" + _sql_text(public_detail.group(1)) + " LIMIT 1;"
                )
                if not rows: return self._send(404, {"error": "coupon_not_found"})
                return self._send(200, {"coupon": json.loads(rows[0][0])})
            if path == "/api/v1/regions":
                params = parse_qs(parsed_url.query, keep_blank_values=True)
                if any(len(params.get(key, [])) != 1 for key in ("parentCode", "level") if key in params):
                    return self._send(400, {"error": "invalid_request"})
                level = None
                if "level" in params:
                    raw_level = params["level"][0]
                    if not re.fullmatch(r"[1-3]", raw_level):
                        return self._send(400, {"error": "invalid_request"})
                    level = int(raw_level)
                parent_code = params.get("parentCode", [None])[0]
                rows = query_ro(
                    "SELECT region_code, COALESCE(parent_region_code, ''), sido_name, sigungu_name, dong_name, is_active "
                    "FROM region_master WHERE code_system='MOIS_ADMIN_DONG' AND is_active=1 "
                    "AND CHAR_LENGTH(region_code)=10 "
                    "AND BINARY region_code REGEXP BINARY '^[0-9]{10}$' "
                    "ORDER BY region_code;"
                )
                regions = []
                for row in rows:
                    if not re.fullmatch(r"[0-9]{10}", row[0]):
                        continue
                    sido, sigungu, dong = row[2], row[3], row[4]
                    level_value = 3 if dong.strip() else (2 if sigungu.strip() else 1)
                    parent = row[1] or None
                    if parent_code is not None and parent != parent_code:
                        continue
                    if level is not None and level_value != level:
                        continue
                    regions.append({
                        "regionCode": row[0], "parentRegionCode": parent,
                        "codeSystem": "MOIS_ADMIN_DONG", "level": level_value,
                        "sidoName": sido, "sigunguName": sigungu, "dongName": dong,
                        "isActive": str(row[5]) == "1",
                    })
                return self._send(200, {"regions": regions})
            if path == "/api/v1/categories":
                category_rows = query_ro(
                    "SELECT category_code, category_name FROM category_master "
                    "WHERE is_active=1 ORDER BY sort_order, category_code;"
                )
                subcategory_rows = query_ro(
                    "SELECT sm.category_code, sm.subcategory_code, sm.subcategory_name "
                    "FROM subcategory_master sm JOIN category_master cm "
                    "ON cm.category_code=sm.category_code "
                    "WHERE sm.is_active=1 AND cm.is_active=1 "
                    "ORDER BY sm.category_code, sm.sort_order, sm.subcategory_code;"
                )
                grouped = {row[0]: [] for row in category_rows}
                for row in subcategory_rows:
                    if row[0] in grouped:
                        grouped[row[0]].append({
                            "subcategoryCode": row[1], "subcategoryName": row[2],
                        })
                return self._send(200, {"categories": [{
                    "categoryCode": row[0], "categoryName": row[1],
                    "subcategories": grouped[row[0]],
                } for row in category_rows]})
            if path == "/api/regions":
                rows = query_ro(
                    "SELECT region_code, sido_name, sigungu_name, dong_name "
                    "FROM region_master WHERE is_active = 1 ORDER BY region_code;"
                )
                return self._send(200, [
                    {"region_code": r[0], "sido_name": r[1], "sigungu_name": r[2], "dong_name": r[3]}
                    for r in rows
                ])
            match = re.fullmatch(r"/api/v1/dashboard/stores/([^/]+)/coupons", path)
            aggregate = re.fullmatch(r"/api/v1/dashboard/stores/([^/]+)/coupons/aggregate", path)
            wallet_summary = re.fullmatch(r"/api/v1/dashboard/stores/([^/]+)/wallet", path)
            wallet_lots = re.fullmatch(r"/api/v1/dashboard/stores/([^/]+)/wallet/lots", path)
            wallet_ledger = re.fullmatch(r"/api/v1/dashboard/stores/([^/]+)/wallet/ledger", path)
            business_membership = re.fullmatch(r"/api/v1/dashboard/memberships/business/([^/]+)", path)
            if wallet_summary or wallet_lots or wallet_ledger:
                store_public_id = (wallet_summary or wallet_lots or wallet_ledger).group(1)
                status, _scope_store_ids = _dashboard_read_scope(
                    self, store_public_id, "wallet:read", "wallet_read_store_public_ids"
                )
                if status is not None:
                    messages = {401: "UNAUTHORIZED", 403: "FORBIDDEN", 404: "NOT_FOUND",
                                503: "SERVICE_UNAVAILABLE"}
                    return self._error(status, messages[status], "지갑 조회 권한 또는 내부 매장 범위를 확인해 주세요.")
                store_exists = query_ro(
                    "SELECT so.store_public_id FROM store_ownerships AS so "
                    "JOIN business_accounts AS ba ON ba.business_account_id=so.business_account_id "
                    "WHERE so.store_public_id=" + _sql_text(store_public_id) + " "
                    "AND so.status='ACTIVE' AND ba.status='ACTIVE' LIMIT 1;"
                )
                if not store_exists:
                    return self._error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
                if wallet_summary:
                    balance = query_ro(
                        "SELECT COALESCE(SUM(amount_won),0) FROM wallet_deposits "
                        "WHERE store_public_id=" + _sql_text(store_public_id) + ";"
                    )
                    credits = query_ro(
                        "SELECT COALESCE(SUM(remaining_won),0), COUNT(*), MIN(expires_at) "
                        "FROM wallet_credit_lots WHERE store_public_id=" + _sql_text(store_public_id) + " "
                        "AND remaining_won>0 AND expires_at>NOW(6) AND clawback_at IS NULL;"
                    )[0]
                    return self._send(200, {
                        "storePublicId": store_public_id,
                        "availableBalanceWon": int(balance[0][0]),
                        "eventCreditSummary": {"availableWon": int(credits[0]),
                                               "lotCount": int(credits[1]),
                                               "nextExpiryAt": None if credits[2] == "NULL" else credits[2]},
                    })
                if wallet_lots:
                    rows = query_ro(
                        "SELECT lot_uuid, amount_won, remaining_won, expires_at, clawback_at, created_at "
                        "FROM wallet_credit_lots WHERE store_public_id=" + _sql_text(store_public_id) + " "
                        "ORDER BY expires_at, lot_uuid;"
                    )
                    return self._send(200, {"storePublicId": store_public_id, "lots": [{
                        "lotUUID": row[0], "amountWon": int(row[1]), "remainingWon": int(row[2]),
                        "expiresAt": row[3], "clawbackAt": None if row[4] == "NULL" else row[4],
                        "createdAt": row[5],
                    } for row in rows]})
                rows = query_ro(
                    "SELECT entry_public_id, entry_type, amount_won, balance_after_won, coupon_public_id, "
                    "memo, occurred_at, expires_at, clawback_at FROM wallet_deposits "
                    "WHERE store_public_id=" + _sql_text(store_public_id) + " "
                    "ORDER BY occurred_at DESC, entry_public_id DESC;"
                )
                return self._send(200, {"storePublicId": store_public_id, "entries": [{
                    "entryPublicId": row[0], "entryType": row[1], "amountWon": int(row[2]),
                    "balanceAfterWon": int(row[3]), "couponPublicId": None if row[4] == "NULL" else row[4],
                    "memo": None if row[5] == "NULL" else row[5], "occurredAt": row[6],
                    "expiresAt": None if row[7] == "NULL" else row[7],
                    "clawbackAt": None if row[8] == "NULL" else row[8],
                } for row in rows]})
            if business_membership:
                member_id = business_membership.group(1)
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,35}", member_id):
                    return self._send(400, {"error": "invalid_request"})
                if "Authorization" not in self.headers and os.getenv("APP_ENV") in {"internal", "staging"}:
                    try:
                        allowed_stores = _internal_guest_context(self)["store_public_ids"]
                    except RuntimeError:
                        return self._send(503, {"error": "guest_unavailable"})
                else:
                    try:
                        claims = _dashboard_bearer_claims(self.headers, "membership:read")
                    except RuntimeError:
                        return self._send(503, {"error": "auth_unavailable"})
                    except PermissionError:
                        return self._send(403, {"error": "forbidden"})
                    except Exception:
                        return self._send(401, {"error": "unauthorized"})
                    token_stores = claims.get("store_public_ids")
                    allowed_stores = claims.get("membership_read_store_public_ids")
                    if (not isinstance(token_stores, list) or not isinstance(allowed_stores, list)
                            or not allowed_stores or any(item not in token_stores for item in allowed_stores)):
                        return self._send(403, {"error": "forbidden"})
                ids_sql = ",".join(_sql_text(item) for item in allowed_stores)
                rows = query_ro(
                    "SELECT JSON_OBJECT('businessAccountId', ba.business_account_id, "
                    "'signupAt', bm.signup_at, 'promotionDays', bm.promotion_days, "
                    "'promotionExpiresAt', bm.promotion_expires_at, 'updatedAt', bm.updated_at) "
                    "FROM business_accounts AS ba LEFT JOIN business_memberships AS bm "
                    "ON bm.business_account_id=ba.business_account_id "
                    "WHERE ba.business_account_id=" + _sql_text(member_id) + " AND EXISTS ("
                    "SELECT 1 FROM store_ownerships AS so WHERE so.business_account_id=ba.business_account_id "
                    "AND so.status='ACTIVE' AND so.store_public_id IN (" + ids_sql + ")) LIMIT 1;"
                )
                if not rows:
                    return self._send(404, {"error": "not_found"})
                return self._send(200, {"membership": json.loads(rows[0][0])})
            if aggregate:
                internal_store_ids = None
                if "Authorization" not in self.headers and os.getenv("APP_ENV") in {"internal", "staging"}:
                    try:
                        internal_store_ids = _internal_guest_context(self)["store_public_ids"]
                        allowed_stores = set(internal_store_ids)
                    except RuntimeError:
                        return self._send(503, {"error": "guest_unavailable"})
                else:
                    try:
                        allowed_stores = dashboard_actor(self.headers)
                    except RuntimeError:
                        return self._error(503, "SERVICE_UNAVAILABLE", "인증 서비스를 사용할 수 없습니다.")
                    except Exception:
                        return self._error(401, "UNAUTHORIZED", "인증이 필요합니다.")
                store_public_id = aggregate.group(1)
                if store_public_id not in allowed_stores:
                    return self._error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
                owner_rows = query_ro(
                    "SELECT so.store_public_id FROM store_ownerships so "
                    "JOIN business_accounts ba ON ba.business_account_id=so.business_account_id "
                    "WHERE so.store_public_id=" + _sql_text(store_public_id) + " "
                    "AND so.status='ACTIVE' AND ba.status='ACTIVE' LIMIT 1;"
                )
                if not owner_rows:
                    return self._error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
                rows = query_ro(
                    "SELECT JSON_OBJECT('couponPublicId', c.coupon_public_id, 'title', c.title, "
                    "'status', LOWER(c.status), 'claimsCount', CAST(COUNT(cc.id) AS UNSIGNED), "
                    "'redeemedCount', CAST(COALESCE(SUM(CASE WHEN LOWER(cc.status)='redeemed' THEN 1 ELSE 0 END), 0) AS UNSIGNED), "
                    "'aggregatedAt', DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')) "
                    "FROM coupons c LEFT JOIN coupon_claims cc ON cc.coupon_id=c.id "
                    "WHERE c.store_public_id=" + _sql_text(store_public_id) + " "
                    "GROUP BY c.id, c.coupon_public_id, c.title, c.status ORDER BY c.created_at DESC;"
                )
                return self._send(200, {"coupons": [json.loads(row[0]) for row in rows]})
            if not match:
                return self._send(404, {"ok": False, "error": "not_found"})
            try:
                account_id = business_actor(self.headers)
            except RuntimeError:
                return self._error(503, "SERVICE_UNAVAILABLE", "인증 서비스를 사용할 수 없습니다.")
            except Exception:
                return self._error(401, "UNAUTHORIZED", "인증이 필요합니다.")
            store_public_id = match.group(1)
            owner_rows = query_ro(
                "SELECT so.store_public_id FROM store_ownerships AS so "
                "JOIN business_accounts AS ba ON ba.business_account_id = so.business_account_id "
                "WHERE so.business_account_id = " + _sql_text(account_id) + " "
                "AND so.store_public_id = " + _sql_text(store_public_id) + " "
                "AND so.status = 'ACTIVE' AND ba.status = 'ACTIVE' LIMIT 1;"
            )
            if not owner_rows:
                return self._error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
            rows = query_ro(
                "SELECT JSON_OBJECT("
                "'couponPublicId', coupon_public_id, 'storePublicId', " + _sql_text(store_public_id) + ", "
                "'title', title, 'status', status, 'discountType', discount_type, "
                "'discountValue', discount_value, 'expiresAt', expires_at, "
                "'issuedCount', issued_count, 'claimedCount', claimed_count, 'rulesJson', JSON_EXTRACT(rules_json, '$')) "
                # Equality on the nullable store key intentionally excludes legacy NULL-store coupons.
                "FROM coupons WHERE store_public_id = " + _sql_text(store_public_id) + " "
                "ORDER BY created_at DESC;"
            )
            coupons = [json.loads(row[0]) for row in rows]
            return self._send(200, {"coupons": coupons})
        except Exception:
            return self._error(503, "SERVICE_UNAVAILABLE", "대시보드 정보를 불러올 수 없습니다.")

    def log_message(self, *_args):
        pass


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
