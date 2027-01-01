import base64, hashlib, hmac, json, os, re, secrets, subprocess, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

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
_dashboard_login_failures = {}
_dashboard_login_lock = threading.Lock()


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


def dashboard_actor(headers):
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
    signed = (parts[0] + "." + parts[1]).encode("ascii")
    signature = decode(parts[2])
    expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).digest()
    header, claims = json.loads(decode(parts[0])), json.loads(decode(parts[1]))
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("unauthorized")
    if header.get("alg") != "HS256" or not hmac.compare_digest(signature, expected):
        raise ValueError("unauthorized")
    if claims.get("role") != "dashboard_admin" or int(claims.get("exp", 0)) <= int(time.time()):
        raise ValueError("unauthorized")
    scopes = claims.get("scope", [])
    if isinstance(scopes, str): scopes = scopes.split()
    stores = claims.get("store_public_ids")
    if not isinstance(scopes, list) or "coupon_aggregate:read" not in scopes:
        raise ValueError("unauthorized")
    if not isinstance(stores, list) or any(not isinstance(item, str) or not item for item in stores):
        raise ValueError("unauthorized")
    return set(stores)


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
    return secret, username, iterations, salt, expected, store_ids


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


def _dashboard_issue_token(secret, store_ids, now=None):
    issued_at = int(time.time() if now is None else now)
    claims = {
        "role": "dashboard_admin",
        "scope": ["coupon_aggregate:read"],
        "store_public_ids": store_ids,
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
                    self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
                    self.send_header("Access-Control-Max-Age", "600")
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status, code, message):
        return self._send(status, {"code": code, "message": message})

    def do_POST(self):
        path = urlparse(self.path).path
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
            secret, configured_username, iterations, salt, expected, store_ids = _dashboard_admin_config()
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
        return self._send(200, _dashboard_issue_token(secret, store_ids))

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
        if requested_method not in {"GET", "POST"} or requested_headers - {"authorization", "content-type"}:
            return self._send(403, {"error": "cors_request_not_allowed"})
        return self._send(200, {"ok": True})

    def do_GET(self):
        path = urlparse(self.path).path
        try:
            if path == "/health":
                rows = query_ro("SELECT COUNT(*) FROM region_master WHERE is_active=1;")
                return self._send(200, {"ok": True, "service": "dashboard-v2", "region_active": int(rows[0][0])})
            if path == "/api/public/coupons":
                rows = query_ro(
                    "SELECT JSON_OBJECT('id', c.coupon_public_id, 'title', c.title, 'status', c.status, "
                    "'image_url', NULL, 'video_url', NULL, 'thumbnail_url', NULL, "
                    "'discount_type', c.discount_type, 'discount_value', c.discount_value, "
                    "'expires_at', c.expires_at, 'issued_count', c.issued_count, 'claimed_count', c.claimed_count, "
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
                    "'store_name', (SELECT MAX(so.store_name) FROM store_ownerships so "
                    "WHERE so.merchant_ref=c.merchant_ref AND so.status='ACTIVE'), "
                    "'rules', JSON_EXTRACT(c.rules_json, '$')) FROM coupons c "
                    "WHERE c.status='published' AND c.coupon_public_id=" + _sql_text(public_detail.group(1)) + " LIMIT 1;"
                )
                if not rows: return self._send(404, {"error": "coupon_not_found"})
                return self._send(200, {"coupon": json.loads(rows[0][0])})
            if path == "/api/regions":
                rows = query_ro(
                    "SELECT region_code, sido_name, sigungu_name, dong_name "
                    "FROM region_master WHERE is_active = 1 ORDER BY region_code LIMIT 200;"
                )
                return self._send(200, [
                    {"region_code": r[0], "sido_name": r[1], "sigungu_name": r[2], "dong_name": r[3]}
                    for r in rows
                ])
            match = re.fullmatch(r"/api/v1/dashboard/stores/([^/]+)/coupons", path)
            aggregate = re.fullmatch(r"/api/v1/dashboard/stores/([^/]+)/coupons/aggregate", path)
            if aggregate:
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
                    "SELECT so.merchant_ref FROM store_ownerships so "
                    "JOIN business_accounts ba ON ba.business_account_id=so.business_account_id "
                    "WHERE so.store_public_id=" + _sql_text(store_public_id) + " "
                    "AND so.status='ACTIVE' AND ba.status='ACTIVE' LIMIT 1;"
                )
                if not owner_rows:
                    return self._error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
                merchant_ref = owner_rows[0][0]
                rows = query_ro(
                    "SELECT JSON_OBJECT('couponPublicId', c.coupon_public_id, 'title', c.title, "
                    "'status', LOWER(c.status), 'claimsCount', CAST(COUNT(cc.id) AS UNSIGNED), "
                    "'redeemedCount', CAST(COALESCE(SUM(CASE WHEN LOWER(cc.status)='redeemed' THEN 1 ELSE 0 END), 0) AS UNSIGNED), "
                    "'aggregatedAt', DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')) "
                    "FROM coupons c LEFT JOIN coupon_claims cc ON cc.coupon_id=c.id "
                    "WHERE c.merchant_ref=" + _sql_text(merchant_ref) + " "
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
                "SELECT so.merchant_ref FROM store_ownerships AS so "
                "JOIN business_accounts AS ba ON ba.business_account_id = so.business_account_id "
                "WHERE so.business_account_id = " + _sql_text(account_id) + " "
                "AND so.store_public_id = " + _sql_text(store_public_id) + " "
                "AND so.status = 'ACTIVE' AND ba.status = 'ACTIVE' LIMIT 1;"
            )
            if not owner_rows:
                return self._error(404, "NOT_FOUND", "매장을 찾을 수 없습니다.")
            merchant_ref = owner_rows[0][0]
            rows = query_ro(
                "SELECT JSON_OBJECT("
                "'couponPublicId', coupon_public_id, 'storePublicId', " + _sql_text(store_public_id) + ", "
                "'title', title, 'status', status, 'discountType', discount_type, "
                "'discountValue', discount_value, 'expiresAt', expires_at, "
                "'issuedCount', issued_count, 'claimedCount', claimed_count, 'rulesJson', JSON_EXTRACT(rules_json, '$')) "
                "FROM coupons WHERE merchant_ref = " + _sql_text(merchant_ref) + " "
                "ORDER BY created_at DESC;"
            )
            coupons = [json.loads(row[0]) for row in rows]
            return self._send(200, {"coupons": coupons})
        except Exception:
            return self._error(503, "SERVICE_UNAVAILABLE", "대시보드 정보를 불러올 수 없습니다.")

    def log_message(self, *_args):
        pass


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
