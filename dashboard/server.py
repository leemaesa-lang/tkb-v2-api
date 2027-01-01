import base64, hashlib, hmac, json, os, re, subprocess, time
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


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status, code, message):
        return self._send(status, {"code": code, "message": message})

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
