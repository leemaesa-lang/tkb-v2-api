import base64, hashlib, hmac, json, os, re, subprocess, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ENV = {}
with open("/opt/tkb-v2/dashboard/.env", encoding="utf-8") as f:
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
                    "SELECT id, title, status, created_at FROM coupons "
                    "WHERE status = 'published' ORDER BY created_at DESC;"
                )
                return self._send(200, {"coupons": [
                    {"id": int(r[0]), "title": r[1], "status": r[2], "created_at": r[3]}
                    for r in rows
                ]})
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
