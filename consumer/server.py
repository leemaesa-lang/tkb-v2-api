#!/usr/bin/env python3
import base64, hashlib, hmac, json, os, re, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse
import mysql.connector

PORT = 5101

def db():
    return mysql.connector.connect(
        host=os.environ["DB_HOST"], port=int(os.getenv("DB_PORT", "3306")),
        user=os.environ["DB_USER"], password=os.environ["DB_PASS"],
        database=os.environ["DB_NAME"], autocommit=False
    )

def actor(self):
    raw = self.headers.get("Authorization", "")
    if not raw.startswith("Bearer "): raise ValueError("unauthorized")
    parts = raw[7:].split(".")
    if len(parts) != 3: raise ValueError("unauthorized")
    msg = (parts[0] + "." + parts[1]).encode()
    sig = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
    secret = os.environ.get("CONSUMER_JWT_SECRET") or os.environ.get("JWT_SECRET")
    if not secret: raise ValueError("unauthorized")
    expected = hmac.new(secret.encode(), msg, hashlib.sha256).digest()
    head = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
    claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    if head.get("alg") != "HS256" or not hmac.compare_digest(sig, expected):
        raise ValueError("unauthorized")
    if claims.get("role") != "consumer" or int(claims.get("exp", 0)) <= time.time():
        raise ValueError("unauthorized")
    ref = str(claims.get("consumer_ref", ""))
    if not ref: raise ValueError("unauthorized")
    return ref

class Handler(BaseHTTPRequestHandler):
    def send_json(self, code, data):
        body = json.dumps(data, ensure_ascii=False, default=str).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def body(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n < 1 or n > 65536: raise ValueError("invalid body")
        return json.loads(self.rfile.read(n))

    def login(self):
        try: data = self.body()
        except Exception: return self.send_json(400, {"error": "invalid_request"})
        if not isinstance(data, dict) or set(data) != {"login_id", "password"} or not isinstance(data.get("login_id"), str) or not isinstance(data.get("password"), str):
            return self.send_json(400, {"error": "invalid_request"})
        if not data["login_id"].strip() or len(data["login_id"]) > 128 or not data["password"] or len(data["password"]) > 1024:
            return self.send_json(400, {"error": "invalid_request"})

        raw_users = os.environ.get("CONSUMER_AUTH_USERS_JSON")
        secret = os.environ.get("CONSUMER_JWT_SECRET") or os.environ.get("JWT_SECRET")
        try:
            if not raw_users or not secret or len(secret.encode("utf-8")) < 32: raise ValueError("missing auth configuration")
            users = json.loads(raw_users)
            if not isinstance(users, dict): raise ValueError("invalid auth registry")
            parsed = {}
            for login_id, entry in users.items():
                if not isinstance(login_id, str) or not login_id or not isinstance(entry, dict):
                    raise ValueError("invalid auth registry entry")
                ref, encoded_hash = entry.get("consumer_ref"), entry.get("password_hash")
                if not isinstance(ref, str) or not ref or not isinstance(encoded_hash, str):
                    raise ValueError("invalid auth registry entry")
                fields = encoded_hash.split("$")
                if len(fields) != 4 or fields[0] != "pbkdf2_sha256":
                    raise ValueError("invalid password hash")
                iterations = int(fields[1])
                salt = base64.b64decode(fields[2], validate=True)
                digest = base64.b64decode(fields[3], validate=True)
                if iterations < 210000 or iterations > 2000000 or not salt or len(digest) != hashlib.sha256().digest_size:
                    raise ValueError("invalid password hash")
                parsed[login_id] = (ref, iterations, salt, digest)
        except Exception:
            return self.send_json(503, {"error": "auth_unavailable"})

        account = parsed.get(data["login_id"])
        if account is None:
            return self.send_json(401, {"error": "unauthorized"})
        ref, iterations, salt, expected = account
        actual = hashlib.pbkdf2_hmac("sha256", data["password"].encode("utf-8"), salt, iterations)
        if not hmac.compare_digest(actual, expected):
            return self.send_json(401, {"error": "unauthorized"})

        now = int(time.time())
        claims = {"role": "consumer", "consumer_ref": ref, "iat": now, "exp": now + 900, "jti": base64.urlsafe_b64encode(os.urandom(16)).rstrip(b"=").decode("ascii")}
        header = {"alg": "HS256", "typ": "JWT"}
        encode = lambda value: base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()).rstrip(b"=").decode("ascii")
        signing_input = encode(header) + "." + encode(claims)
        signature = hmac.new(secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
        token = signing_input + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
        return self.send_json(200, {"access_token": token, "token_type": "Bearer", "expires_in": 900})

    def do_GET(self):
        if self.path == "/health": return self.send_json(200, {"ok": True})
        try: actor(self)
        except Exception: return self.send_json(401, {"error": "unauthorized"})
        if urlparse(self.path).path != "/api/v1/coupons":
            return self.send_json(404, {"error": "not_found"})
        conn = db()
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT id, title, status, created_at FROM coupons WHERE status='published' ORDER BY created_at DESC")
            rows = cur.fetchall(); cur.close(); conn.commit()
            self.send_json(200, {"coupons": rows})
        except Exception:
            conn.rollback(); self.send_json(500, {"error": "internal_error"})
        finally: conn.close()

    def do_POST(self):
        if urlparse(self.path).path == "/api/v1/auth/login":
            peer = getattr(self, "client_address", ("", 0))[0]
            forwarded_proto = self.headers.get("X-Forwarded-Proto", "").split(",", 1)[0].strip().lower()
            if peer not in {"127.0.0.1", "::1"} or forwarded_proto != "https":
                return self.send_json(403, {"error": "secure_transport_required"})
            return self.login()
        try: consumer_ref = actor(self)
        except Exception: return self.send_json(401, {"error": "unauthorized"})
        path = urlparse(self.path).path
        m = re.fullmatch(r"/api/v1/coupons/([^/]+)/claims", path)
        cancel = re.fullmatch(r"/api/v1/claims/(\d+)/cancel", path)
        if not m and not cancel:
            return self.send_json(404, {"error": "not_found"})
        conn = db()
        try:
            cur = conn.cursor(dictionary=True)
            if m:
                coupon_id = m.group(1)
                cur.execute("SELECT id FROM coupons WHERE id=%s AND status='published' FOR UPDATE", (coupon_id,))
                if not cur.fetchone():
                    conn.rollback(); return self.send_json(404, {"error": "coupon_not_found"})
                cur.execute("SELECT id FROM coupon_claims WHERE coupon_id=%s AND consumer_ref=%s AND status='claimed' FOR UPDATE", (coupon_id, consumer_ref))
                if cur.fetchone():
                    conn.rollback(); return self.send_json(409, {"error": "already_claimed"})
                cur.execute("INSERT INTO coupon_claims (coupon_id, consumer_ref, status, claimed_at) VALUES (%s,%s,'claimed',NOW())", (coupon_id, consumer_ref))
                cur.execute("SELECT LAST_INSERT_ID()")
                claim_id = cur.fetchone()["LAST_INSERT_ID()"]
                conn.commit(); return self.send_json(201, {"id": claim_id, "coupon_id": coupon_id, "status": "claimed"})
            if cancel:
                cur.execute("UPDATE coupon_claims SET status='cancelled' WHERE id=%s AND consumer_ref=%s AND status='claimed'", (cancel.group(1), consumer_ref))
                cur.execute("SELECT ROW_COUNT()")
                changed = cur.fetchone()["ROW_COUNT()"]
                conn.commit()
                return self.send_json(200 if changed else 409, {"updated": bool(changed)})
            conn.rollback(); self.send_json(404, {"error": "not_found"})
        except Exception:
            conn.rollback(); self.send_json(500, {"error": "internal_error"})
        finally: conn.close()

HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
