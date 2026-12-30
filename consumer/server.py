#!/usr/bin/env python3
import base64, hashlib, hmac, json, os, re, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse
import mysql.connector

PORT = 5101

def db():
    return mysql.connector.connect(
        host=os.environ["DB_HOST"], port=int(os.getenv("DB_PORT", "3306")),
        user=os.environ["DB_USER"], password=os.environ["DB_PASSWORD"],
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
        try: consumer_ref = actor(self)
        except Exception: return self.send_json(401, {"error": "unauthorized"})
        path = urlparse(self.path).path
        m = re.fullmatch(r"/api/v1/coupons/([^/]+)/claims", path)
        cancel = re.fullmatch(r"/api/v1/claims/(\\d+)/cancel", path)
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
