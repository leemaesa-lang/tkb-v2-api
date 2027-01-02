#!/usr/bin/env python3
import base64, hashlib, hmac, ipaddress, json, os, re, time, uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
import mysql.connector

PORT = int(os.getenv("APP_PORT", "5101"))
STAGING_GUEST_PATH = "/api/v1/staging/consumer/guest-session"
STAGING_GUEST_STORE_PUBLIC_ID = "stg-store-0001"
STAGING_GUEST_BUSINESS_ACCOUNT_ID = "stg-biz-0001"
STAGING_GUEST_TTL_SECONDS = 900
STAGING_GUEST_ALLOWED_NETWORK = ipaddress.ip_network("182.209.186.56/32")


def _staging_guest_request_allowed(handler):
    if (os.getenv("APP_ENV") != "staging"
            or os.getenv("DB_NAME") != "tkb_v2_staging"
            or os.getenv("STAGING_GUEST_ENABLED", "").lower() != "true"):
        return False
    peer = getattr(handler, "client_address", ("", 0))[0]
    forwarded_proto = handler.headers.get("X-Forwarded-Proto", "").split(",", 1)[0].strip().lower()
    if peer not in {"127.0.0.1", "::1"} or forwarded_proto != "https":
        return False
    raw_ip = handler.headers.get("X-Real-IP", "").strip()
    if not raw_ip or "," in raw_ip:
        return False
    try:
        client_ip = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    return client_ip in STAGING_GUEST_ALLOWED_NETWORK


def _staging_guest_store_ref(cursor):
    cursor.execute(
        "SELECT so.store_public_id, so.merchant_ref FROM store_ownerships so "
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
    return row["store_public_id"]


def _issue_staging_guest_token(consumer_ref):
    secret = os.environ.get("CONSUMER_JWT_SECRET") or os.environ.get("JWT_SECRET")
    if not secret:
        raise RuntimeError("consumer authentication unavailable")
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    claims = {
        "role": "consumer", "consumer_ref": consumer_ref,
        "staging_guest": True, "store_public_id": STAGING_GUEST_STORE_PUBLIC_ID,
        "iat": now, "exp": now + STAGING_GUEST_TTL_SECONDS,
    }
    encode = lambda value: base64.urlsafe_b64encode(
        json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    signing_input = encode(header) + "." + encode(claims)
    signature = hmac.new(secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
    return signing_input + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")

COUPON_CATEGORY_SUBS = {
    "food": {"한식", "중식", "일식", "양식", "고기", "치킨", "피자", "분식", "주점", "반찬", "기타"},
    "cafe": {"카페", "베이커리", "디저트", "떡집", "아이스크림·빙수", "음료", "기타"},
    "golf": {"스크린골프", "골프연습장", "골프레슨", "골프장 부킹", "기타"},
    "exercise": {"헬스/PT", "필라테스", "요가", "테니스", "수영", "크로스핏·복싱", "개인 레슨", "기타"},
    "beauty": {"미용실", "네일", "피부관리실", "마사지", "속눈썹", "왁싱", "바버샵", "기타"},
    "life": {"세탁소", "빨래방", "옷수선", "청소", "반려동물", "안경", "학원", "세차", "카센터·정비", "인테리어·열쇠", "기타"},
    "hospital": {"피부과", "성형외과", "치과", "안과", "정형외과", "내과", "한의원", "동네 약국", "이비인후과", "산부인과", "소아과", "동물병원", "기타"},
}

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
    if claims.get("staging_guest") is True:
        try:
            issued = int(claims.get("iat", 0))
        except (TypeError, ValueError):
            raise ValueError("unauthorized") from None
        expires = int(claims.get("exp", 0))
        if (claims.get("store_public_id") != STAGING_GUEST_STORE_PUBLIC_ID
                or expires - issued > STAGING_GUEST_TTL_SECONDS
                or issued <= 0 or issued > int(time.time()) + 60
                or not _staging_guest_request_allowed(self)):
            raise ValueError("unauthorized")
        self._staging_guest_store_public_id = STAGING_GUEST_STORE_PUBLIC_ID
    return ref

def public_coupon_dto(row):
    rules = row.get("rules_json")
    if isinstance(rules, str):
        try: rules = json.loads(rules)
        except (TypeError, ValueError): rules = None
    region_codes = row.get("target_region_codes")
    if isinstance(region_codes, str):
        region_codes = json.loads(region_codes)
    if region_codes is not None:
        if (not isinstance(region_codes, list) or len(region_codes) > 4000
                or any(not isinstance(code, str) or not re.fullmatch(r"[0-9]{10}", code) for code in region_codes)
                or len(set(region_codes)) != len(region_codes)):
            raise ValueError("invalid target region codes")
    category_id = sub_category = None
    if isinstance(rules, dict):
        candidate_category = rules.get("categoryId")
        candidate_sub = rules.get("subCategory")
        if candidate_category in COUPON_CATEGORY_SUBS and candidate_sub in COUPON_CATEGORY_SUBS[candidate_category]:
            category_id, sub_category = candidate_category, candidate_sub
    return {
        "id": str(row["coupon_public_id"]), "title": row["title"],
        "status": row["status"], "image_url": None, "video_url": None,
        "thumbnail_url": None, "discount_type": row.get("discount_type"),
        "discount_value": row.get("discount_value"), "expires_at": row.get("expires_at"),
        "issued_count": row.get("issued_count"), "claimed_count": row.get("claimed_count"),
        "store_name": row.get("store_name"), "rules": rules,
        "region_codes": region_codes,
        "address": row.get("address"), "category_id": category_id, "sub_category": sub_category,
    }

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
        parsed_url = urlparse(self.path)
        path = parsed_url.path
        detail = re.fullmatch(r"/api/public/coupons/([^/]+)", path)
        if path == "/api/public/coupons" or detail:
            region_codes = None
            if not detail:
                query = parse_qs(parsed_url.query, keep_blank_values=True)
                raw_region_codes = query.get("region_codes")
                if raw_region_codes is not None:
                    if len(raw_region_codes) != 1:
                        return self.send_json(400, {"error": "invalid_region_filter"})
                    region_codes = raw_region_codes[0].split(",")
                    if (not region_codes or len(region_codes) > 4000
                            or any(not re.fullmatch(r"[0-9]{10}", code) for code in region_codes)
                            or len(set(region_codes)) != len(region_codes)):
                        return self.send_json(400, {"error": "invalid_region_filter"})
            conn = db()
            try:
                cur = conn.cursor(dictionary=True)
                projection = (
                    "SELECT c.coupon_public_id, c.title, c.status, c.discount_type, c.discount_value, "
                    "c.expires_at, c.issued_count, c.claimed_count, c.rules_json, c.target_region_codes, "
                    "so.store_name AS store_name, "
                    "NULLIF(TRIM(CONCAT_WS(' ', NULLIF(TRIM(so.road_address), ''), "
                    "NULLIF(TRIM(so.detail_address), ''))), '') AS address "
                    "FROM coupons c LEFT JOIN store_ownerships so "
                    "ON so.store_public_id=c.store_public_id AND so.status='ACTIVE' "
                    "WHERE c.status='published'"
                )
                if detail:
                    cur.execute(projection + " AND c.coupon_public_id=%s LIMIT 1", (detail.group(1),))
                    row = cur.fetchone()
                    cur.close(); conn.commit()
                    if not row: return self.send_json(404, {"error": "coupon_not_found"})
                    return self.send_json(200, {"coupon": public_coupon_dto(row)})
                if region_codes is None:
                    cur.execute(projection + " ORDER BY c.created_at DESC")
                else:
                    region_predicate = " OR ".join(
                        "JSON_CONTAINS(c.target_region_codes, JSON_QUOTE(%s), '$')"
                        for _ in region_codes
                    )
                    cur.execute(
                        projection + " AND (" + region_predicate + ") ORDER BY c.created_at DESC",
                        tuple(region_codes),
                    )
                rows = cur.fetchall(); cur.close(); conn.commit()
                return self.send_json(200, {"coupons": [public_coupon_dto(row) for row in rows]})
            except Exception:
                conn.rollback(); self.send_json(500, {"error": "internal_error"})
            finally: conn.close()
        try: consumer_ref = actor(self)
        except Exception: return self.send_json(401, {"error": "unauthorized"})
        if path == "/api/v1/membership":
            conn = None; cur = None
            try:
                conn = db()
                cur = conn.cursor(dictionary=True)
                cur.execute(
                    "SELECT signup_at, promotion_days, promotion_expires_at "
                    "FROM consumer_memberships WHERE consumer_ref=%s LIMIT 1",
                    (consumer_ref,),
                )
                row = cur.fetchone()
                conn.commit()
                def iso(value):
                    return value.isoformat() if hasattr(value, "isoformat") else value
                return self.send_json(200, {
                    "signup_at": iso(row["signup_at"]) if row and row.get("signup_at") is not None else None,
                    "promotion_days": int(row["promotion_days"]) if row and row.get("promotion_days") is not None else None,
                    "promotion_expires_at": iso(row["promotion_expires_at"]) if row and row.get("promotion_expires_at") is not None else None,
                })
            except mysql.connector.Error:
                if conn:
                    try: conn.rollback()
                    except Exception: pass
                return self.send_json(503, {"error": "service_unavailable"})
            except Exception:
                if conn:
                    try: conn.rollback()
                    except Exception: pass
                return self.send_json(500, {"error": "internal_error"})
            finally:
                if cur:
                    try: cur.close()
                    except Exception: pass
                if conn:
                    try: conn.close()
                    except Exception: pass
        if path != "/api/v1/coupons":
            return self.send_json(404, {"error": "not_found"})
        conn = db()
        try:
            cur = conn.cursor(dictionary=True)
            guest_store_id = getattr(self, "_staging_guest_store_public_id", None)
            if guest_store_id:
                cur.execute(
                    "SELECT id, coupon_public_id, title, status, created_at FROM coupons "
                    "WHERE status='published' AND store_public_id=%s ORDER BY created_at DESC",
                    (guest_store_id,),
                )
            else:
                cur.execute("SELECT id, coupon_public_id, title, status, created_at FROM coupons WHERE status='published' ORDER BY created_at DESC")
            rows = cur.fetchall(); cur.close(); conn.commit()
            coupons = [{
                "id": row["id"], "publicId": str(row["coupon_public_id"]),
                "title": row["title"], "status": row["status"],
                "created_at": row["created_at"],
            } for row in rows]
            self.send_json(200, {"coupons": coupons})
        except Exception:
            conn.rollback(); self.send_json(500, {"error": "internal_error"})
        finally: conn.close()

    def do_POST(self):
        path = urlparse(self.path).path
        if path == STAGING_GUEST_PATH:
            if not _staging_guest_request_allowed(self):
                return self.send_json(403, {"error": "guest_unavailable"})
            if self.headers.get("Content-Length", "0") not in {"", "0"}:
                return self.send_json(400, {"error": "invalid_request"})
            conn = None
            try:
                secret = os.environ.get("CONSUMER_JWT_SECRET") or os.environ.get("JWT_SECRET")
                if not secret:
                    return self.send_json(503, {"error": "auth_unavailable"})
                conn = db()
                cur = conn.cursor(dictionary=True)
                store_public_id = _staging_guest_store_ref(cur)
                cur.close()
                if not store_public_id:
                    conn.rollback()
                    return self.send_json(503, {"error": "guest_unavailable"})
                consumer_ref = "stg-guest-" + str(uuid.uuid4())
                token = _issue_staging_guest_token(consumer_ref)
                conn.commit()
                return self.send_json(200, {
                    "access_token": token, "token_type": "Bearer",
                    "expires_in": STAGING_GUEST_TTL_SECONDS,
                    "store_public_id": store_public_id,
                })
            except Exception:
                if conn:
                    conn.rollback()
                return self.send_json(503, {"error": "guest_unavailable"})
            finally:
                if conn:
                    conn.close()
        if path == "/api/v1/auth/login":
            peer = getattr(self, "client_address", ("", 0))[0]
            forwarded_proto = self.headers.get("X-Forwarded-Proto", "").split(",", 1)[0].strip().lower()
            if peer not in {"127.0.0.1", "::1"} or forwarded_proto != "https":
                return self.send_json(403, {"error": "secure_transport_required"})
            return self.login()
        try: consumer_ref = actor(self)
        except Exception: return self.send_json(401, {"error": "unauthorized"})
        path = urlparse(self.path).path
        m = re.fullmatch(r"/api/v1/coupons/([^/]+)/claims", path)
        cancel = re.fullmatch(
            r"/api/v1/claims/(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/cancel",
            path,
        )
        if not m and not cancel:
            return self.send_json(404, {"error": "not_found"})
        conn = db()
        try:
            cur = conn.cursor(dictionary=True)
            if m:
                coupon_public_id = m.group(1)
                idempotency_key = self.headers.get("Idempotency-Key", "")
                if not isinstance(idempotency_key, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", idempotency_key):
                    conn.rollback(); return self.send_json(400, {"error": "idempotency_key_required"})
                guest_store_id = getattr(self, "_staging_guest_store_public_id", None)
                if guest_store_id:
                    cur.execute(
                        "SELECT id, coupon_public_id FROM coupons "
                        "WHERE coupon_public_id=%s AND status='published' AND store_public_id=%s FOR UPDATE",
                        (coupon_public_id, guest_store_id),
                    )
                else:
                    cur.execute(
                        "SELECT id, coupon_public_id FROM coupons "
                        "WHERE coupon_public_id=%s AND status='published' FOR UPDATE",
                        (coupon_public_id,),
                    )
                coupon = cur.fetchone()
                if not coupon:
                    conn.rollback(); return self.send_json(404, {"error": "coupon_not_found"})
                consumer_hash = hashlib.sha256(consumer_ref.encode("utf-8")).digest()
                cur.execute(
                    "SELECT ci.coupon_id, ci.claim_id, cc.claim_public_id "
                    "FROM coupon_claim_idempotency ci JOIN coupon_claims cc "
                    "ON cc.coupon_id=ci.coupon_id AND cc.id=ci.claim_id "
                    "WHERE ci.consumer_hash=%s AND ci.idempotency_key=%s FOR UPDATE",
                    (consumer_hash, idempotency_key),
                )
                prior = cur.fetchone()
                if prior:
                    if int(prior["coupon_id"]) != int(coupon["id"]):
                        conn.rollback(); return self.send_json(409, {"error": "idempotency_conflict"})
                    conn.commit()
                    return self.send_json(201, {
                        "id": str(prior["claim_id"]), "claim_public_id": str(prior["claim_public_id"]),
                        "coupon_id": coupon_public_id, "status": "claimed"
                    })
                cur.execute(
                    "SELECT id FROM coupon_claims WHERE coupon_id=%s AND consumer_ref=%s "
                    "AND status='claimed' FOR UPDATE",
                    (coupon["id"], consumer_ref),
                )
                if cur.fetchone():
                    conn.rollback(); return self.send_json(409, {"error": "already_claimed"})
                claim_public_id = str(uuid.uuid4())
                cur.execute(
                    "INSERT INTO coupon_claims (claim_public_id, coupon_id, consumer_ref, status, claimed_at) "
                    "VALUES (%s,%s,%s,'claimed',NOW(6))",
                    (claim_public_id, coupon["id"], consumer_ref),
                )
                claim_id = cur.lastrowid
                if not claim_id:
                    cur.execute("SELECT LAST_INSERT_ID() AS claim_id")
                    claim_id = cur.fetchone()["claim_id"]
                cur.execute(
                    "UPDATE coupons SET claimed_count=claimed_count+1 WHERE id=%s",
                    (coupon["id"],),
                )
                try:
                    cur.execute(
                        "INSERT INTO coupon_claim_idempotency "
                        "(consumer_hash, idempotency_key, coupon_id, claim_id) VALUES (%s,%s,%s,%s)",
                        (consumer_hash, idempotency_key, coupon["id"], claim_id),
                    )
                except Exception as exc:
                    if getattr(exc, "errno", None) != 1062:
                        raise
                    conn.rollback()
                    cur.execute(
                        "SELECT ci.coupon_id, ci.claim_id, cc.claim_public_id "
                        "FROM coupon_claim_idempotency ci JOIN coupon_claims cc "
                        "ON cc.coupon_id=ci.coupon_id AND cc.id=ci.claim_id "
                        "WHERE ci.consumer_hash=%s AND ci.idempotency_key=%s FOR UPDATE",
                        (consumer_hash, idempotency_key),
                    )
                    raced = cur.fetchone()
                    if not raced:
                        raise
                    if int(raced["coupon_id"]) != int(coupon["id"]):
                        conn.rollback()
                        return self.send_json(409, {"error": "idempotency_conflict"})
                    conn.commit()
                    return self.send_json(201, {
                        "id": str(raced["claim_id"]),
                        "claim_public_id": str(raced["claim_public_id"]),
                        "coupon_id": coupon_public_id, "status": "claimed",
                    })
                conn.commit()
                return self.send_json(201, {
                    "id": str(claim_id), "claim_public_id": claim_public_id,
                    "coupon_id": coupon_public_id, "status": "claimed"
                })
            if cancel:
                claim_identifier = cancel.group(1)
                guest_store_id = getattr(self, "_staging_guest_store_public_id", None)
                id_column, id_value = (
                    ("cc.id", claim_identifier)
                    if re.fullmatch(r"\d+", claim_identifier)
                    else ("cc.claim_public_id", claim_identifier.lower())
                )
                if guest_store_id:
                    cur.execute(
                        "SELECT cc.id, cc.coupon_id FROM coupon_claims cc "
                        "JOIN coupons c ON c.id=cc.coupon_id "
                        f"WHERE {id_column}=%s AND cc.consumer_ref=%s AND cc.status='claimed' "
                        "AND c.store_public_id=%s FOR UPDATE",
                        (id_value, consumer_ref, guest_store_id),
                    )
                elif re.fullmatch(r"\d+", claim_identifier):
                    cur.execute(
                        "SELECT id, coupon_id FROM coupon_claims WHERE id=%s AND consumer_ref=%s "
                        "AND status='claimed' FOR UPDATE",
                        (claim_identifier, consumer_ref),
                    )
                else:
                    cur.execute(
                        "SELECT id, coupon_id FROM coupon_claims WHERE claim_public_id=%s AND consumer_ref=%s "
                        "AND status='claimed' FOR UPDATE",
                        (claim_identifier.lower(), consumer_ref),
                    )
                claim = cur.fetchone()
                if not claim:
                    conn.rollback(); return self.send_json(409, {"updated": False})
                cur.execute(
                    "UPDATE coupon_claims SET status='cancelled' "
                    "WHERE id=%s AND consumer_ref=%s AND status='claimed'",
                    (claim["id"], consumer_ref),
                )
                if cur.rowcount != 1:
                    conn.rollback(); return self.send_json(409, {"updated": False})
                cur.execute(
                    "UPDATE coupons SET claimed_count=GREATEST(claimed_count-1,0) WHERE id=%s",
                    (claim["coupon_id"],),
                )
                conn.commit()
                return self.send_json(200, {"updated": True})
            conn.rollback(); self.send_json(404, {"error": "not_found"})
        except Exception:
            conn.rollback(); self.send_json(500, {"error": "internal_error"})
        finally: conn.close()

HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
