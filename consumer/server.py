#!/usr/bin/env python3
import base64, hashlib, hmac, ipaddress, json, os, re, time, uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse
import urllib.request
import mysql.connector

PORT = int(os.getenv("APP_PORT", "5101"))
STAGING_GUEST_PATH = "/api/v1/staging/consumer/guest-session"
STAGING_GUEST_STORE_PUBLIC_ID = "stg-store-0001"
STAGING_GUEST_BUSINESS_ACCOUNT_ID = "stg-biz-0001"
STAGING_GUEST_TTL_SECONDS = 900

PROFILE_MAX_BODY_BYTES = 8192
PROFILE_PHOTO_MAX_BYTES = 5 * 1024 * 1024
PROFILE_PHOTO_TYPES = {"image/jpeg", "image/png", "image/webp"}


class InternalGuestUnavailable(RuntimeError):
    pass


def _internal_guest_context(handler, role):
    """Resolve an internal-only server-owned identity; missing config fails closed."""
    try:
        if os.getenv("APP_ENV") != "internal" or os.getenv("INTERNAL_GUEST_ENABLED", "").lower() != "true":
            raise ValueError
        database = os.getenv("DB_NAME", "")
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
        context = {"store_public_ids": stores}
        if role == "consumer":
            ref = os.getenv("INTERNAL_GUEST_CONSUMER_REF", "").strip()
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,190}", ref):
                raise ValueError
            context["consumer_ref"] = ref
        else:
            raise ValueError
        return context
    except (ValueError, TypeError, KeyError):
        raise InternalGuestUnavailable("internal guest unavailable") from None


def _request_actor(handler):
    # Only a genuinely absent Authorization header can select internal context.
    if "Authorization" not in handler.headers and os.getenv("APP_ENV") in {"staging", "internal"}:
        if os.getenv("DB_NAME") != "tkb_v2_staging":
            raise InternalGuestUnavailable("test database mismatch")
        handler._staging_guest_store_public_id = STAGING_GUEST_STORE_PUBLIC_ID
        return "stg-consumer-0001"
    return actor(handler)


def _staging_guest_request_allowed(handler):
    # Staging mode and database are server-owned authorization boundaries; client IP
    # and proxy headers are intentionally not part of the staging access policy.
    return os.getenv("APP_ENV") in {"staging", "internal"} and os.getenv("DB_NAME") == "tkb_v2_staging"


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
        category_id = candidate_category if isinstance(candidate_category, str) else None
        sub_category = candidate_sub if isinstance(candidate_sub, str) else None
    return {
        "id": str(row["coupon_public_id"]), "title": row["title"],
        "status": row["status"], "image_url": None, "video_url": None,
        "thumbnail_url": None, "discount_type": row.get("discount_type"),
        "discount_value": row.get("discount_value"), "expires_at": row.get("expires_at"),
        "issued_count": row.get("issued_count"), "claimed_count": row.get("claimed_count"),
        "store_name": row.get("store_name"), "rules": rules,
        "region_codes": region_codes,
        "address": row.get("address"), "category_id": category_id, "sub_category": sub_category,
        "categoryCode": row.get("category_code"),
        "subcategoryCode": row.get("subcategory_code"),
        "targetRegionCodes": region_codes if row.get("target_region_code_system") == "MOIS_ADMIN_DONG" else None,
        "targetRegionCodeSystem": row.get("target_region_code_system"),
    }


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


def _region_code_mappings(cursor, source_system):
    cursor.execute(
        "SELECT mapping.source_code, mapping.region_code, mapping.valid_from, mapping.valid_to, "
        "mapping.source_revision FROM region_code_mappings AS mapping "
        "JOIN region_master AS destination ON destination.region_code=mapping.region_code "
        "AND destination.code_system='MOIS_ADMIN_DONG' AND destination.is_active=1 "
        "WHERE mapping.source_system=%s AND mapping.is_verified=1 "
        "AND mapping.source_revision IS NOT NULL AND mapping.source_revision<>'' "
        "AND mapping.valid_from<=CURRENT_TIMESTAMP(6) "
        "AND (mapping.valid_to IS NULL OR mapping.valid_to>CURRENT_TIMESTAMP(6)) "
        "ORDER BY mapping.source_code, mapping.valid_from DESC, mapping.region_code",
        (source_system,),
    )
    mappings = []
    for row in cursor.fetchall():
        source_code, region_code, valid_from, valid_to, source_revision = row
        if not isinstance(source_code, str) or not source_code or not re.fullmatch(r"[0-9]{10}", region_code):
            continue
        mappings.append({
            "sourceSystem": source_system, "sourceCode": source_code,
            "regionCode": region_code,
            "validFrom": valid_from.isoformat(timespec="microseconds") + ("Z" if valid_from.tzinfo is None else ""),
            "validTo": (valid_to.isoformat(timespec="microseconds") + ("Z" if valid_to.tzinfo is None else "")) if valid_to else None,
            "sourceRevision": source_revision, "isVerified": True,
        })
    return {"mappings": mappings}


def _search_addresses(handler, raw_query):
    params = parse_qs(raw_query, keep_blank_values=True)
    allowed = {"keyword", "page", "pageSize"}
    if (set(params) - allowed or "keyword" not in params
            or any(len(params.get(key, [])) != 1 for key in params)):
        return handler.send_json(400, {"error": "invalid_request"})
    keyword = params["keyword"][0].strip()
    if not keyword or len(keyword) > 120:
        return handler.send_json(400, {"error": "invalid_request"})
    page, page_size = 1, 20
    for key, default, upper in (("page", 1, None), ("pageSize", 20, 100)):
        raw = params.get(key, [str(default)])[0]
        if not re.fullmatch(r"[0-9]+", raw):
            return handler.send_json(400, {"error": "invalid_request"})
        value = int(raw)
        if value < 1 or (upper is not None and value > upper):
            return handler.send_json(400, {"error": "invalid_request"})
        if key == "page":
            page = value
        else:
            page_size = value

    api_key = os.environ.get("JUSO_API_KEY")
    if not api_key:
        return handler.send_json(503, {"error": {"code": "ADDRESS_PROVIDER_NOT_CONFIGURED", "message": "주소 검색 서비스 설정이 없습니다."}})
    request_url = "https://business.juso.go.kr/addrlink/addrLinkApi.do?" + urlencode({
        "confmKey": api_key, "currentPage": page, "countPerPage": page_size,
        "keyword": keyword, "resultType": "json",
    })
    try:
        request = urllib.request.Request(request_url, headers={"Accept": "application/json"}, method="GET")
        with urllib.request.urlopen(request, timeout=5) as response:
            payload = json.loads(response.read().decode("utf-8"))
        provider_results = payload["results"]
        common = provider_results["common"]
        if str(common.get("errorCode")) != "0":
            raise ValueError("provider error")
        provider_items = provider_results.get("juso")
        if not isinstance(provider_items, list):
            raise ValueError("invalid provider response")
        total_count = int(common["totalCount"] or 0)
        if total_count < 0 or any(not isinstance(item, dict) for item in provider_items):
            raise ValueError("invalid provider result")
        adm_codes = sorted({
            item["admCd"] for item in provider_items
            if isinstance(item.get("admCd"), str) and item["admCd"]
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
                    "AND destination.is_active=1 AND CHAR_LENGTH(destination.region_code)=10 "
                    "AND BINARY destination.region_code REGEXP BINARY '^[0-9]{10}$' "
                    "WHERE mapping.source_system=%s AND mapping.source_code IN (" + placeholders + ") "
                    "AND mapping.is_verified=1 AND mapping.valid_from<=CURRENT_TIMESTAMP(6) "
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

        def provider_text(item, key, allow_empty=False):
            value = item.get(key)
            if not isinstance(value, str) or (not allow_empty and not value):
                raise ValueError("missing provider field")
            return value

        items = []
        for item in provider_items:
            adm_code = provider_text(item, "admCd")
            region_code = mapped_regions.get(adm_code)
            items.append({
                "roadAddress": provider_text(item, "roadAddr"),
                "roadAddressBase": provider_text(item, "roadAddrPart1"),
                "roadAddressExtra": item.get("roadAddrPart2") or None,
                "jibunAddress": provider_text(item, "jibunAddr"),
                "postalCode": provider_text(item, "zipNo"),
                "sidoName": provider_text(item, "siNm"),
                "sigunguName": provider_text(item, "sggNm", allow_empty=True),
                "emdName": provider_text(item, "emdNm", allow_empty=True),
                "providerAdmCd": adm_code,
                "regionCode": region_code,
                "regionMappingStatus": "MAPPED" if region_code is not None else "UNMAPPED",
                "roadCode": item.get("rnMgtSn") or None,
                "buildingManagementNumber": item.get("bdMgtSn") or None,
            })
        return handler.send_json(200, {
            "items": items, "page": page, "pageSize": page_size, "totalCount": total_count,
        })
    except Exception:
        return handler.send_json(503, {"error": "service_unavailable"})

def _consumer_profile_dto(row):
    regions = row.get("favorite_regions_json", [])
    if isinstance(regions, str):
        regions = json.loads(regions)
    if not isinstance(regions, list) or any(not isinstance(item, str) for item in regions):
        raise ValueError("invalid stored profile")
    return {
        "nickname": row["nickname"],
        "favoriteRegions": regions,
        "profilePhotoId": str(row["profile_photo_id"]) if row.get("profile_photo_id") else None,
    }


def _valid_profile_photo(content_type, photo_bytes):
    if not isinstance(photo_bytes, (bytes, bytearray)) or not 1 <= len(photo_bytes) <= PROFILE_PHOTO_MAX_BYTES:
        return False
    sample = bytes(photo_bytes)
    if content_type == "image/jpeg":
        return sample.startswith(b"\xff\xd8\xff")
    if content_type == "image/png":
        return sample.startswith(b"\x89PNG\r\n\x1a\n")
    if content_type == "image/webp":
        return len(sample) >= 12 and sample.startswith(b"RIFF") and sample[8:12] == b"WEBP"
    return False


def expand_region_filter(region_codes):
    if (not isinstance(region_codes, list) or not region_codes or len(region_codes) > 4000
            or any(not isinstance(code, str) or not re.fullmatch(r"[0-9]{10}", code) for code in region_codes)
            or len(set(region_codes)) != len(region_codes)):
        raise ValueError("invalid region filter")
    # Keep the filter fail-closed: only explicit, canonical administrative-dong codes match.
    return sorted(region_codes)


def _notification_region_codes(value):
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8")
    if isinstance(value, str):
        value = json.loads(value)
    if not isinstance(value, list):
        return []
    return [code for code in value if isinstance(code, str) and re.fullmatch(r"[0-9]{10}", code)]


def _consumer_notifications_get(handler, query, consumer_ref):
    params = parse_qs(query, keep_blank_values=True)
    if (set(params) != {"region_codes"} or len(params["region_codes"]) != 1):
        return handler.send_json(400, {"error": "invalid_region_filter"})
    try:
        regions = expand_region_filter(params["region_codes"][0].split(","))
    except ValueError:
        return handler.send_json(400, {"error": "invalid_region_filter"})
    conn = None
    cur = None
    try:
        conn = db()
        cur = conn.cursor(dictionary=True)
        cur.execute("DELETE FROM coupon_notification_events WHERE expires_at <= UTC_TIMESTAMP(6)")
        cur.execute(
            "SELECT e.event_uuid, e.coupon_public_id, e.title, e.body, e.created_at, "
            "e.expires_at, e.target_region_codes "
            "FROM coupon_notification_events e WHERE e.starts_at <= UTC_TIMESTAMP(6) "
            "AND e.expires_at > UTC_TIMESTAMP(6) AND NOT EXISTS ("
            "SELECT 1 FROM coupon_notification_receipts r "
            "WHERE r.event_uuid=e.event_uuid AND r.consumer_ref=%s "
            "AND r.disposition IN ('opened','deleted')) ORDER BY e.created_at DESC",
            (consumer_ref,),
        )
        notifications = []
        for row in cur.fetchall():
            try:
                target_codes = _notification_region_codes(row.get("target_region_codes"))
            except (ValueError, TypeError, UnicodeDecodeError):
                continue
            if not set(regions).intersection(target_codes):
                continue
            notifications.append({
                "id": str(row["event_uuid"]),
                "couponPublicId": str(row["coupon_public_id"]),
                "kind": "coupon",
                "title": row["title"],
                "body": row["body"],
                "createdAt": row["created_at"],
                "expiresAt": row["expires_at"],
            })
        conn.commit()
        return handler.send_json(200, {"notifications": notifications, "unreadCount": len(notifications)})
    except Exception:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        return handler.send_json(503, {"error": "service_unavailable"})
    finally:
        if cur:
            try:
                cur.close()
            except Exception:
                pass
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def _consumer_notification_receipt(handler, consumer_ref, event_uuid, disposition):
    if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", event_uuid):
        return handler.send_json(404, {"error": "not_found"})
    conn = None
    cur = None
    try:
        conn = db()
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT event_uuid, coupon_public_id FROM coupon_notification_events "
            "WHERE event_uuid=%s AND starts_at<=UTC_TIMESTAMP(6) "
            "AND expires_at>UTC_TIMESTAMP(6) LIMIT 1 FOR UPDATE",
            (event_uuid,),
        )
        event = cur.fetchone()
        if not event:
            conn.rollback()
            return handler.send_json(404, {"error": "not_found"})
        cur.execute(
            "INSERT INTO coupon_notification_receipts (event_uuid, consumer_ref, disposition) "
            "VALUES (%s, %s, %s) ON DUPLICATE KEY UPDATE "
            "disposition=IF(disposition='opened','opened',VALUES(disposition))",
            (event_uuid, consumer_ref, disposition),
        )
        conn.commit()
        if disposition == "opened":
            return handler.send_json(200, {
                "opened": True, "couponPublicId": str(event["coupon_public_id"]),
            })
        return handler.send_json(200, {"deleted": True})
    except Exception:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        return handler.send_json(503, {"error": "service_unavailable"})
    finally:
        if cur:
            try:
                cur.close()
            except Exception:
                pass
        if conn:
            try:
                conn.close()
            except Exception:
                pass


class Handler(BaseHTTPRequestHandler):
    def send_json(self, code, data):
        body = json.dumps(data, ensure_ascii=False, default=str).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.end_headers(); self.wfile.write(body)

    def send_bytes(self, code, content_type, data):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
        self.end_headers()
        self.wfile.write(data)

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
        if path == "/api/v1/addresses/search":
            return _search_addresses(self, parsed_url.query)
        if path == "/api/v1/regions":
            params = parse_qs(parsed_url.query, keep_blank_values=True)
            if any(len(params.get(key, [])) != 1 for key in ("parentCode", "level") if key in params):
                return self.send_json(400, {"error": "invalid_request"})
            level = None
            if "level" in params:
                raw_level = params["level"][0]
                if not re.fullmatch(r"[1-3]", raw_level):
                    return self.send_json(400, {"error": "invalid_request"})
                level = int(raw_level)
            parent_code = params.get("parentCode", [None])[0]
            conn = None
            try:
                conn = db()
                cur = conn.cursor(dictionary=True)
                cur.execute(
                    "SELECT region_code, parent_region_code, sido_name, sigungu_name, dong_name, is_active "
                    "FROM region_master WHERE code_system='MOIS_ADMIN_DONG' AND is_active=1 AND CHAR_LENGTH(region_code)=10 "
                    "AND BINARY region_code REGEXP BINARY '^[0-9]{10}$' "
                    "ORDER BY region_code"
                )
                regions = [_region_catalogue_dto(row) for row in cur.fetchall()
                           if isinstance(row.get("region_code"), str)
                           and re.fullmatch(r"[0-9]{10}", row["region_code"])]
                if parent_code is not None:
                    regions = [row for row in regions if row["parentRegionCode"] == parent_code]
                if level is not None:
                    regions = [row for row in regions if row["level"] == level]
                cur.close()
                conn.commit()
                return self.send_json(200, {"regions": regions})
            except Exception:
                if conn:
                    conn.rollback()
                return self.send_json(503, {"error": "service_unavailable"})
            finally:
                if conn:
                    conn.close()
        if path == "/api/v1/categories":
            conn = None
            try:
                conn = db()
                cur = conn.cursor(dictionary=True)
                payload = _active_categories(cur)
                cur.close()
                conn.commit()
                return self.send_json(200, payload)
            except Exception:
                if conn:
                    conn.rollback()
                return self.send_json(503, {"error": "service_unavailable"})
            finally:
                if conn:
                    conn.close()
        if path == "/api/v1/region-code-mappings":
            params = parse_qs(parsed_url.query, keep_blank_values=True)
            if set(params) != {"sourceSystem"} or len(params.get("sourceSystem", [])) != 1 or params["sourceSystem"][0] != "JUSO_ADM_CD":
                return self.send_json(400, {"error": "invalid_request"})
            conn = None
            try:
                conn = db()
                cur = conn.cursor()
                payload = _region_code_mappings(cur, "JUSO_ADM_CD")
                cur.close()
                conn.commit()
                return self.send_json(200, payload)
            except Exception:
                if conn:
                    conn.rollback()
                return self.send_json(503, {"error": "service_unavailable"})
            finally:
                if conn:
                    conn.close()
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
                    "c.target_region_code_system, "
                    "c.category_code, c.subcategory_code, "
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
                        "(c.target_region_code_system='MOIS_ADMIN_DONG' AND JSON_CONTAINS(c.target_region_codes, JSON_QUOTE(%s), '$'))"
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
        if path == "/api/v1/consumer/notifications":
            try:
                consumer_ref = actor(self)
            except Exception:
                return self.send_json(401, {"error": "unauthorized"})
            return _consumer_notifications_get(self, parsed_url.query, consumer_ref)
        try: consumer_ref = _request_actor(self)
        except InternalGuestUnavailable: return self.send_json(503, {"error": "guest_unavailable"})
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
        if path == "/api/v1/me/profile":
            conn = None; cur = None
            try:
                conn = db()
                cur = conn.cursor(dictionary=True)
                cur.execute(
                    "SELECT nickname, favorite_regions_json, profile_photo_id "
                    "FROM consumer_profiles WHERE consumer_ref=%s LIMIT 1",
                    (consumer_ref,),
                )
                row = cur.fetchone()
                conn.commit()
                return self.send_json(200, {"profile": _consumer_profile_dto(row) if row else None})
            except Exception:
                if conn:
                    try: conn.rollback()
                    except Exception: pass
                return self.send_json(503, {"error": "service_unavailable"})
            finally:
                if cur:
                    try: cur.close()
                    except Exception: pass
                if conn:
                    try: conn.close()
                    except Exception: pass
        if path == "/api/v1/me/profile/photo":
            conn = None; cur = None
            try:
                conn = db()
                cur = conn.cursor(dictionary=True)
                cur.execute(
                    "SELECT p.content_type, p.content_bytes FROM consumer_profiles cp "
                    "JOIN member_profile_photos p ON p.photo_id=cp.profile_photo_id "
                    "AND p.member_type='consumer' AND p.member_ref=cp.consumer_ref "
                    "WHERE cp.consumer_ref=%s LIMIT 1",
                    (consumer_ref,),
                )
                row = cur.fetchone()
                conn.commit()
                if not row:
                    return self.send_json(404, {"error": "not_found"})
                content_type, photo_bytes = row.get("content_type"), row.get("content_bytes")
                if content_type not in PROFILE_PHOTO_TYPES or not _valid_profile_photo(content_type, photo_bytes):
                    return self.send_json(503, {"error": "service_unavailable"})
                return self.send_bytes(200, content_type, bytes(photo_bytes))
            except Exception:
                if conn:
                    try: conn.rollback()
                    except Exception: pass
                return self.send_json(503, {"error": "service_unavailable"})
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
            internal_store_ids = getattr(self, "_internal_guest_store_public_ids", None)
            if internal_store_ids:
                placeholders = ",".join(["%s"] * len(internal_store_ids))
                cur.execute(
                    "SELECT id, coupon_public_id, title, status, created_at FROM coupons "
                    "WHERE status='published' AND store_public_id IN (" + placeholders + ") "
                    "ORDER BY created_at DESC",
                    tuple(internal_store_ids),
                )
            elif guest_store_id:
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

    def do_PUT(self):
        path = urlparse(self.path).path
        if path not in {"/api/v1/me/profile", "/api/v1/me/profile/photo"}:
            return self.send_json(404, {"error": "not_found"})
        try: consumer_ref = actor(self)
        except Exception: return self.send_json(401, {"error": "unauthorized"})
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except (TypeError, ValueError):
            return self.send_json(400, {"error": "invalid_request"})
        if path == "/api/v1/me/profile":
            if content_length < 1 or content_length > PROFILE_MAX_BODY_BYTES:
                return self.send_json(400, {"error": "invalid_request"})
            try:
                payload = json.loads(self.rfile.read(content_length).decode("utf-8"))
                if (not isinstance(payload, dict) or set(payload) != {"nickname", "favoriteRegions"}
                        or not isinstance(payload.get("nickname"), str)
                        or not isinstance(payload.get("favoriteRegions"), list)):
                    raise ValueError("invalid profile")
                nickname = payload["nickname"].strip()
                regions = payload["favoriteRegions"]
                if (not nickname or len(nickname) > 80 or any(ord(char) < 32 for char in nickname)
                        or len(regions) > 20 or any(not isinstance(item, str) or not item.strip()
                        or len(item) > 80 or any(ord(char) < 32 for char in item) for item in regions)
                        or len(set(regions)) != len(regions)):
                    raise ValueError("invalid profile")
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError, TypeError):
                return self.send_json(400, {"error": "invalid_request"})
            conn = None; cur = None
            try:
                conn = db()
                cur = conn.cursor(dictionary=True)
                cur.execute(
                    "INSERT INTO consumer_profiles (consumer_ref, nickname, favorite_regions_json) "
                    "VALUES (%s, %s, %s) ON DUPLICATE KEY UPDATE nickname=VALUES(nickname), "
                    "favorite_regions_json=VALUES(favorite_regions_json)",
                    (consumer_ref, nickname, json.dumps(regions, ensure_ascii=False)),
                )
                cur.execute(
                    "SELECT nickname, favorite_regions_json, profile_photo_id "
                    "FROM consumer_profiles WHERE consumer_ref=%s LIMIT 1",
                    (consumer_ref,),
                )
                row = cur.fetchone()
                if not row:
                    conn.rollback()
                    return self.send_json(503, {"error": "service_unavailable"})
                conn.commit()
                return self.send_json(200, {"profile": _consumer_profile_dto(row)})
            except Exception:
                if conn:
                    try: conn.rollback()
                    except Exception: pass
                return self.send_json(503, {"error": "service_unavailable"})
            finally:
                if cur:
                    try: cur.close()
                    except Exception: pass
                if conn:
                    try: conn.close()
                    except Exception: pass

        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if (content_length < 1 or content_length > PROFILE_PHOTO_MAX_BYTES
                or content_type not in PROFILE_PHOTO_TYPES):
            return self.send_json(400, {"error": "invalid_profile_photo"})
        photo_bytes = self.rfile.read(content_length)
        if len(photo_bytes) != content_length or not _valid_profile_photo(content_type, photo_bytes):
            return self.send_json(400, {"error": "invalid_profile_photo"})
        conn = None; cur = None
        try:
            conn = db()
            cur = conn.cursor(dictionary=True)
            cur.execute(
                "SELECT profile_photo_id FROM consumer_profiles WHERE consumer_ref=%s LIMIT 1 FOR UPDATE",
                (consumer_ref,),
            )
            profile = cur.fetchone()
            if not profile:
                conn.rollback()
                return self.send_json(409, {"error": "profile_required"})
            photo_id = str(profile.get("profile_photo_id") or uuid.uuid4())
            digest = hashlib.sha256(photo_bytes).hexdigest()
            cur.execute(
                "INSERT INTO member_profile_photos "
                "(photo_id, member_type, member_ref, content_type, content_bytes, content_sha256, byte_length) "
                "VALUES (%s, 'consumer', %s, %s, %s, %s, %s) ON DUPLICATE KEY UPDATE "
                "photo_id=VALUES(photo_id), content_type=VALUES(content_type), "
                "content_bytes=VALUES(content_bytes), content_sha256=VALUES(content_sha256), "
                "byte_length=VALUES(byte_length)",
                (photo_id, consumer_ref, content_type, photo_bytes, digest, len(photo_bytes)),
            )
            cur.execute(
                "UPDATE consumer_profiles SET profile_photo_id=%s WHERE consumer_ref=%s",
                (photo_id, consumer_ref),
            )
            conn.commit()
            return self.send_json(200, {"profilePhotoId": photo_id})
        except Exception:
            if conn:
                try: conn.rollback()
                except Exception: pass
            return self.send_json(503, {"error": "service_unavailable"})
        finally:
            if cur:
                try: cur.close()
                except Exception: pass
            if conn:
                try: conn.close()
                except Exception: pass

    def do_DELETE(self):
        path = urlparse(self.path).path
        notification_item = re.fullmatch(
            r"/api/v1/consumer/notifications/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
            path,
        )
        if notification_item:
            try:
                consumer_ref = actor(self)
            except Exception:
                return self.send_json(401, {"error": "unauthorized"})
            return _consumer_notification_receipt(
                self, consumer_ref, notification_item.group(1), "deleted",
            )
        if path == "/api/v1/consumer/notifications":
            try:
                consumer_ref = actor(self)
            except Exception:
                return self.send_json(401, {"error": "unauthorized"})
            conn = None
            cur = None
            try:
                conn = db()
                cur = conn.cursor()
                cur.execute("DELETE FROM coupon_notification_events WHERE expires_at <= UTC_TIMESTAMP(6)")
                cur.execute(
                    "INSERT INTO coupon_notification_receipts (event_uuid, consumer_ref, disposition) "
                    "SELECT e.event_uuid, %s, 'deleted' FROM coupon_notification_events e "
                    "WHERE e.starts_at<=UTC_TIMESTAMP(6) AND e.expires_at>UTC_TIMESTAMP(6) "
                    "ON DUPLICATE KEY UPDATE disposition=IF(disposition='opened','opened','deleted')",
                    (consumer_ref,),
                )
                conn.commit()
                return self.send_json(200, {"deleted": True})
            except Exception:
                if conn:
                    try:
                        conn.rollback()
                    except Exception:
                        pass
                return self.send_json(503, {"error": "service_unavailable"})
            finally:
                if cur:
                    try:
                        cur.close()
                    except Exception:
                        pass
                if conn:
                    try:
                        conn.close()
                    except Exception:
                        pass
        if path != "/api/v1/me/profile/photo":
            return self.send_json(404, {"error": "not_found"})
        try: consumer_ref = actor(self)
        except Exception: return self.send_json(401, {"error": "unauthorized"})
        conn = None; cur = None
        try:
            conn = db()
            cur = conn.cursor()
            cur.execute(
                "UPDATE consumer_profiles SET profile_photo_id=NULL WHERE consumer_ref=%s",
                (consumer_ref,),
            )
            cur.execute(
                "DELETE FROM member_profile_photos WHERE member_type='consumer' AND member_ref=%s",
                (consumer_ref,),
            )
            conn.commit()
            return self.send_json(200, {"deleted": True})
        except Exception:
            if conn:
                try: conn.rollback()
                except Exception: pass
            return self.send_json(503, {"error": "service_unavailable"})
        finally:
            if cur:
                try: cur.close()
                except Exception: pass
            if conn:
                try: conn.close()
                except Exception: pass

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
            if os.getenv("APP_ENV") != "staging" and (
                    peer not in {"127.0.0.1", "::1"} or forwarded_proto != "https"):
                return self.send_json(403, {"error": "secure_transport_required"})
            return self.login()
        notification_open = re.fullmatch(
            r"/api/v1/consumer/notifications/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/open",
            path,
        )
        if notification_open:
            try:
                consumer_ref = actor(self)
            except Exception:
                return self.send_json(401, {"error": "unauthorized"})
            return _consumer_notification_receipt(
                self, consumer_ref, notification_open.group(1), "opened",
            )
        try: consumer_ref = _request_actor(self)
        except InternalGuestUnavailable: return self.send_json(503, {"error": "guest_unavailable"})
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
                internal_store_ids = getattr(self, "_internal_guest_store_public_ids", None)
                if internal_store_ids:
                    placeholders = ",".join(["%s"] * len(internal_store_ids))
                    cur.execute(
                        "SELECT id, coupon_public_id FROM coupons "
                        "WHERE coupon_public_id=%s AND status='published' AND store_public_id IN (" + placeholders + ") FOR UPDATE",
                        (coupon_public_id, *internal_store_ids),
                    )
                elif guest_store_id:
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
                internal_store_ids = getattr(self, "_internal_guest_store_public_ids", None)
                id_column, id_value = (
                    ("cc.id", claim_identifier)
                    if re.fullmatch(r"\d+", claim_identifier)
                    else ("cc.claim_public_id", claim_identifier.lower())
                )
                if internal_store_ids:
                    placeholders = ",".join(["%s"] * len(internal_store_ids))
                    cur.execute(
                        "SELECT cc.id, cc.coupon_id FROM coupon_claims cc "
                        "JOIN coupons c ON c.id=cc.coupon_id "
                        f"WHERE {id_column}=%s AND cc.consumer_ref=%s AND cc.status='claimed' "
                        "AND c.store_public_id IN (" + placeholders + ") FOR UPDATE",
                        (id_value, consumer_ref, *internal_store_ids),
                    )
                elif guest_store_id:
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
