"""Authenticated consumer community APIs. All writes are transactional and tenant scoped."""
import hashlib
import hmac
import json
import os
import re
import uuid
from datetime import datetime, timezone, timedelta
from urllib.parse import parse_qs

SEOUL = timezone(timedelta(hours=9))
ID_RE = re.compile(r"^[1-9][0-9]{0,18}$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$")
MAX_LIST = 100

MESSAGES = {
    "INVALID_REQUEST": "요청 형식이 올바르지 않습니다.",
    "INVALID_IDEMPOTENCY_KEY": "Idempotency-Key 형식이 올바르지 않습니다.",
    "IDEMPOTENCY_KEY_REUSED": "같은 요청 키가 다른 요청에 사용되었습니다.",
    "NOT_FOUND": "요청한 항목을 찾을 수 없습니다.",
    "FORBIDDEN": "이 작업을 수행할 권한이 없습니다.",
    "CONFLICT": "현재 상태에서는 요청을 처리할 수 없습니다.",
    "MEETING_FULL": "모임 정원이 마감되었습니다.",
    "RECRUITMENT_CLOSED": "모집이 마감된 모임입니다.",
    "ALREADY_MEMBER": "이미 참여 중인 모임입니다.",
    "NOT_MEMBER": "모임 참여자만 이용할 수 있습니다.",
    "EVENT_FULL": "일정 참석 정원이 마감되었습니다.",
    "ALREADY_ATTENDING": "이미 참석 신청한 일정입니다.",
    "INVALID_STATUS_TRANSITION": "허용되지 않은 상태 변경입니다.",
    "SERVICE_UNAVAILABLE": "요청한 작업을 처리할 수 없습니다.",
    "DATABASE_ERROR": "데이터베이스 요청을 처리할 수 없습니다.",
}


class ApiError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


def fail(status, code):
    raise ApiError(status, code)


def _id(value):
    text = str(value) if isinstance(value, int) and not isinstance(value, bool) else value
    if not isinstance(text, str) or not ID_RE.fullmatch(text):
        fail(400, "INVALID_REQUEST")
    number = int(text)
    if number > 9223372036854775807:
        fail(400, "INVALID_REQUEST")
    return number


def _query(raw, allowed):
    try:
        values = parse_qs(raw or "", keep_blank_values=True)
    except (TypeError, ValueError):
        fail(400, "INVALID_REQUEST")
    if set(values) - set(allowed) or any(len(v) != 1 for v in values.values()):
        fail(400, "INVALID_REQUEST")
    return {k: v[0] for k, v in values.items()}


def _limit(q):
    raw = q.get("limit", "50")
    if not re.fullmatch(r"[0-9]+", raw):
        fail(400, "INVALID_REQUEST")
    n = int(raw)
    if n < 1 or n > MAX_LIST:
        fail(400, "INVALID_REQUEST")
    return n


def _body(handler, allowed, required=()):
    try:
        reader = getattr(handler, "read_json", None)
        value = reader(required=True) if reader else handler.request_body()
    except Exception:
        fail(400, "INVALID_REQUEST")
    if not isinstance(value, dict) or set(value) - set(allowed) or not set(required).issubset(value):
        fail(400, "INVALID_REQUEST")
    return value


def _text(body, key, maximum, minimum=1, optional=False):
    value = body.get(key)
    if optional and value is None:
        return None
    if not isinstance(value, str):
        fail(400, "INVALID_REQUEST")
    value = value.strip()
    if len(value) < minimum or len(value) > maximum:
        fail(400, "INVALID_REQUEST")
    return value


def _positive_int(value, optional=False, maximum=1000000000):
    if optional and value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > maximum:
        fail(400, "INVALID_REQUEST")
    return value


def _dt(value, optional=False):
    if optional and value is None:
        return None
    if not isinstance(value, str) or len(value) > 40:
        fail(400, "INVALID_REQUEST")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
        if parsed.tzinfo is None:
            fail(400, "INVALID_REQUEST")
        return parsed.astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError):
        fail(400, "INVALID_REQUEST")


def _iso(value):
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return value
    if not isinstance(value, datetime):
        return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(SEOUL).isoformat(timespec="seconds")


def _clean(row):
    if row is None:
        return None
    return {k: _iso(v) if isinstance(v, datetime) else v for k, v in dict(row).items()}


def _key(handler):
    raw = handler.headers.get("Idempotency-Key", "")
    if not isinstance(raw, str) or not UUID_RE.fullmatch(raw):
        fail(400, "INVALID_IDEMPOTENCY_KEY")
    return str(uuid.UUID(raw))


def _request_hash(operation, actor, payload):
    secret = os.environ.get("REDEMPTION_CODE_SECRET") or os.environ.get("CONSUMER_JWT_SECRET", "")
    if len(secret.encode("utf-8")) < 32:
        fail(503, "SERVICE_UNAVAILABLE")
    canonical = json.dumps({"operation": operation, "actor": actor, "payload": payload}, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), b"community-idempotency-v1\0" + canonical, hashlib.sha256).hexdigest()


def _idempotent(cur, actor, operation, key, payload, action):
    fingerprint = _request_hash(operation, actor, payload)
    try:
        cur.execute("INSERT INTO extension_idempotency_keys (operation,actor_ref,idempotency_key,request_hash,response_status,response_json,expires_at) VALUES (%s,%s,%s,%s,NULL,NULL,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 24 HOUR))", (operation, actor, key, fingerprint))
    except Exception as exc:
        if getattr(exc, "errno", None) != 1062:
            raise
    cur.execute("SELECT request_hash,response_status,response_json FROM extension_idempotency_keys WHERE operation=%s AND actor_ref=%s AND idempotency_key=%s FOR UPDATE", (operation, actor, key))
    row = cur.fetchone()
    if not row or not hmac.compare_digest(str(row["request_hash"]), fingerprint):
        fail(409, "IDEMPOTENCY_KEY_REUSED")
    if row["response_status"] is not None and row["response_json"] is not None:
        return int(row["response_status"]), json.loads(row["response_json"])
    status, body = action()
    cur.execute("UPDATE extension_idempotency_keys SET response_status=%s,response_json=%s WHERE operation=%s AND actor_ref=%s AND idempotency_key=%s", (status, json.dumps(body, ensure_ascii=False, separators=(",", ":")), operation, actor, key))
    return status, body


def _tx(handler, db_factory, fn):
    conn = None
    cur = None
    try:
        conn = db_factory()
        cur = conn.cursor(dictionary=True)
        conn.start_transaction()
        status, body = fn(conn, cur)
        conn.commit()
        handler.send_json(status, body)
        return True
    except ApiError as exc:
        if conn:
            conn.rollback()
        handler.send_json(exc.status, {"error": {"code": exc.code, "message": MESSAGES.get(exc.code, MESSAGES["INVALID_REQUEST"])}})
        return True
    except Exception:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        handler.send_json(500, {"error": {"code": "DATABASE_ERROR", "message": MESSAGES["DATABASE_ERROR"]}})
        return True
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


def _meeting_exists(cur, mid, lock=False):
    cur.execute("SELECT id,owner_ref,title,topic,region_label,description,max_members,recruitment_status,version,partner_merchant_ref,created_at,updated_at FROM community_meetings WHERE id=%s" + (" FOR UPDATE" if lock else ""), (mid,))
    row = cur.fetchone()
    if not row:
        fail(404, "NOT_FOUND")
    return row


def _member(cur, mid, actor, lock=False):
    cur.execute("SELECT status,role FROM community_meeting_members WHERE meeting_id=%s AND consumer_ref=%s" + (" FOR UPDATE" if lock else ""), (mid, actor))
    row = cur.fetchone()
    return row if row and row["status"] == "active" else None


def _meeting_view(cur, row, actor, detail=False):
    mid = int(row["id"])
    cur.execute("SELECT COUNT(*) AS n FROM community_meeting_members WHERE meeting_id=%s AND status='active'", (mid,))
    count = int(cur.fetchone()["n"])
    result = {
        "id": mid, "title": row["title"], "topic": row["topic"], "region_label": row["region_label"],
        "description": row["description"], "member_count": count, "max_members": row["max_members"],
        "recruitment_status": row["recruitment_status"], "version": int(row["version"]),
        "is_owner": row["owner_ref"] == actor, "is_member": _member(cur, mid, actor) is not None,
        "created_at": _iso(row["created_at"]), "updated_at": _iso(row["updated_at"]),
    }
    if detail:
        cur.execute("SELECT e.id,e.meeting_id,e.title,e.starts_at,e.place,e.capacity,e.created_at,COUNT(CASE WHEN a.status='going' THEN 1 END) AS attendee_count,MAX(CASE WHEN a.consumer_ref=%s AND a.status='going' THEN 1 ELSE 0 END) AS is_attending FROM meeting_events e LEFT JOIN meeting_event_attendees a ON a.event_id=e.id WHERE e.meeting_id=%s GROUP BY e.id ORDER BY e.starts_at,e.id", (actor, mid))
        result["events"] = [{"id": int(e["id"]), "meeting_id": int(e["meeting_id"]), "title": e["title"], "starts_at": _iso(e["starts_at"]), "place": e["place"], "capacity": e["capacity"], "attendee_count": int(e["attendee_count"]), "is_attending": bool(e["is_attending"]), "created_at": _iso(e["created_at"])} for e in cur.fetchall()]
        cur.execute("SELECT p.id,p.title,p.body,p.linked_coupon_id,p.community_placement,p.linked_meeting_id,p.status,p.starts_at,p.ends_at,p.created_at,c.image_url,c.video_url,c.thumbnail_url FROM campaigns p LEFT JOIN coupons c ON c.id=p.linked_coupon_id WHERE p.status='published' AND p.deleted_at IS NULL AND (p.starts_at IS NULL OR p.starts_at<=UTC_TIMESTAMP()) AND (p.ends_at IS NULL OR p.ends_at>UTC_TIMESTAMP()) AND (p.community_placement='meeting_feed' OR (p.community_placement='meeting_detail' AND p.linked_meeting_id=%s)) ORDER BY p.created_at DESC,p.id DESC", (mid,))
        result["campaigns"] = [_clean(x) for x in cur.fetchall()]
    return result


def _meeting_feed_campaigns(cur):
    cur.execute("SELECT p.id,p.title,p.body,p.linked_coupon_id,p.community_placement,p.linked_meeting_id,p.status,p.starts_at,p.ends_at,p.created_at,c.image_url,c.video_url,c.thumbnail_url FROM campaigns p LEFT JOIN coupons c ON c.id=p.linked_coupon_id WHERE p.community_placement='meeting_feed' AND p.status='published' AND p.deleted_at IS NULL AND (p.starts_at IS NULL OR p.starts_at<=UTC_TIMESTAMP()) AND (p.ends_at IS NULL OR p.ends_at>UTC_TIMESTAMP()) ORDER BY p.created_at DESC,p.id DESC LIMIT 100")
    return [_clean(x) for x in cur.fetchall()]


def _room_access(cur, room_id, actor, lock=False):
    cur.execute("SELECT r.* FROM community_chat_rooms r WHERE r.id=%s" + (" FOR UPDATE" if lock else ""), (room_id,))
    room = cur.fetchone()
    if not room:
        fail(404, "NOT_FOUND")
    if room["room_type"] == "meeting":
        if not _member(cur, int(room["meeting_id"]), actor):
            fail(404, "NOT_FOUND")
    elif actor not in (room["buyer_ref"], room["seller_ref"]):
        fail(404, "NOT_FOUND")
    return room


def _room_obj(cur, row, actor):
    room_id = int(row["id"])
    if row["room_type"] == "meeting":
        title = row["meeting_title"]
        category = "meeting"
        cur.execute("SELECT owner_ref FROM community_meetings WHERE id=%s", (row["meeting_id"],))
        owner = cur.fetchone()
        can_close = bool(owner and owner["owner_ref"] == actor)
    else:
        title = row["market_title"]
        category = "market"
        cur.execute("SELECT seller_ref FROM market_items WHERE id=%s", (row["market_item_id"],))
        owner = cur.fetchone()
        can_close = bool(owner and owner["seller_ref"] == actor)
    cur.execute("SELECT m.body,m.created_at,m.sender_ref FROM community_chat_messages m WHERE m.room_id=%s ORDER BY m.id DESC LIMIT 1", (room_id,))
    last = cur.fetchone()
    cur.execute("SELECT last_read_message_id FROM community_chat_reads WHERE room_id=%s AND consumer_ref=%s", (room_id, actor))
    read = cur.fetchone(); read_id = int(read["last_read_message_id"] or 0) if read else 0
    cur.execute("SELECT COUNT(*) AS n FROM community_chat_messages WHERE room_id=%s AND id>%s AND sender_ref<>%s", (room_id, read_id, actor))
    unread = int(cur.fetchone()["n"])
    return {"id": room_id, "room_type": category, "meeting_id": row["meeting_id"], "market_item_id": row["market_item_id"],
            "title": title, "status": row["status"], "can_close": can_close, "last_message": last["body"] if last else None,
            "last_message_at": _iso(last["created_at"]) if last else _iso(row["created_at"]), "unread_count": unread,
            "created_at": _iso(row["created_at"])}


def _route(method, path):
    fixed = {
        ("GET", "/api/consumer/community/meetings"): ("meetings", ()),
        ("POST", "/api/consumer/community/meetings"): ("meeting_create", ()),
        ("GET", "/api/consumer/community/me/events"): ("my_events", ()),
        ("GET", "/api/consumer/market-items"): ("market_items", ()),
        ("POST", "/api/consumer/market-items"): ("market_create", ()),
        ("GET", "/api/consumer/community/chat/rooms"): ("rooms", ()),
    }
    if (method, path) in fixed:
        return fixed[(method, path)]
    patterns = [
        (r"/api/consumer/community/meetings/([0-9]+)/chat-room", {"POST": "meeting_chat_create"}),
        (r"/api/consumer/community/meetings/([0-9]+)/events", {"GET": "meeting_events", "POST": "event_create"}),
            (r"/api/consumer/community/meetings/([0-9]+)/members(?:/me)?", {"POST": "member_join", "DELETE": "member_cancel"}),
        (r"/api/consumer/community/meetings/([0-9]+)/recruitment", {"PATCH": "recruitment"}),
        (r"/api/consumer/community/meetings/([0-9]+)", {"GET": "meeting_detail"}),
        (r"/api/consumer/community/events/([0-9]+)/attendees(?:/me)?", {"POST": "event_attend", "DELETE": "event_unattend"}),
        (r"/api/consumer/market-items/([0-9]+)/chat-room", {"POST": "market_chat_create"}),
        (r"/api/consumer/market-items/([0-9]+)/status", {"PATCH": "market_status"}),
        (r"/api/consumer/market-items/([0-9]+)", {"GET": "market_detail"}),
        (r"/api/consumer/community/chat/rooms/([0-9]+)/messages", {"GET": "messages", "POST": "message_create"}),
        (r"/api/consumer/community/chat/rooms/([0-9]+)/read-state", {"POST": "read_state"}),
        (r"/api/consumer/community/chat/rooms/([0-9]+)/close", {"POST": "room_close"}),
        (r"/api/consumer/community/chat/rooms/([0-9]+)", {"GET": "room_detail"}),
    ]
    for pattern, methods in patterns:
        m = re.fullmatch(pattern, path)
        if m and method in methods:
            if pattern.endswith("/members(?:/me)?") and ((method == "DELETE" and not path.endswith("/me")) or (method == "POST" and path.endswith("/me"))):
                return None
            if pattern.endswith("/attendees(?:/me)?") and method in ("POST", "DELETE") and not path.endswith("/me"):
                return None
            return methods[method], m.groups()
    return None


def dispatch(handler, method, path, query, actor_ref, db_factory):
    route = _route(str(method).upper(), path)
    if route is None:
        return False
    name, captures = route
    if not isinstance(actor_ref, str) or not actor_ref or len(actor_ref) > 64:
        handler.send_json(401, {"error": {"code": "AUTH_REQUIRED", "message": "로그인이 필요합니다."}})
        return True
    try:
        if name == "meetings":
            q = _query(query, {"region", "topic", "status", "member", "limit"}); limit = _limit(q)
            if q.get("status", "open") not in ("open", "closed", "all") or q.get("member", "false") not in ("true", "false"):
                fail(400, "INVALID_REQUEST")
            def read(cur):
                sql = "SELECT m.* FROM community_meetings m WHERE 1=1"; args = []
                if q.get("status", "open") != "all": sql += " AND m.recruitment_status=%s"; args.append(q.get("status", "open"))
                if q.get("region"): sql += " AND m.region_label=%s"; args.append(q["region"])
                if q.get("topic"): sql += " AND m.topic=%s"; args.append(q["topic"])
                if q.get("member") == "true": sql += " AND EXISTS (SELECT 1 FROM community_meeting_members mm WHERE mm.meeting_id=m.id AND mm.consumer_ref=%s AND mm.status='active')"; args.append(actor_ref)
                sql += " ORDER BY m.created_at DESC,m.id DESC LIMIT %s"; args.append(limit); cur.execute(sql, tuple(args))
                return 200, {"items": [_meeting_view(cur, row, actor_ref) for row in cur.fetchall()], "campaigns": _meeting_feed_campaigns(cur)}
            return _tx(handler, db_factory, lambda c, cur: read(cur))
        if name == "meeting_create":
            body = _body(handler, {"title", "topic", "region_label", "description", "max_members", "partner_merchant_ref"}, {"title", "topic", "region_label", "description", "max_members"})
            title = _text(body, "title", 120, 2); topic = _text(body, "topic", 60); region = _text(body, "region_label", 80); description = _text(body, "description", 2000, minimum=0)
            max_members = _positive_int(body.get("max_members"), optional=True, maximum=10000)
            if max_members is not None and max_members < 2: fail(400, "INVALID_REQUEST")
            partner = body.get("partner_merchant_ref")
            if partner is not None and (not isinstance(partner, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", partner)): fail(400, "INVALID_REQUEST")
            key = _key(handler); req = {"title": title, "topic": topic, "region_label": region, "description": description, "max_members": max_members, "partner_merchant_ref": partner}
            def write(conn, cur):
                def create():
                    cur.execute("INSERT INTO community_meetings (owner_ref,title,topic,region_label,description,max_members,recruitment_status,version,partner_merchant_ref,created_at,updated_at) VALUES (%s,%s,%s,%s,%s,%s,'open',1,%s,UTC_TIMESTAMP(),UTC_TIMESTAMP())", (actor_ref,title,topic,region,description,max_members,partner))
                    mid = cur.lastrowid
                    cur.execute("INSERT INTO community_meeting_members (meeting_id,consumer_ref,role,status,created_at,updated_at) VALUES (%s,%s,'host','active',UTC_TIMESTAMP(),UTC_TIMESTAMP())", (mid,actor_ref))
                    return 201, {"meeting": _meeting_view(cur, _meeting_exists(cur, mid), actor_ref, True)}
                return _idempotent(cur, actor_ref, "community_meeting_create", key, req, create)
            return _tx(handler, db_factory, write)
        if name == "meeting_detail":
            mid = _id(captures[0]); return _tx(handler, db_factory, lambda c,cur: (200,{"meeting":_meeting_view(cur,_meeting_exists(cur,mid),actor_ref,True)}))
        if name == "recruitment":
            mid = _id(captures[0]); body = _body(handler, {"status", "expected_version"}, {"status", "expected_version"})
            if body["status"] not in ("open", "closed") or isinstance(body["expected_version"], bool) or not isinstance(body["expected_version"], int) or body["expected_version"] < 1: fail(400,"INVALID_REQUEST")
            key = _key(handler); req = {"meeting_id": mid, **body}
            def write(conn,cur):
                def change():
                    row=_meeting_exists(cur,mid,True)
                    if row["owner_ref"]!=actor_ref: fail(403,"FORBIDDEN")
                    cur.execute("SELECT COUNT(*) AS n FROM community_meeting_members WHERE meeting_id=%s AND status='active'",(mid,)); n=int(cur.fetchone()["n"])
                    if row["version"]!=body["expected_version"]: fail(409,"CONFLICT")
                    if body["status"]=="open" and row["max_members"] is not None and n>=int(row["max_members"]): fail(409,"MEETING_FULL")
                    cur.execute("UPDATE community_meetings SET recruitment_status=%s,version=version+1,updated_at=UTC_TIMESTAMP() WHERE id=%s AND version=%s",(body["status"],mid,body["expected_version"]))
                    return 200,{"meeting":_meeting_view(cur,_meeting_exists(cur,mid),actor_ref,True)}
                return _idempotent(cur,actor_ref,"community_meeting_recruitment",key,req,change)
            return _tx(handler,db_factory,write)
        if name == "member_join":
            mid=_id(captures[0]); _body(handler,set()) ; key=_key(handler)
            def write(conn,cur):
                def join():
                    row=_meeting_exists(cur,mid,True)
                    existing=_member(cur,mid,actor_ref,True)
                    if existing:fail(409,"ALREADY_MEMBER")
                    if row["recruitment_status"]!="open":fail(409,"RECRUITMENT_CLOSED")
                    cur.execute("SELECT COUNT(*) AS n FROM community_meeting_members WHERE meeting_id=%s AND status='active'",(mid,)); n=int(cur.fetchone()["n"])
                    if row["max_members"] is not None and n>=int(row["max_members"]):
                        cur.execute("UPDATE community_meetings SET recruitment_status='closed',version=version+1,updated_at=UTC_TIMESTAMP() WHERE id=%s",(mid,))
                        return 409,{"error":{"code":"MEETING_FULL","message":MESSAGES["MEETING_FULL"]}}
                    cur.execute("INSERT INTO community_meeting_members (meeting_id,consumer_ref,role,status,created_at,updated_at) VALUES (%s,%s,'member','active',UTC_TIMESTAMP(),UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE status='active',updated_at=UTC_TIMESTAMP()",(mid,actor_ref))
                    cur.execute("SELECT COUNT(*) AS n FROM community_meeting_members WHERE meeting_id=%s AND status='active'",(mid,)); after=int(cur.fetchone()["n"])
                    if row["max_members"] is not None and after>=int(row["max_members"]): cur.execute("UPDATE community_meetings SET recruitment_status='closed',version=version+1,updated_at=UTC_TIMESTAMP() WHERE id=%s",(mid,))
                    else: cur.execute("UPDATE community_meetings SET version=version+1,updated_at=UTC_TIMESTAMP() WHERE id=%s",(mid,))
                    return 201,{"meeting":_meeting_view(cur,_meeting_exists(cur,mid),actor_ref,True),"membership":{"status":"active"}}
                return _idempotent(cur,actor_ref,"community_meeting_join",key,{"meeting_id":mid},join)
            return _tx(handler,db_factory,write)
        if name == "member_cancel":
            mid=_id(captures[0])
            def cancel(conn,cur):
                row=_meeting_exists(cur,mid,True)
                if row["owner_ref"]==actor_ref:fail(409,"CONFLICT")
                cur.execute("UPDATE community_meeting_members SET status='cancelled',updated_at=UTC_TIMESTAMP() WHERE meeting_id=%s AND consumer_ref=%s AND role='member' AND status='active'",(mid,actor_ref))
                if cur.rowcount==0 and not _member(cur,mid,actor_ref): fail(404,"NOT_FOUND")
                return 200,{"meeting_id":mid,"membership":{"status":"cancelled"}}
            return _tx(handler,db_factory,cancel)
        if name in ("meeting_events","event_create"):
            mid=_id(captures[0])
            if name=="meeting_events":
                q=_query(query,{"limit"}); limit=_limit(q)
                def read(cur):
                    if not _member(cur,mid,actor_ref):fail(403,"NOT_MEMBER")
                    cur.execute("SELECT e.id,e.meeting_id,e.title,e.starts_at,e.place,e.capacity,e.created_at,COUNT(CASE WHEN a.status='going' THEN 1 END) AS attendee_count,MAX(CASE WHEN a.consumer_ref=%s AND a.status='going' THEN 1 ELSE 0 END) AS is_attending FROM meeting_events e LEFT JOIN meeting_event_attendees a ON a.event_id=e.id WHERE e.meeting_id=%s GROUP BY e.id ORDER BY e.starts_at,e.id LIMIT %s",(actor_ref,mid,limit))
                    return 200,{"items":[{"id":int(x["id"]),"meeting_id":int(x["meeting_id"]),"title":x["title"],"starts_at":_iso(x["starts_at"]),"place":x["place"],"capacity":x["capacity"],"attendee_count":int(x["attendee_count"]),"is_attending":bool(x["is_attending"]),"created_at":_iso(x["created_at"])} for x in cur.fetchall()]}
                return _tx(handler,db_factory,lambda c,cur:read(cur))
            body=_body(handler,{"title","starts_at","place","capacity"},{"title","starts_at","place"}); title=_text(body,"title",120); starts=_dt(body["starts_at"]); place=_text(body,"place",255); cap=_positive_int(body.get("capacity"),optional=True,maximum=10000)
            key=_key(handler); req={"meeting_id":mid,"title":title,"starts_at":body["starts_at"],"place":place,"capacity":cap}
            def write(conn,cur):
                def create():
                    meeting=_meeting_exists(cur,mid,True)
                    if not _member(cur,mid,actor_ref):fail(403,"NOT_MEMBER")
                    if starts<=datetime.utcnow():fail(400,"INVALID_REQUEST")
                    if cap is not None and cap<1:fail(400,"INVALID_REQUEST")
                    cur.execute("INSERT INTO meeting_events (meeting_id,created_by_ref,title,starts_at,place,capacity,created_at) VALUES (%s,%s,%s,%s,%s,%s,UTC_TIMESTAMP())",(mid,actor_ref,title,starts,place,cap))
                    eid=cur.lastrowid
                    return 201,{"event":{"id":int(eid),"meeting_id":mid,"title":title,"starts_at":_iso(starts),"place":place,"capacity":cap,"attendee_count":0,"is_attending":False}}
                return _idempotent(cur,actor_ref,"community_event_create",key,req,create)
            return _tx(handler,db_factory,write)
        if name == "my_events":
            q=_query(query,{"limit"}); limit=_limit(q)
            def read(cur):
                cur.execute("SELECT e.id,e.meeting_id,m.title AS meeting_title,m.topic,e.title,e.starts_at,e.place,e.capacity,COUNT(CASE WHEN a.status='going' THEN 1 END) AS attendee_count,MAX(CASE WHEN a.consumer_ref=%s AND a.status='going' THEN 1 ELSE 0 END) AS is_attending FROM meeting_events e JOIN community_meetings m ON m.id=e.meeting_id JOIN community_meeting_members mm ON mm.meeting_id=m.id AND mm.consumer_ref=%s AND mm.status='active' LEFT JOIN meeting_event_attendees a ON a.event_id=e.id WHERE e.starts_at>=UTC_TIMESTAMP() GROUP BY e.id ORDER BY e.starts_at,e.id LIMIT %s",(actor_ref,actor_ref,limit))
                return 200,{"items":[{"id":int(x["id"]),"meeting_id":int(x["meeting_id"]),"meeting_title":x["meeting_title"],"topic":x["topic"],"title":x["title"],"starts_at":_iso(x["starts_at"]),"place":x["place"],"capacity":x["capacity"],"attendee_count":int(x["attendee_count"]),"is_attending":bool(x["is_attending"])} for x in cur.fetchall()]}
            return _tx(handler,db_factory,lambda c,cur:read(cur))
        if name in ("event_attend","event_unattend"):
            eid=_id(captures[0])
            if name=="event_unattend":
                def cancel(conn,cur):
                    cur.execute("UPDATE meeting_event_attendees SET status='cancelled',updated_at=UTC_TIMESTAMP() WHERE event_id=%s AND consumer_ref=%s AND status='going'",(eid,actor_ref))
                    if cur.rowcount==0:fail(404,"NOT_FOUND")
                    return 200,{"event_id":eid,"attendance":{"status":"cancelled"}}
                return _tx(handler,db_factory,cancel)
            _body(handler,set()); key=_key(handler)
            def write(conn,cur):
                def attend():
                    cur.execute("SELECT e.id,e.meeting_id,e.capacity,e.starts_at,m.recruitment_status FROM meeting_events e JOIN community_meetings m ON m.id=e.meeting_id WHERE e.id=%s FOR UPDATE",(eid,)); ev=cur.fetchone()
                    if not ev:fail(404,"NOT_FOUND")
                    if not _member(cur,int(ev["meeting_id"]),actor_ref):fail(403,"NOT_MEMBER")
                    cur.execute("SELECT status FROM meeting_event_attendees WHERE event_id=%s AND consumer_ref=%s FOR UPDATE",(eid,actor_ref)); old=cur.fetchone()
                    if old and old["status"]=="going":fail(409,"ALREADY_ATTENDING")
                    cur.execute("SELECT COUNT(*) AS n FROM meeting_event_attendees WHERE event_id=%s AND status='going'",(eid,)); n=int(cur.fetchone()["n"])
                    if ev["capacity"] is not None and n>=int(ev["capacity"]):fail(409,"EVENT_FULL")
                    cur.execute("INSERT INTO meeting_event_attendees (event_id,consumer_ref,status,created_at,updated_at) VALUES (%s,%s,'going',UTC_TIMESTAMP(),UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE status='going',updated_at=UTC_TIMESTAMP()",(eid,actor_ref))
                    return 201,{"event_id":eid,"attendance":{"status":"going"}}
                return _idempotent(cur,actor_ref,"community_event_attend",key,{"event_id":eid},attend)
            return _tx(handler,db_factory,write)
        if name == "market_items":
            q=_query(query,{"status","category","region","limit"}); limit=_limit(q)
            if q.get("status","available") not in ("available","reserved","sold","all"):fail(400,"INVALID_REQUEST")
            def read(cur):
                sql="SELECT i.*,(i.seller_ref=%s) AS is_owner FROM market_items i WHERE 1=1"; args=[actor_ref]
                st=q.get("status","available")
                if st!="all":sql+=" AND i.status=%s";args.append(st)
                if q.get("category"):sql+=" AND i.category=%s";args.append(q["category"])
                if q.get("region"):sql+=" AND i.region_label=%s";args.append(q["region"])
                sql+=" ORDER BY i.created_at DESC,i.id DESC LIMIT %s";args.append(limit);cur.execute(sql,tuple(args))
                return 200,{"items":[_clean(x) for x in cur.fetchall()]}
            return _tx(handler,db_factory,lambda c,cur:read(cur))
        if name == "market_create":
            body=_body(handler,{"title","category","description","price","region_label"},{"title","category","description","price","region_label"}); title=_text(body,"title",120,2); category=_text(body,"category",60); description=_text(body,"description",4000,minimum=0); price=_positive_int(body["price"]); region=_text(body,"region_label",80)
            key=_key(handler); req={"title":title,"category":category,"description":description,"price":price,"region_label":region}
            def write(conn,cur):
                def create():
                    cur.execute("INSERT INTO market_items (seller_ref,title,category,description,price,region_label,status,version,created_at,updated_at) VALUES (%s,%s,%s,%s,%s,%s,'available',1,UTC_TIMESTAMP(),UTC_TIMESTAMP())",(actor_ref,title,category,description,price,region)); iid=cur.lastrowid
                    cur.execute("SELECT i.*,(i.seller_ref=%s) AS is_owner FROM market_items i WHERE i.id=%s",(actor_ref,iid))
                    return 201,{"item":_clean(cur.fetchone())}
                return _idempotent(cur,actor_ref,"community_market_create",key,req,create)
            return _tx(handler,db_factory,write)
        if name == "market_detail":
            iid=_id(captures[0])
            def read(cur):
                cur.execute("SELECT i.*,(i.seller_ref=%s) AS is_owner FROM market_items i WHERE i.id=%s",(actor_ref,iid));row=cur.fetchone()
                if not row:fail(404,"NOT_FOUND")
                return 200,{"item":_clean(row)}
            return _tx(handler,db_factory,lambda c,cur:read(cur))
        if name == "market_status":
            iid=_id(captures[0]); body=_body(handler,{"status","expected_version"},{"status","expected_version"}); dest=body["status"]
            if dest not in ("available","reserved","sold") or isinstance(body["expected_version"],bool) or not isinstance(body["expected_version"],int) or body["expected_version"]<1:fail(400,"INVALID_REQUEST")
            key=_key(handler);req={"item_id":iid,**body}
            def write(conn,cur):
                def change():
                    cur.execute("SELECT * FROM market_items WHERE id=%s FOR UPDATE",(iid,));row=cur.fetchone()
                    if not row:fail(404,"NOT_FOUND")
                    if row["seller_ref"]!=actor_ref:fail(403,"FORBIDDEN")
                    allowed={"available":{"reserved","sold"},"reserved":{"available","sold"},"sold":set()}
                    if row["version"]!=body["expected_version"]:fail(409,"CONFLICT")
                    if dest not in allowed[row["status"]]:fail(409,"INVALID_STATUS_TRANSITION")
                    cur.execute("UPDATE market_items SET status=%s,version=version+1,updated_at=UTC_TIMESTAMP() WHERE id=%s AND version=%s",(dest,iid,body["expected_version"]))
                    if dest=="sold":cur.execute("UPDATE community_chat_rooms SET status='closed',updated_at=UTC_TIMESTAMP() WHERE market_item_id=%s AND status='open'",(iid,))
                    cur.execute("SELECT i.*,(i.seller_ref=%s) AS is_owner FROM market_items i WHERE i.id=%s",(actor_ref,iid))
                    return 200,{"item":_clean(cur.fetchone())}
                return _idempotent(cur,actor_ref,"community_market_status",key,req,change)
            return _tx(handler,db_factory,write)
        if name in ("meeting_chat_create","market_chat_create"):
            target=_id(captures[0]); _body(handler,set()); key=_key(handler)
            def write(conn,cur):
                def create():
                    if name=="meeting_chat_create":
                        meeting=_meeting_exists(cur,target,True)
                        if not _member(cur,target,actor_ref):fail(403,"NOT_MEMBER")
                        cur.execute("SELECT id,status FROM community_chat_rooms WHERE meeting_id=%s AND room_type='meeting'",(target,));row=cur.fetchone()
                        if row:
                            if row["status"]!="open":fail(409,"INVALID_STATUS_TRANSITION")
                            return 200,{"room":{"id":int(row["id"]),"meeting_id":target,"room_type":"meeting","status":row["status"]}}
                        cur.execute("INSERT INTO community_chat_rooms (room_type,meeting_id,market_item_id,buyer_ref,seller_ref,status,created_by_ref,created_at,updated_at) VALUES ('meeting',%s,NULL,NULL,NULL,'open',%s,UTC_TIMESTAMP(),UTC_TIMESTAMP())",(target,actor_ref))
                        rid=cur.lastrowid
                    else:
                        cur.execute("SELECT id,seller_ref,status FROM market_items WHERE id=%s FOR UPDATE",(target,));item=cur.fetchone()
                        if not item:fail(404,"NOT_FOUND")
                        if item["seller_ref"]==actor_ref:fail(403,"FORBIDDEN")
                        if item["status"]=="sold":fail(409,"INVALID_STATUS_TRANSITION")
                        cur.execute("SELECT id,status FROM community_chat_rooms WHERE market_item_id=%s AND buyer_ref=%s AND seller_ref=%s",(target,actor_ref,item["seller_ref"]));row=cur.fetchone()
                        if row:
                            if row["status"]!="open":fail(409,"INVALID_STATUS_TRANSITION")
                            return 200,{"room":{"id":int(row["id"]),"market_item_id":target,"room_type":"market","status":row["status"]}}
                        cur.execute("INSERT INTO community_chat_rooms (room_type,meeting_id,market_item_id,buyer_ref,seller_ref,status,created_by_ref,created_at,updated_at) VALUES ('market',NULL,%s,%s,%s,'open',%s,UTC_TIMESTAMP(),UTC_TIMESTAMP())",(target,actor_ref,item["seller_ref"],actor_ref));rid=cur.lastrowid
                    return 201,{"room":{"id":int(rid),"meeting_id":target if name=="meeting_chat_create" else None,"market_item_id":target if name=="market_chat_create" else None,"room_type":"meeting" if name=="meeting_chat_create" else "market","status":"open"}}
                return _idempotent(cur,actor_ref,"community_chat_room_create",key,{"type":name,"target_id":target},create)
            return _tx(handler,db_factory,write)
        if name == "rooms":
            q=_query(query,{"type","status","limit"});limit=_limit(q); typ=q.get("type"); status=q.get("status","open")
            if typ not in (None,"meeting","market") or status not in ("open","closed","all"):fail(400,"INVALID_REQUEST")
            def read(cur):
                sql="SELECT r.*,m.title AS meeting_title,i.title AS market_title FROM community_chat_rooms r LEFT JOIN community_meetings m ON m.id=r.meeting_id LEFT JOIN market_items i ON i.id=r.market_item_id WHERE ((r.room_type='meeting' AND EXISTS (SELECT 1 FROM community_meeting_members mm WHERE mm.meeting_id=r.meeting_id AND mm.consumer_ref=%s AND mm.status='active')) OR (r.room_type='market' AND (r.buyer_ref=%s OR r.seller_ref=%s)))";args=[actor_ref,actor_ref,actor_ref]
                if typ:sql+=" AND r.room_type=%s";args.append(typ)
                if status!="all":sql+=" AND r.status=%s";args.append(status)
                sql+=" ORDER BY COALESCE(r.updated_at,r.created_at) DESC,r.id DESC LIMIT %s";args.append(limit);cur.execute(sql,tuple(args))
                return 200,{"items":[_room_obj(cur,row,actor_ref) for row in cur.fetchall()]}
            return _tx(handler,db_factory,lambda c,cur:read(cur))
        if name == "room_detail":
            rid=_id(captures[0])
            def read(cur):
                room=_room_access(cur,rid,actor_ref);cur.execute("SELECT r.*,m.title AS meeting_title,i.title AS market_title FROM community_chat_rooms r LEFT JOIN community_meetings m ON m.id=r.meeting_id LEFT JOIN market_items i ON i.id=r.market_item_id WHERE r.id=%s",(rid,));return 200,{"room":_room_obj(cur,cur.fetchone(),actor_ref)}
            return _tx(handler,db_factory,lambda c,cur:read(cur))
        if name in ("messages","message_create","read_state","room_close"):
            rid=_id(captures[0])
            if name=="messages":
                q=_query(query,{"limit"});limit=_limit(q)
                def read(cur):
                    _room_access(cur,rid,actor_ref);cur.execute("SELECT id,room_id,sender_ref,body,created_at FROM community_chat_messages WHERE room_id=%s ORDER BY id DESC LIMIT %s",(rid,limit));rows=cur.fetchall();rows.reverse();return 200,{"items":[{"id":int(m["id"]),"room_id":int(m["room_id"]),"is_me":m["sender_ref"]==actor_ref,"body":m["body"],"created_at":_iso(m["created_at"])} for m in rows]}
                return _tx(handler,db_factory,lambda c,cur:read(cur))
            if name=="message_create":
                body=_body(handler,{"body"},{"body"});text=_text(body,"body",4000);key=_key(handler)
                def write(conn,cur):
                    def send():
                        room=_room_access(cur,rid,actor_ref,True)
                        if room["status"]!="open":fail(409,"INVALID_STATUS_TRANSITION")
                        cur.execute("INSERT INTO community_chat_messages (room_id,sender_ref,body,created_at) VALUES (%s,%s,%s,UTC_TIMESTAMP())",(rid,actor_ref,text));mid=cur.lastrowid
                        cur.execute("UPDATE community_chat_rooms SET updated_at=UTC_TIMESTAMP() WHERE id=%s",(rid,))
                        cur.execute("SELECT id,room_id,sender_ref,body,created_at FROM community_chat_messages WHERE id=%s",(mid,));msg=cur.fetchone()
                        return 201,{"message":{"id":int(msg["id"]),"room_id":int(msg["room_id"]),"is_me":True,"body":msg["body"],"created_at":_iso(msg["created_at"])}}
                    return _idempotent(cur,actor_ref,"community_chat_message",key,{"room_id":rid,"body":text},send)
                return _tx(handler,db_factory,write)
            if name=="read_state":
                body=_body(handler,{"through_message_id"},{"through_message_id"});mid=_id(body["through_message_id"])
                def write(conn,cur):
                    _room_access(cur,rid,actor_ref)
                    cur.execute("SELECT id FROM community_chat_messages WHERE id=%s AND room_id=%s",(mid,rid))
                    if not cur.fetchone():fail(404,"NOT_FOUND")
                    cur.execute("INSERT INTO community_chat_reads (room_id,consumer_ref,last_read_message_id,read_at) VALUES (%s,%s,%s,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE last_read_message_id=GREATEST(last_read_message_id,VALUES(last_read_message_id)),read_at=UTC_TIMESTAMP()",(rid,actor_ref,mid))
                    return 200,{"room_id":rid,"last_read_message_id":mid}
                return _tx(handler,db_factory,write)
            _body(handler,set())
            def close(conn,cur):
                room=_room_access(cur,rid,actor_ref,True)
                if room["room_type"]=="meeting":
                    meeting=_meeting_exists(cur,int(room["meeting_id"]))
                    if meeting["owner_ref"]!=actor_ref:fail(403,"FORBIDDEN")
                elif room["seller_ref"]!=actor_ref:fail(403,"FORBIDDEN")
                cur.execute("UPDATE community_chat_rooms SET status='closed',updated_at=UTC_TIMESTAMP() WHERE id=%s",(rid,))
                return 200,{"room_id":rid,"status":"closed"}
            return _tx(handler,db_factory,close)
    except ApiError as exc:
        handler.send_json(exc.status, {"error": {"code": exc.code, "message": MESSAGES.get(exc.code, MESSAGES["INVALID_REQUEST"])}})
        return True
    except Exception:
        handler.send_json(500, {"error": {"code": "DATABASE_ERROR", "message": MESSAGES["DATABASE_ERROR"]}})
        return True
    return False
