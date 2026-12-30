"""Additive merchant extension API routes.

This module is dispatched by the existing merchant HTTP handler and deliberately
contains no listener, logging, or legacy coupon behavior.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation

MAX_LIST = 100
MAX_BODY_TEXT = 4000


class _ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message


def _fail(status, code, message):
    raise _ApiError(status, code, message)


def _send(handler, status, payload):
    handler.send_json(status, payload)
    return True


def _error(handler, status, code, message):
    return _send(handler, status, {"error": {"code": code, "message": message}})


def _one(query, name, default=None):
    value = query.get(name, default) if isinstance(query, dict) else default
    if isinstance(value, (list, tuple)):
        return value[0] if value else default
    return value


def _limit(query, default=50):
    raw = _one(query, "limit", str(default))
    try:
        value = int(raw)
    except (TypeError, ValueError):
        _fail(400, "INVALID_REQUEST", "limit must be an integer from 1 to 100.")
    if value < 1 or value > MAX_LIST:
        _fail(400, "INVALID_REQUEST", "limit must be an integer from 1 to 100.")
    return value


def _id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", value):
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _uuid_header(handler):
    raw = handler.headers.get("Idempotency-Key", "")
    try:
        parsed = uuid.UUID(raw)
    except (ValueError, AttributeError, TypeError):
        _fail(400, "INVALID_IDEMPOTENCY_KEY", "A UUID Idempotency-Key is required.")
    if str(parsed) != raw.lower():
        _fail(400, "INVALID_IDEMPOTENCY_KEY", "A UUID Idempotency-Key is required.")
    return str(parsed)


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _request_hash(value):
    secret = os.environ.get("MERCHANT_JWT_SECRET", "")
    if len(secret.encode("utf-8")) < 32:
        _fail(503, "SERVICE_UNAVAILABLE", "The requested operation is unavailable.")
    return hmac.new(secret.encode("utf-8"), b"extension-idempotency-v1\0" + _canonical(value), hashlib.sha256).hexdigest()


def _json_safe(value):
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, datetime):
        # MySQL DATETIME fields in this service are UTC-naive.
        return (value.replace(tzinfo=timezone.utc).astimezone(timezone(timedelta(hours=9)))).isoformat(timespec="seconds")
    if isinstance(value, Decimal):
        return float(value)
    return value


def _parse_datetime(value, field, nullable=True):
    if value is None and nullable:
        return None
    if not isinstance(value, str) or len(value) > 40:
        _fail(400, "INVALID_REQUEST", field + " must be an RFC3339 timestamp.")
    try:
        text = value[:-1] + "+00:00" if value.endswith("Z") else value
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            _fail(400, "INVALID_REQUEST", field + " must include a timezone.")
        return parsed.astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError):
        _fail(400, "INVALID_REQUEST", field + " must be an RFC3339 timestamp.")


def _text(body, key, maximum, required=True, allow_empty=False):
    value = body.get(key)
    if not isinstance(value, str):
        if not required and value is None:
            return None
        _fail(400, "INVALID_REQUEST", key + " is required.")
    value = value.strip()
    if len(value) > maximum or (not allow_empty and not value):
        _fail(400, "INVALID_REQUEST", key + " has an invalid length.")
    return value


def _object(handler):
    body = handler.read_json(required=True)
    if not isinstance(body, dict):
        _fail(400, "INVALID_REQUEST", "A JSON object is required.")
    return body


def _merchant(handler, actor, body=None):
    if not isinstance(actor, dict) or not actor.get("merchant_ref"):
        _fail(401, "AUTH_REQUIRED", "A valid merchant access token is required.")
    ref = str(actor["merchant_ref"])
    supplied = handler.headers.get("X-Merchant-Ref")
    if supplied is not None and supplied.strip() != ref:
        _fail(403, "STORE_ACCESS_DENIED", "Store access denied.")
    if body is not None and "merchant_ref" in body:
        candidate = body.get("merchant_ref")
        if not isinstance(candidate, str) or candidate.strip() != ref:
            _fail(403, "STORE_ACCESS_DENIED", "Store access denied.")
    return ref


def _cursor(conn, dictionary=True):
    return conn.cursor(dictionary=dictionary)


def _commit(conn):
    conn.commit()


def _rollback(conn):
    try:
        conn.rollback()
    except Exception:
        pass


def _run_idempotent(conn, cur, operation, actor_ref, key, request, callback):
    """Reserve a stable key and commit response with all callback writes."""
    fingerprint = _request_hash(request)
    cur.execute(
        "INSERT INTO extension_idempotency_keys "
        "(operation,actor_ref,idempotency_key,request_hash,response_status,response_json,expires_at) "
        "VALUES (%s,%s,%s,%s,NULL,NULL,UTC_TIMESTAMP()+INTERVAL 24 HOUR) "
        "ON DUPLICATE KEY UPDATE id=LAST_INSERT_ID(id)",
        (operation, actor_ref, key, fingerprint),
    )
    cur.execute(
        "SELECT id,request_hash,response_status,response_json FROM extension_idempotency_keys "
        "WHERE operation=%s AND actor_ref=%s AND idempotency_key=%s FOR UPDATE",
        (operation, actor_ref, key),
    )
    row = cur.fetchone()
    if not hmac.compare_digest(str(row["request_hash"]), fingerprint):
        _rollback(conn)
        _fail(409, "IDEMPOTENCY_KEY_REUSED", "Idempotency-Key was used for a different request.")
    if row["response_status"] is not None:
        payload = json.loads(row["response_json"])
        status = int(row["response_status"])
        _commit(conn)
        return status, payload
    status, payload = callback()
    payload = _json_safe(payload)
    cur.execute(
        "UPDATE extension_idempotency_keys SET response_status=%s,response_json=%s "
        "WHERE id=%s AND response_status IS NULL",
        (status, json.dumps(payload, ensure_ascii=False, separators=(",", ":")), row["id"]),
    )
    _commit(conn)
    return status, payload


def _transaction(handler, db_factory, callback):
    conn = None
    try:
        conn = db_factory()
        cur = _cursor(conn)
        status, payload = callback(conn, cur)
        _commit(conn)
        try:
            cur.close()
        except Exception:
            pass
        conn.close()
        return _send(handler, status, _json_safe(payload))
    except _ApiError as exc:
        if conn:
            _rollback(conn)
            try:
                conn.close()
            except Exception:
                pass
        return _error(handler, exc.status, exc.code, exc.message)
    except Exception:
        if conn:
            _rollback(conn)
            try:
                conn.close()
            except Exception:
                pass
        return _error(handler, 500, "DATABASE_ERROR", "Database operation failed.")


def _dict_rows(cur):
    rows = cur.fetchall()
    return [_json_safe(dict(row)) for row in rows]


def _campaign_obj(row):
    return {"id": row["id"], "title": row["title"], "body": row["body"],
            "linked_coupon_id": row["linked_coupon_id"],
            "community_placement": row["community_placement"],
            "linked_meeting_id": row["linked_meeting_id"], "status": row["status"],
            "starts_at": _json_safe(row["starts_at"]), "ends_at": _json_safe(row["ends_at"]),
            "version": row["version"], "created_at": _json_safe(row["created_at"]),
            "updated_at": _json_safe(row["updated_at"])}


def _campaign_get(cur, campaign_id, ref, lock=False):
    cur.execute(
        "SELECT id,title,body,linked_coupon_id,community_placement,linked_meeting_id,status,starts_at,ends_at,version,created_at,updated_at "
        "FROM campaigns WHERE id=%s AND merchant_ref=%s AND deleted_at IS NULL" + (" FOR UPDATE" if lock else ""),
        (campaign_id, ref),
    )
    return cur.fetchone()


def _validate_community_placement(cur, merchant_ref, placement, meeting_id):
    if placement not in ("none", "meeting_feed", "meeting_detail"):
        _fail(400, "INVALID_REQUEST", "community_placement is invalid.")
    if placement == "meeting_detail":
        if isinstance(meeting_id, bool) or not isinstance(meeting_id, int) or meeting_id < 1:
            _fail(400, "INVALID_REQUEST", "linked_meeting_id is required for meeting_detail placement.")
        cur.execute("SELECT partner_merchant_ref FROM community_meetings WHERE id=%s", (meeting_id,))
        meeting = cur.fetchone()
        if not meeting:
            _fail(404, "NOT_FOUND", "Community meeting was not found.")
        if meeting["partner_merchant_ref"] != merchant_ref:
            _fail(403, "COMMUNITY_PLACEMENT_DENIED", "The meeting has not authorized this merchant.")
    elif meeting_id is not None:
        _fail(400, "INVALID_REQUEST", "linked_meeting_id is allowed only for meeting_detail placement.")


def _campaign_audit(cur, campaign_id, ref, actor_ref, action, version):
    cur.execute(
        "INSERT INTO campaign_audit_events (campaign_id,merchant_ref,action,actor_ref,version) VALUES (%s,%s,%s,%s,%s)",
        (campaign_id, ref, action, actor_ref, version),
    )


def _valid_ref(value):
    return isinstance(value, str) and 1 <= len(value) <= 64


def _dispatch_campaigns(handler, method, path, query, actor, db_factory):
    ref = _merchant(handler, actor)
    match = re.fullmatch(r"/api/merchant/campaigns(?:/([0-9]+)(?:/(publish|end|copy|ad-spend))?)?", path)
    if not match:
        return False
    cid = _id(match.group(1)) if match.group(1) else None
    action = match.group(2)
    if match.group(1) and cid is None:
        _fail(404, "NOT_FOUND", "Campaign was not found.")
    if method == "GET" and not match.group(1):
        status_filter = _one(query, "status")
        if status_filter not in (None, "", "draft", "published", "ended", "deleted"):
            _fail(400, "INVALID_REQUEST", "status is invalid.")
        limit = _limit(query)
        def read(conn, cur):
            sql = ("SELECT id,title,body,linked_coupon_id,community_placement,linked_meeting_id,status,starts_at,ends_at,version,created_at,updated_at "
                   "FROM campaigns WHERE merchant_ref=%s AND deleted_at IS NULL")
            params = [ref]
            if status_filter:
                sql += " AND status=%s"
                params.append(status_filter)
            sql += " ORDER BY id DESC LIMIT %s"
            params.append(limit)
            cur.execute(sql, tuple(params))
            items = [_campaign_obj(row) for row in cur.fetchall()]
            return 200, {"items": items, "campaigns": items}
        return _transaction(handler, db_factory, read)
    if method == "GET" and cid is not None and action is None:
        def read(conn, cur):
            row = _campaign_get(cur, cid, ref)
            if not row:
                _fail(404, "NOT_FOUND", "Campaign was not found.")
            return 200, {"campaign": _campaign_obj(row)}
        return _transaction(handler, db_factory, read)
    if method == "POST" and not match.group(1):
        body = _object(handler); _merchant(handler, actor, body)
        title = _text(body, "title", 120); content = _text(body, "body", 20000, allow_empty=True)
        linked = body.get("linked_coupon_id")
        if linked is not None and (isinstance(linked, bool) or not isinstance(linked, int) or linked < 1):
            _fail(400, "INVALID_REQUEST", "linked_coupon_id must be a positive integer or null.")
        placement = body.get("community_placement", "none")
        meeting_id = body.get("linked_meeting_id")
        if meeting_id is not None and (isinstance(meeting_id, bool) or not isinstance(meeting_id, int) or meeting_id < 1):
            _fail(400, "INVALID_REQUEST", "linked_meeting_id must be a positive integer or null.")
        starts = _parse_datetime(body.get("starts_at"), "starts_at")
        ends = _parse_datetime(body.get("ends_at"), "ends_at")
        key = _uuid_header(handler); req = {"title": title, "body": content, "linked_coupon_id": linked, "community_placement": placement, "linked_meeting_id": meeting_id, "starts_at": body.get("starts_at"), "ends_at": body.get("ends_at")}
        def write(conn, cur):
            def create():
                _validate_community_placement(cur, ref, placement, meeting_id)
                cur.execute("INSERT INTO campaigns (merchant_ref,title,body,linked_coupon_id,community_placement,linked_meeting_id,status,starts_at,ends_at,version,created_at,updated_at) VALUES (%s,%s,%s,%s,%s,%s,'draft',%s,%s,1,UTC_TIMESTAMP(),UTC_TIMESTAMP())", (ref,title,content,linked,placement,meeting_id,starts,ends))
                new_id = cur.lastrowid
                _campaign_audit(cur,new_id,ref,str(actor.get("auth_id", ref)),"created",1)
                row = _campaign_get(cur,new_id,ref)
                return 201,{"campaign":_campaign_obj(row)}
            return _run_idempotent(conn,cur,"merchant_campaign_create",ref,key,req,create)
        return _transaction(handler,db_factory,write)
    if method == "PATCH" and cid is not None and action is None:
        body = _object(handler); _merchant(handler, actor, body)
        allowed = {"title","body","linked_coupon_id","community_placement","linked_meeting_id","starts_at","ends_at","expected_version"}
        if set(body) - allowed or "expected_version" not in body or not isinstance(body["expected_version"],int) or isinstance(body["expected_version"],bool) or body["expected_version"] < 1:
            _fail(400,"INVALID_REQUEST","Editable fields and expected_version are required.")
        if not (set(body) & (allowed - {"expected_version"})):
            _fail(400,"INVALID_REQUEST","At least one editable field is required.")
        values={}
        for k in ("title","body"):
            if k in body: values[k]=_text(body,k,120 if k=="title" else 20000,allow_empty=(k=="body"))
        if "linked_coupon_id" in body:
            linked=body["linked_coupon_id"]
            if linked is not None and (isinstance(linked,bool) or not isinstance(linked,int) or linked<1): _fail(400,"INVALID_REQUEST","linked_coupon_id must be a positive integer or null.")
            values["linked_coupon_id"]=linked
        if "community_placement" in body:
            if body["community_placement"] not in ("none", "meeting_feed", "meeting_detail"):
                _fail(400,"INVALID_REQUEST","community_placement is invalid.")
            values["community_placement"] = body["community_placement"]
        if "linked_meeting_id" in body:
            meeting_id=body["linked_meeting_id"]
            if meeting_id is not None and (isinstance(meeting_id,bool) or not isinstance(meeting_id,int) or meeting_id<1): _fail(400,"INVALID_REQUEST","linked_meeting_id must be a positive integer or null.")
            values["linked_meeting_id"] = meeting_id
        for k in ("starts_at","ends_at"):
            if k in body: values[k]=_parse_datetime(body[k],k)
        key=_uuid_header(handler); req={k:body[k] for k in sorted(body)}
        def write(conn,cur):
            def change():
                row=_campaign_get(cur,cid,ref,True)
                if not row: _fail(404,"NOT_FOUND","Campaign was not found.")
                if row["status"]!="draft": _fail(409,"INVALID_STATUS","Only draft campaigns can be edited.")
                if row["version"]!=body["expected_version"]: _fail(409,"VERSION_CONFLICT","Campaign version does not match.")
                candidate_placement=values.get("community_placement",row["community_placement"])
                candidate_meeting=values.get("linked_meeting_id",row["linked_meeting_id"])
                _validate_community_placement(cur,ref,candidate_placement,candidate_meeting)
                sets=[]; params=[]
                for k,v in values.items(): sets.append(k+"=%s"); params.append(v)
                sets += ["version=version+1","updated_at=UTC_TIMESTAMP()"]
                params += [cid,ref,body["expected_version"]]
                cur.execute("UPDATE campaigns SET "+",".join(sets)+" WHERE id=%s AND merchant_ref=%s AND version=%s AND deleted_at IS NULL",tuple(params))
                if cur.rowcount!=1: _fail(409,"VERSION_CONFLICT","Campaign version does not match.")
                _campaign_audit(cur,cid,ref,str(actor.get("auth_id",ref)),"updated",body["expected_version"]+1)
                return 200,{"campaign":_campaign_obj(_campaign_get(cur,cid,ref))}
            return _run_idempotent(conn,cur,"merchant_campaign_patch",ref,key,req,change)
        return _transaction(handler,db_factory,write)
    if method == "DELETE" and cid is not None and action is None:
        key = _uuid_header(handler)
        def delete(conn,cur):
            def remove():
                row=_campaign_get(cur,cid,ref,True)
                if not row: _fail(404,"NOT_FOUND","Campaign was not found.")
                cur.execute("UPDATE campaigns SET status='deleted',deleted_at=UTC_TIMESTAMP(),version=version+1,updated_at=UTC_TIMESTAMP() WHERE id=%s AND merchant_ref=%s AND deleted_at IS NULL",(cid,ref))
                _campaign_audit(cur,cid,ref,str(actor.get("auth_id",ref)),"deleted",row["version"]+1)
                return 200,{"id":cid,"status":"deleted","version":row["version"]+1}
            return _run_idempotent(conn,cur,"merchant_campaign_delete",ref,key,{"campaign_id":cid},remove)
        return _transaction(handler,db_factory,delete)
    if method == "POST" and cid is not None and action in ("publish","end","copy"):
        body=_object(handler); _merchant(handler,actor,body)
        if action=="copy":
            if set(body)-{"title","body"}: _fail(400,"INVALID_REQUEST","Only title and body overrides are accepted.")
            overrides={}
            if "title" in body: overrides["title"]=_text(body,"title",120)
            if "body" in body: overrides["body"]=_text(body,"body",20000,allow_empty=True)
        elif body: _fail(400,"INVALID_REQUEST","An empty JSON object is required.")
        key=_uuid_header(handler); req={"campaign_id":cid,"action":action,"body":body}
        def write(conn,cur):
            def transition():
                row=_campaign_get(cur,cid,ref,True)
                if not row: _fail(404,"NOT_FOUND","Campaign was not found.")
                actor_ref=str(actor.get("auth_id",ref))
                if action=="copy":
                    _validate_community_placement(cur,ref,row["community_placement"],row["linked_meeting_id"])
                    cur.execute("INSERT INTO campaigns (merchant_ref,title,body,linked_coupon_id,community_placement,linked_meeting_id,status,starts_at,ends_at,version,created_at,updated_at) VALUES (%s,%s,%s,%s,%s,%s,'draft',%s,%s,1,UTC_TIMESTAMP(),UTC_TIMESTAMP())",(ref,overrides.get("title",row["title"]),overrides.get("body",row["body"]),row["linked_coupon_id"],row["community_placement"],row["linked_meeting_id"],row["starts_at"],row["ends_at"]))
                    new_id=cur.lastrowid; _campaign_audit(cur,new_id,ref,actor_ref,"copied",1)
                    return 201,{"campaign":_campaign_obj(_campaign_get(cur,new_id,ref))}
                expected="draft" if action=="publish" else "published"; new_status="published" if action=="publish" else "ended"
                if row["status"]!=expected: _fail(409,"INVALID_STATUS","Campaign cannot make this state transition.")
                cur.execute("UPDATE campaigns SET status=%s,version=version+1,updated_at=UTC_TIMESTAMP() WHERE id=%s AND merchant_ref=%s AND status=%s AND deleted_at IS NULL",(new_status,cid,ref,expected))
                if cur.rowcount!=1: _fail(409,"INVALID_STATUS","Campaign cannot make this state transition.")
                _campaign_audit(cur,cid,ref,actor_ref,action,row["version"]+1)
                return 200,{"campaign":_campaign_obj(_campaign_get(cur,cid,ref))}
            return _run_idempotent(conn,cur,"merchant_campaign_"+action,ref,key,req,transition)
        return _transaction(handler,db_factory,write)
    if method=="POST" and cid is not None and action=="ad-spend":
        body=_object(handler); _merchant(handler,actor,body)
        amount=body.get("amount")
        if isinstance(amount,bool) or not isinstance(amount,int) or amount<=0: _fail(400,"INVALID_REQUEST","amount must be a positive integer KRW amount.")
        key=_uuid_header(handler); req={"campaign_id":cid,"amount":amount}
        def write(conn,cur):
            def spend():
                row=_campaign_get(cur,cid,ref,True)
                if not row: _fail(404,"NOT_FOUND","Campaign was not found.")
                if row["status"]!="published": _fail(409,"INVALID_STATUS","Ad spend requires a published campaign.")
                cur.execute("SELECT balance FROM wallet_accounts WHERE owner_role='merchant' AND owner_ref=%s FOR UPDATE",(ref,))
                wallet=cur.fetchone()
                if not wallet or wallet["balance"]<amount: _fail(409,"INSUFFICIENT_FUNDS","Wallet balance is insufficient.")
                cur.execute("UPDATE wallet_accounts SET balance=balance-%s,updated_at=UTC_TIMESTAMP() WHERE owner_role='merchant' AND owner_ref=%s AND balance>=%s",(amount,ref,amount))
                if cur.rowcount!=1: _fail(409,"INSUFFICIENT_FUNDS","Wallet balance is insufficient.")
                cur.execute("INSERT INTO wallet_ledger (owner_role,owner_ref,amount,currency,entry_type,reference_id,idempotency_key) VALUES ('merchant',%s,%s,'KRW','campaign_ad_spend',%s,%s)",(ref,-amount,str(cid),key))
                cur.execute("SELECT balance FROM wallet_accounts WHERE owner_role='merchant' AND owner_ref=%s",(ref,))
                return 200,{"campaign_id":cid,"amount":-amount,"wallet":{"balance":cur.fetchone()["balance"]}}
            return _run_idempotent(conn,cur,"merchant_campaign_ad_spend",ref,key,req,spend)
        return _transaction(handler,db_factory,write)
    return False


def _dispatch_chat(handler,method,path,query,actor,db_factory):
    ref=_merchant(handler,actor)
    m=re.fullmatch(r"/api/merchant/conversations(?:/([0-9]+)(?:/(messages|read-state))?)?",path)
    if not m: return False
    cid=_id(m.group(1)) if m.group(1) else None; sub=m.group(2)
    if m.group(1) and cid is None: _fail(404,"NOT_FOUND","Conversation was not found.")
    if method=="GET" and not m.group(1):
        limit=_limit(query)
        def read(conn,cur):
            cur.execute("SELECT id,consumer_ref,merchant_ref,status,last_message_at,created_at,updated_at FROM chat_conversations WHERE merchant_ref=%s ORDER BY COALESCE(last_message_at,created_at) DESC,id DESC LIMIT %s",(ref,limit))
            items=_dict_rows(cur)
            return 200,{"items":items,"conversations":items}
        return _transaction(handler,db_factory,read)
    if method=="GET" and cid and sub is None:
        def read(conn,cur):
            cur.execute("SELECT id,consumer_ref,merchant_ref,status,last_message_at,created_at,updated_at FROM chat_conversations WHERE id=%s AND merchant_ref=%s",(cid,ref)); row=cur.fetchone()
            if not row: _fail(404,"NOT_FOUND","Conversation was not found.")
            return 200,{"conversation":_json_safe(dict(row))}
        return _transaction(handler,db_factory,read)
    if method=="GET" and cid and sub=="messages":
        limit=_limit(query)
        def read(conn,cur):
            cur.execute("SELECT id FROM chat_conversations WHERE id=%s AND merchant_ref=%s",(cid,ref))
            if not cur.fetchone(): _fail(404,"NOT_FOUND","Conversation was not found.")
            cur.execute("SELECT m.id,m.conversation_id,m.sender_role,m.sender_ref,m.body,m.created_at FROM chat_messages m JOIN chat_conversations c ON c.id=m.conversation_id WHERE m.conversation_id=%s AND c.merchant_ref=%s ORDER BY m.id DESC LIMIT %s",(cid,ref,limit))
            messages=_dict_rows(cur); messages.reverse()
            return 200,{"messages":messages}
        return _transaction(handler,db_factory,read)
    if method=="POST" and cid and sub in ("messages","read-state"):
        body=_object(handler); _merchant(handler,actor,body)
        if sub=="messages":
            if set(body)!={"body"}: _fail(400,"INVALID_REQUEST","body is required.")
            text=_text(body,"body",MAX_BODY_TEXT)
        else:
            if set(body)!={"through_message_id"}: _fail(400,"INVALID_REQUEST","through_message_id is required.")
            mid=body["through_message_id"]
            if isinstance(mid,bool) or not isinstance(mid,int) or mid<1: _fail(400,"INVALID_REQUEST","through_message_id must be a positive integer.")
        key=_uuid_header(handler) if sub=="messages" else None
        def write(conn,cur):
            cur.execute("SELECT id,status FROM chat_conversations WHERE id=%s AND merchant_ref=%s FOR UPDATE",(cid,ref)); conversation=cur.fetchone()
            if not conversation: _fail(404,"NOT_FOUND","Conversation was not found.")
            if sub=="messages":
                if conversation["status"]!="open": _fail(409,"INVALID_STATUS","Conversation is closed.")
                def send():
                    cur.execute("INSERT INTO chat_messages (conversation_id,sender_role,sender_ref,body,created_at) VALUES (%s,'merchant',%s,%s,UTC_TIMESTAMP())",(cid,str(actor.get("auth_id",ref)),text))
                    mid=cur.lastrowid
                    cur.execute("UPDATE chat_conversations SET last_message_at=UTC_TIMESTAMP(),updated_at=UTC_TIMESTAMP() WHERE id=%s AND merchant_ref=%s",(cid,ref))
                    cur.execute("SELECT id,conversation_id,sender_role,sender_ref,body,created_at FROM chat_messages WHERE id=%s AND conversation_id=%s",(mid,cid))
                    return 201,{"message":_json_safe(dict(cur.fetchone()))}
                return _run_idempotent(conn,cur,"merchant_chat_message",ref,key,{"conversation_id":cid,"body":text},send)
            cur.execute("SELECT m.id FROM chat_messages m JOIN chat_conversations c ON c.id=m.conversation_id WHERE m.id=%s AND m.conversation_id=%s AND c.merchant_ref=%s",(mid,cid,ref))
            if not cur.fetchone(): _fail(404,"NOT_FOUND","Message was not found.")
            cur.execute("INSERT INTO chat_participant_reads (conversation_id,participant_role,participant_ref,last_read_message_id,read_at) VALUES (%s,'merchant',%s,%s,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE last_read_message_id=GREATEST(COALESCE(last_read_message_id,0),VALUES(last_read_message_id)),read_at=UTC_TIMESTAMP()",(cid,ref,mid))
            return 200,{"conversation_id":cid,"last_read_message_id":mid}
        return _transaction(handler,db_factory,write)
    return False


def _dispatch_reservations(handler,method,path,query,actor,db_factory):
    ref=_merchant(handler,actor)
    m=re.fullmatch(r"/api/merchant/reservations(?:/([0-9]+)(?:/status)?)?",path)
    if not m:return False
    rid=_id(m.group(1)) if m.group(1) else None
    if m.group(1) and rid is None:_fail(404,"NOT_FOUND","Reservation was not found.")
    if method=="GET" and not m.group(1):
        status=_one(query,"status")
        allowed={"pending","approved","rejected","visited","no_show","cancelled"}
        if status not in (None,"") and status not in allowed:_fail(400,"INVALID_REQUEST","status is invalid.")
        limit=_limit(query)
        def read(conn,cur):
            sql="SELECT id,consumer_ref,merchant_ref,appointment_at,party_size,note,status,version,created_at,updated_at FROM reservations WHERE merchant_ref=%s"; params=[ref]
            if status:sql+=" AND status=%s";params.append(status)
            sql+=" ORDER BY appointment_at,id LIMIT %s";params.append(limit);cur.execute(sql,tuple(params))
            items=_dict_rows(cur)
            return 200,{"items":items,"reservations":items}
        return _transaction(handler,db_factory,read)
    if method=="PATCH" and rid and path.endswith("/status"):
        body=_object(handler);_merchant(handler,actor,body)
        if set(body)!={"status","expected_version"}:_fail(400,"INVALID_REQUEST","status and expected_version are required.")
        dest=body.get("status"); version=body.get("expected_version")
        if not isinstance(version,int) or isinstance(version,bool) or version<1:_fail(400,"INVALID_REQUEST","expected_version must be a positive integer.")
        if dest not in {"pending","approved","rejected","cancelled","visited","no_show"}:_fail(400,"INVALID_REQUEST","status is invalid.")
        key=_uuid_header(handler);req={"reservation_id":rid,"status":dest,"expected_version":version}
        def write(conn,cur):
            def change():
                cur.execute("SELECT id,consumer_ref,status,version FROM reservations WHERE id=%s AND merchant_ref=%s FOR UPDATE",(rid,ref)); row=cur.fetchone()
                if not row:_fail(404,"NOT_FOUND","Reservation was not found.")
                allowed={"pending":{"approved","rejected","cancelled"},"approved":{"visited","no_show","cancelled"}}
                if row["version"]!=version:_fail(409,"VERSION_CONFLICT","Reservation version does not match.")
                if dest not in allowed.get(row["status"],set()):_fail(409,"INVALID_STATUS","Reservation cannot make this state transition.")
                cur.execute("UPDATE reservations SET status=%s,version=version+1,updated_at=UTC_TIMESTAMP() WHERE id=%s AND merchant_ref=%s AND status=%s AND version=%s",(dest,rid,ref,row["status"],version))
                if cur.rowcount!=1:_fail(409,"VERSION_CONFLICT","Reservation version does not match.")
                cur.execute("INSERT INTO reservation_events (reservation_id,actor_role,actor_ref,from_status,to_status) VALUES (%s,'merchant',%s,%s,%s)",(rid,str(actor.get("auth_id",ref)),row["status"],dest))
                if dest=="approved":
                    cur.execute("INSERT INTO app_notifications (owner_role,owner_ref,title,body,related_type,related_id) VALUES ('consumer',%s,'Reservation accepted','Your reservation has been accepted.','reservation',%s)",(row["consumer_ref"],str(rid)))
                cur.execute("SELECT id,consumer_ref,merchant_ref,appointment_at,party_size,note,status,version,created_at,updated_at FROM reservations WHERE id=%s AND merchant_ref=%s",(rid,ref))
                return 200,{"reservation":_json_safe(dict(cur.fetchone()))}
            return _run_idempotent(conn,cur,"merchant_reservation_status",ref,key,req,change)
        return _transaction(handler,db_factory,write)
    return False


def _dispatch_opportunities(handler,method,path,query,actor,db_factory):
    ref=_merchant(handler,actor)
    m=re.fullmatch(r"/api/merchant/(opportunities(?:/([0-9]+)(?:/applications)?)?|applications/([0-9]+))",path)
    if not m:return False
    root=m.group(1); oppid=_id(m.group(2)) if m.group(2) else None; appid=_id(m.group(3)) if m.group(3) else None
    if (m.group(2) and oppid is None) or (m.group(3) and appid is None):_fail(404,"NOT_FOUND","Opportunity or application was not found.")
    if method=="GET" and root=="opportunities":
        kind=_one(query,"kind")
        if kind not in (None,"","trial","job"):_fail(400,"INVALID_REQUEST","kind is invalid.")
        limit=_limit(query)
        def read(conn,cur):
            sql="SELECT id,merchant_ref,kind,title,description,status,deadline_at,created_at,updated_at FROM merchant_opportunities WHERE merchant_ref=%s";params=[ref]
            if kind:sql+=" AND kind=%s";params.append(kind)
            sql+=" ORDER BY id DESC LIMIT %s";params.append(limit);cur.execute(sql,tuple(params))
            items=_dict_rows(cur)
            return 200,{"items":items,"opportunities":items}
        return _transaction(handler,db_factory,read)
    if method=="POST" and root=="opportunities":
        body=_object(handler);_merchant(handler,actor,body)
        if set(body)-{"kind","title","description","deadline_at"}:_fail(400,"INVALID_REQUEST","Opportunity fields are invalid.")
        kind=body.get("kind");
        if kind not in ("trial","job"):_fail(400,"INVALID_REQUEST","kind must be trial or job.")
        title=_text(body,"title",120);description=_text(body,"description",20000,allow_empty=True);deadline=_parse_datetime(body.get("deadline_at"),"deadline_at")
        key=_uuid_header(handler);req={"kind":kind,"title":title,"description":description,"deadline_at":body.get("deadline_at")}
        def write(conn,cur):
            def create():
                cur.execute("INSERT INTO merchant_opportunities (merchant_ref,kind,title,description,status,deadline_at,created_at,updated_at) VALUES (%s,%s,%s,%s,'published',%s,UTC_TIMESTAMP(),UTC_TIMESTAMP())",(ref,kind,title,description,deadline))
                oid=cur.lastrowid;cur.execute("SELECT id,merchant_ref,kind,title,description,status,deadline_at,created_at,updated_at FROM merchant_opportunities WHERE id=%s AND merchant_ref=%s",(oid,ref))
                return 201,{"opportunity":_json_safe(dict(cur.fetchone()))}
            return _run_idempotent(conn,cur,"merchant_opportunity_create",ref,key,req,create)
        return _transaction(handler,db_factory,write)
    if method=="GET" and oppid and root.endswith("/applications"):
        status=_one(query,"status")
        if status not in (None,"", "submitted","selected","rejected","cancelled","archived"):_fail(400,"INVALID_REQUEST","status is invalid.")
        limit=_limit(query)
        def read(conn,cur):
            cur.execute("SELECT id FROM merchant_opportunities WHERE id=%s AND merchant_ref=%s",(oppid,ref))
            if not cur.fetchone():_fail(404,"NOT_FOUND","Opportunity was not found.")
            sql="SELECT id,opportunity_id,merchant_ref,consumer_ref,answer,status,created_at,updated_at,archived_at FROM opportunity_applications WHERE opportunity_id=%s AND merchant_ref=%s";params=[oppid,ref]
            if status:sql+=" AND status=%s";params.append(status)
            sql+=" ORDER BY id DESC LIMIT %s";params.append(limit);cur.execute(sql,tuple(params))
            items=_dict_rows(cur)
            return 200,{"items":items,"applications":items}
        return _transaction(handler,db_factory,read)
    if method=="GET" and appid:
        def read(conn,cur):
            cur.execute("SELECT id,opportunity_id,merchant_ref,consumer_ref,answer,status,created_at,updated_at,archived_at FROM opportunity_applications WHERE id=%s AND merchant_ref=%s",(appid,ref));row=cur.fetchone()
            if not row:_fail(404,"NOT_FOUND","Application was not found.")
            return 200,{"application":_json_safe(dict(row))}
        return _transaction(handler,db_factory,read)
    if (method=="PATCH" and appid) or (method=="DELETE" and appid):
        body=_object(handler) if method=="PATCH" else {}
        if method=="PATCH":
            _merchant(handler,actor,body)
            if set(body)!={"status"} or body.get("status") not in ("selected","rejected"):_fail(400,"INVALID_REQUEST","status must be selected or rejected.")
            dest=body["status"]
        else:dest="archived"
        key=_uuid_header(handler);req={"application_id":appid,"status":dest}
        def write(conn,cur):
            def change():
                cur.execute("SELECT id,consumer_ref,status FROM opportunity_applications WHERE id=%s AND merchant_ref=%s FOR UPDATE",(appid,ref));row=cur.fetchone()
                if not row:_fail(404,"NOT_FOUND","Application was not found.")
                if row["status"]!="submitted":_fail(409,"INVALID_STATUS","Only submitted applications can be changed.")
                if dest=="archived":
                    cur.execute("UPDATE opportunity_applications SET status='archived',archived_at=UTC_TIMESTAMP(),updated_at=UTC_TIMESTAMP() WHERE id=%s AND merchant_ref=%s AND status='submitted'",(appid,ref))
                    event="archived"; status=200
                else:
                    cur.execute("UPDATE opportunity_applications SET status=%s,updated_at=UTC_TIMESTAMP() WHERE id=%s AND merchant_ref=%s AND status='submitted'",(dest,appid,ref));event=dest;status=200
                if cur.rowcount!=1:_fail(409,"INVALID_STATUS","Only submitted applications can be changed.")
                cur.execute("INSERT INTO application_events (application_id,actor_role,actor_ref,action) VALUES (%s,'merchant',%s,%s)",(appid,str(actor.get("auth_id",ref)),event))
                if dest in ("selected","rejected"):
                    title="Application selected" if dest=="selected" else "Application update"
                    text="Your application has been selected." if dest=="selected" else "Your application was not selected."
                    cur.execute("INSERT INTO app_notifications (owner_role,owner_ref,title,body,related_type,related_id) VALUES ('consumer',%s,%s,%s,'application',%s)",(row["consumer_ref"],title,text,str(appid)))
                cur.execute("SELECT id,opportunity_id,merchant_ref,consumer_ref,answer,status,created_at,updated_at,archived_at FROM opportunity_applications WHERE id=%s AND merchant_ref=%s",(appid,ref))
                return status,{"application":_json_safe(dict(cur.fetchone()))}
            return _run_idempotent(conn,cur,"merchant_application_"+dest,ref,key,req,change)
        return _transaction(handler,db_factory,write)
    return False


def _dispatch_notifications(handler,method,path,query,actor,db_factory):
    ref=_merchant(handler,actor)
    if path=="/api/merchant/me/notifications" and method=="GET":
        limit=_limit(query);unread=_one(query,"unread_only","false")
        if unread not in ("true","false",True,False,"1","0",1,0):_fail(400,"INVALID_REQUEST","unread_only must be a boolean.")
        only=unread in ("true",True,"1",1)
        def read(conn,cur):
            sql="SELECT id,owner_role,owner_ref,title,body,related_type,related_id,created_at,read_at FROM app_notifications WHERE owner_role='merchant' AND owner_ref=%s";params=[ref]
            if only:sql+=" AND read_at IS NULL"
            sql+=" ORDER BY id DESC LIMIT %s";params.append(limit);cur.execute(sql,tuple(params))
            items=_dict_rows(cur)
            return 200,{"items":items,"notifications":items}
        return _transaction(handler,db_factory,read)
    if path=="/api/merchant/me/notifications/unread-count" and method=="GET":
        def read(conn,cur):
            cur.execute("SELECT COUNT(*) AS unread_count FROM app_notifications WHERE owner_role='merchant' AND owner_ref=%s AND read_at IS NULL",(ref,))
            return 200,cur.fetchone()
        return _transaction(handler,db_factory,read)
    m=re.fullmatch(r"/api/merchant/me/notifications(?:/([0-9]+)/read|/read-all)",path)
    if method=="PATCH" and m and m.group(1):
        nid=_id(m.group(1))
        if nid is None:_fail(404,"NOT_FOUND","Notification was not found.")
        def write(conn,cur):
            cur.execute("UPDATE app_notifications SET read_at=COALESCE(read_at,UTC_TIMESTAMP()) WHERE id=%s AND owner_role='merchant' AND owner_ref=%s",(nid,ref))
            if cur.rowcount==0:
                cur.execute("SELECT id FROM app_notifications WHERE id=%s AND owner_role='merchant' AND owner_ref=%s",(nid,ref))
                if not cur.fetchone():_fail(404,"NOT_FOUND","Notification was not found.")
            return 200,{"id":nid,"read":True}
        return _transaction(handler,db_factory,write)
    if method=="POST" and path=="/api/merchant/me/notifications/read-all":
        body=_object(handler);_merchant(handler,actor,body)
        if body:_fail(400,"INVALID_REQUEST","An empty JSON object is required.")
        def write(conn,cur):
            cur.execute("UPDATE app_notifications SET read_at=UTC_TIMESTAMP() WHERE owner_role='merchant' AND owner_ref=%s AND read_at IS NULL",(ref,))
            return 200,{"updated":cur.rowcount}
        return _transaction(handler,db_factory,write)
    return False


def _dispatch_wallet(handler,method,path,query,actor,db_factory):
    ref=_merchant(handler,actor)
    if method=="GET" and path=="/api/merchant/me/wallet":
        def read(conn,cur):
            cur.execute("SELECT owner_role,owner_ref,currency,balance,updated_at FROM wallet_accounts WHERE owner_role='merchant' AND owner_ref=%s",(ref,));row=cur.fetchone()
            if not row:return 200,{"wallet":{"owner_role":"merchant","owner_ref":ref,"currency":"KRW","balance":0,"updated_at":None}}
            return 200,{"wallet":_json_safe(dict(row))}
        return _transaction(handler,db_factory,read)
    if method=="GET" and path=="/api/merchant/me/wallet/ledger":
        limit=_limit(query)
        def read(conn,cur):
            cur.execute("SELECT id,owner_role,owner_ref,amount,currency,entry_type,reference_id,idempotency_key,created_at FROM wallet_ledger WHERE owner_role='merchant' AND owner_ref=%s ORDER BY id DESC LIMIT %s",(ref,limit))
            items=_dict_rows(cur)
            return 200,{"items":items,"ledger":items}
        return _transaction(handler,db_factory,read)
    return False


def _dispatch_store(handler,method,path,query,actor,db_factory):
    ref=_merchant(handler,actor)
    if path!="/api/merchant/me/store":return False
    if method=="GET":
        def read(conn,cur):
            cur.execute("SELECT merchant_ref,store_name,address,phone,latitude,longitude,created_at,updated_at FROM merchant_store_profiles WHERE merchant_ref=%s",(ref,));row=cur.fetchone()
            return 200,{"store":_json_safe(dict(row)) if row else None}
        return _transaction(handler,db_factory,read)
    if method=="PUT":
        body=_object(handler);_merchant(handler,actor,body)
        expected={"store_name","address","phone","latitude","longitude"}
        if set(body)!=expected:_fail(400,"INVALID_REQUEST","store_name, address, phone, latitude, and longitude are required.")
        name=_text(body,"store_name",120);address=_text(body,"address",512,allow_empty=True);phone=_text(body,"phone",32,allow_empty=True)
        coordinates=[]
        for field,low,high in (("latitude",-90,90),("longitude",-180,180)):
            value=body[field]
            if value is None:coordinates.append(None);continue
            if isinstance(value,bool) or not isinstance(value,(int,float,Decimal)):
                _fail(400,"INVALID_REQUEST",field+" is invalid.")
            number=float(value)
            if not (low<=number<=high):_fail(400,"INVALID_REQUEST",field+" is invalid.")
            coordinates.append(number)
        if (coordinates[0] is None)!=(coordinates[1] is None):_fail(400,"INVALID_REQUEST","latitude and longitude must both be set or null.")
        def write(conn,cur):
            cur.execute("SELECT merchant_ref FROM merchant_store_profiles WHERE merchant_ref=%s FOR UPDATE",(ref,));exists=cur.fetchone()
            cur.execute("INSERT INTO merchant_store_profiles (merchant_ref,store_name,address,phone,latitude,longitude,created_at,updated_at) VALUES (%s,%s,%s,%s,%s,%s,UTC_TIMESTAMP(),UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE store_name=VALUES(store_name),address=VALUES(address),phone=VALUES(phone),latitude=VALUES(latitude),longitude=VALUES(longitude),updated_at=UTC_TIMESTAMP()",(ref,name,address,phone,coordinates[0],coordinates[1]))
            cur.execute("INSERT INTO store_profile_audit (merchant_ref,actor_ref,action) VALUES (%s,%s,%s)",(ref,str(actor.get("auth_id",ref)),"updated" if exists else "created"))
            cur.execute("SELECT merchant_ref,store_name,address,phone,latitude,longitude,created_at,updated_at FROM merchant_store_profiles WHERE merchant_ref=%s",(ref,))
            return 200,{"store":_json_safe(dict(cur.fetchone()))}
        return _transaction(handler,db_factory,write)
    return False


def _dispatch_members_pin(handler,method,path,query,actor,db_factory):
    ref=_merchant(handler,actor)
    if path=="/api/merchant/members" and method=="GET":
        limit=_limit(query)
        def read(conn,cur):
            cur.execute("SELECT a.id AS auth_id,a.login_id,a.merchant_ref,a.is_active,r.role FROM merchant_store_auth a LEFT JOIN merchant_member_roles r ON r.auth_id=a.id WHERE a.merchant_ref=%s ORDER BY a.id LIMIT %s",(ref,limit))
            items=_dict_rows(cur)
            return 200,{"items":items,"members":items}
        return _transaction(handler,db_factory,read)
    if path!="/api/merchant/me/store-pin/change" or method!="POST":return False
    body=_object(handler);_merchant(handler,actor,body)
    if set(body)!={"current_pin","new_pin"}:_fail(400,"INVALID_REQUEST","current_pin and new_pin are required.")
    current=body.get("current_pin");new=body.get("new_pin")
    if not isinstance(current,str) or not re.fullmatch(r"[0-9]{4}",current):_fail(400,"INVALID_PIN_FORMAT","current_pin must be four digits.")
    if not isinstance(new,str) or not re.fullmatch(r"[0-9]{4}",new):_fail(400,"INVALID_PIN_FORMAT","new_pin must be four digits.")
    def write(conn,cur):
        cur.execute("SELECT id,merchant_ref,store_pin_hash,is_active FROM merchant_store_auth WHERE id=%s AND merchant_ref=%s FOR UPDATE",(actor.get("auth_id"),ref));row=cur.fetchone()
        if not row or not row["is_active"]:_fail(401,"AUTH_REQUIRED","A valid merchant access token is required.")
        try:
            if not _password_matches(current,row["store_pin_hash"]):_fail(401,"INVALID_STORE_PIN","Current store PIN is invalid.")
        except (ValueError,TypeError,base64.binascii.Error):_fail(503,"SERVICE_UNAVAILABLE","PIN change is unavailable.")
        salt=os.urandom(16);digest=hashlib.pbkdf2_hmac("sha256",new.encode("utf-8"),salt,210000)
        encoded="pbkdf2_sha256$210000$"+base64.b64encode(salt).decode("ascii")+"$"+base64.b64encode(digest).decode("ascii")
        cur.execute("UPDATE merchant_store_auth SET store_pin_hash=%s,failed_pin_attempts=0,pin_locked_until=NULL WHERE id=%s AND merchant_ref=%s",(encoded,row["id"],ref))
        return 200,{"updated":True}
    return _transaction(handler,db_factory,write)


def _password_matches(password,encoded):
    if not isinstance(encoded,str):raise ValueError("invalid password hash")
    fields=encoded.split("$")
    if len(fields)!=4 or fields[0]!="pbkdf2_sha256":raise ValueError("invalid password hash")
    iterations=int(fields[1]);salt=base64.b64decode(fields[2],validate=True);expected=base64.b64decode(fields[3],validate=True)
    if not 210000<=iterations<=2000000 or len(salt)<16 or len(expected)!=32:raise ValueError("invalid password hash")
    actual=hashlib.pbkdf2_hmac("sha256",password.encode("utf-8"),salt,iterations)
    return hmac.compare_digest(actual,expected)


def _dispatch_support(handler,method,path,query,actor,db_factory):
    ref=_merchant(handler,actor)
    root="/api/merchant/me/support-tickets"
    if path==root and method=="GET":
        limit=_limit(query)
        def read(conn,cur):
            cur.execute("SELECT id,consumer_ref,merchant_ref,subject,status,created_at,updated_at FROM support_tickets WHERE merchant_ref=%s ORDER BY id DESC LIMIT %s",(ref,limit))
            items=_dict_rows(cur)
            return 200,{"items":items,"tickets":items}
        return _transaction(handler,db_factory,read)
    m=re.fullmatch(re.escape(root)+r"/([0-9]+)(?:/(messages))?",path)
    if not m:return False
    tid=_id(m.group(1));sub=m.group(2)
    if tid is None:_fail(404,"NOT_FOUND","Support ticket was not found.")
    if method=="GET" and sub is None:
        def read(conn,cur):
            cur.execute("SELECT id,consumer_ref,merchant_ref,subject,status,created_at,updated_at FROM support_tickets WHERE id=%s AND merchant_ref=%s",(tid,ref));row=cur.fetchone()
            if not row:_fail(404,"NOT_FOUND","Support ticket was not found.")
            return 200,{"ticket":_json_safe(dict(row))}
        return _transaction(handler,db_factory,read)
    if method=="GET" and sub=="messages":
        limit=_limit(query)
        def read(conn,cur):
            cur.execute("SELECT id FROM support_tickets WHERE id=%s AND merchant_ref=%s",(tid,ref))
            if not cur.fetchone():_fail(404,"NOT_FOUND","Support ticket was not found.")
            cur.execute("SELECT m.id,m.ticket_id,m.sender_role,m.sender_ref,m.body,m.created_at FROM support_ticket_messages m JOIN support_tickets t ON t.id=m.ticket_id WHERE m.ticket_id=%s AND t.merchant_ref=%s ORDER BY m.id DESC LIMIT %s",(tid,ref,limit));rows=_dict_rows(cur);rows.reverse()
            return 200,{"messages":rows}
        return _transaction(handler,db_factory,read)
    if method=="POST" and sub=="messages":
        body=_object(handler);_merchant(handler,actor,body)
        if set(body)!={"body"}:_fail(400,"INVALID_REQUEST","body is required.")
        text=_text(body,"body",MAX_BODY_TEXT);key=_uuid_header(handler)
        def write(conn,cur):
            cur.execute("SELECT id,status FROM support_tickets WHERE id=%s AND merchant_ref=%s FOR UPDATE",(tid,ref));ticket=cur.fetchone()
            if not ticket:_fail(404,"NOT_FOUND","Support ticket was not found.")
            if ticket["status"]=="closed":_fail(409,"INVALID_STATUS","Support ticket is closed.")
            def send():
                cur.execute("INSERT INTO support_ticket_messages (ticket_id,sender_role,sender_ref,body,created_at) VALUES (%s,'merchant',%s,%s,UTC_TIMESTAMP())",(tid,str(actor.get("auth_id",ref)),text));mid=cur.lastrowid
                cur.execute("UPDATE support_tickets SET status='waiting_consumer',updated_at=UTC_TIMESTAMP() WHERE id=%s AND merchant_ref=%s",(tid,ref))
                cur.execute("INSERT INTO support_ticket_events (ticket_id,actor_role,actor_ref,action) VALUES (%s,'merchant',%s,'message_sent')",(tid,str(actor.get("auth_id",ref))))
                cur.execute("SELECT id,ticket_id,sender_role,sender_ref,body,created_at FROM support_ticket_messages WHERE id=%s AND ticket_id=%s",(mid,tid))
                return 201,{"message":_json_safe(dict(cur.fetchone()))}
            return _run_idempotent(conn,cur,"merchant_support_message",ref,key,{"ticket_id":tid,"body":text},send)
        return _transaction(handler,db_factory,write)
    if method=="PATCH" and sub is None:
        body=_object(handler);_merchant(handler,actor,body)
        if set(body)!={"status"} or body.get("status") not in ("waiting_consumer","closed"):_fail(400,"INVALID_REQUEST","status must be waiting_consumer or closed.")
        dest=body["status"]
        def write(conn,cur):
            cur.execute("SELECT id,status FROM support_tickets WHERE id=%s AND merchant_ref=%s FOR UPDATE",(tid,ref));row=cur.fetchone()
            if not row:_fail(404,"NOT_FOUND","Support ticket was not found.")
            cur.execute("UPDATE support_tickets SET status=%s,updated_at=UTC_TIMESTAMP() WHERE id=%s AND merchant_ref=%s",(dest,tid,ref))
            if row["status"]!=dest:cur.execute("INSERT INTO support_ticket_events (ticket_id,actor_role,actor_ref,action) VALUES (%s,'merchant',%s,%s)",(tid,str(actor.get("auth_id",ref)),"status_"+dest))
            cur.execute("SELECT id,consumer_ref,merchant_ref,subject,status,created_at,updated_at FROM support_tickets WHERE id=%s AND merchant_ref=%s",(tid,ref))
            return 200,{"ticket":_json_safe(dict(cur.fetchone()))}
        return _transaction(handler,db_factory,write)
    return False


def _internal_dispatch(handler,method,path,db_factory):
    m=re.fullmatch(r"/api/internal/v1/wallets/(consumer|merchant)/([^/]+)/credits",path)
    if not m:return False
    if method!="POST":return _error(handler,405,"METHOD_NOT_ALLOWED","Method not allowed.")
    role,owner_ref=m.group(1),m.group(2)
    if not _valid_ref(owner_ref):return _error(handler,400,"INVALID_REQUEST","Wallet owner reference is invalid.")
    try:
        body=_object(handler)
        if set(body)!={"amount","reason"}:_fail(400,"INVALID_REQUEST","amount and reason are required.")
        amount=body.get("amount");reason=body.get("reason")
        if isinstance(amount,bool) or not isinstance(amount,int) or amount<1 or amount>1000000000:_fail(400,"INVALID_REQUEST","amount must be a positive integer no greater than 1000000000.")
        if not isinstance(reason,str) or not 1<=len(reason)<=100:_fail(400,"INVALID_REQUEST","reason must contain 1 to 100 characters.")
        raw_key=handler.headers.get("Idempotency-Key","")
        try: parsed=uuid.UUID(raw_key)
        except (ValueError,TypeError,AttributeError):_fail(400,"INVALID_IDEMPOTENCY_KEY","A UUID Idempotency-Key is required.")
        if str(parsed)!=raw_key.lower():_fail(400,"INVALID_IDEMPOTENCY_KEY","A UUID Idempotency-Key is required.")
        timestamp=handler.headers.get("X-Internal-Timestamp","")
        if not re.fullmatch(r"[0-9]{1,12}",timestamp):_fail(401,"INTERNAL_AUTH_FAILED","Internal authentication failed.")
        stamp=int(timestamp)
        if abs(int(time.time())-stamp)>300:_fail(401,"INTERNAL_AUTH_FAILED","Internal authentication failed.")
        signature=handler.headers.get("X-Internal-Signature","")
        secret=os.environ.get("INTERNAL_WALLET_HMAC_SECRET","")
        if len(secret.encode("utf-8"))<32:_fail(503,"SERVICE_UNAVAILABLE","Internal wallet operation is unavailable.")
        canonical=json.dumps(body,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode("utf-8")
        signed=("POST\n"+path+"\n"+timestamp+"\n"+raw_key+"\n").encode("utf-8")+canonical
        expected=hmac.new(secret.encode("utf-8"),signed,hashlib.sha256).hexdigest()
        if not re.fullmatch(r"[0-9a-fA-F]{64}",signature) or not hmac.compare_digest(signature.lower(),expected):_fail(401,"INTERNAL_AUTH_FAILED","Internal authentication failed.")
        req={"owner_role":role,"owner_ref":owner_ref,"amount":amount,"reason":reason}
        fingerprint_key=str(parsed)
    except _ApiError as exc:
        return _error(handler,exc.status,exc.code,exc.message)
    except Exception:
        return _error(handler,400,"INVALID_REQUEST","Invalid internal wallet request.")
    conn=None
    try:
        conn=db_factory();cur=_cursor(conn)
        def credit():
            cur.execute("INSERT INTO wallet_accounts (owner_role,owner_ref,currency,balance,updated_at) VALUES (%s,%s,'KRW',0,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE owner_ref=VALUES(owner_ref)",(role,owner_ref))
            cur.execute("SELECT balance FROM wallet_accounts WHERE owner_role=%s AND owner_ref=%s FOR UPDATE",(role,owner_ref))
            cur.fetchone()
            cur.execute("UPDATE wallet_accounts SET balance=balance+%s,updated_at=UTC_TIMESTAMP() WHERE owner_role=%s AND owner_ref=%s",(amount,role,owner_ref))
            cur.execute("INSERT INTO wallet_ledger (owner_role,owner_ref,amount,currency,entry_type,reference_id,idempotency_key) VALUES (%s,%s,%s,'KRW','internal_credit',%s,%s)",(role,owner_ref,amount,"internal_credit",fingerprint_key))
            cur.execute("SELECT balance FROM wallet_accounts WHERE owner_role=%s AND owner_ref=%s",(role,owner_ref))
            return 201,{"wallet":{"owner_role":role,"owner_ref":owner_ref,"currency":"KRW","balance":cur.fetchone()["balance"]}}
        # Internal route uses owner-scoped extension idempotency and HMAC-protected request hash.
        key_hash=hmac.new(secret.encode("utf-8"),b"extension-idempotency-v1\0"+_canonical(req),hashlib.sha256).hexdigest()
        cur.execute("INSERT INTO extension_idempotency_keys (operation,actor_ref,idempotency_key,request_hash,response_status,response_json,expires_at) VALUES (%s,%s,%s,%s,NULL,NULL,UTC_TIMESTAMP()+INTERVAL 24 HOUR) ON DUPLICATE KEY UPDATE id=LAST_INSERT_ID(id)",("internal_wallet_credit_"+role,owner_ref,fingerprint_key,key_hash))
        cur.execute("SELECT id,request_hash,response_status,response_json FROM extension_idempotency_keys WHERE operation=%s AND actor_ref=%s AND idempotency_key=%s FOR UPDATE",("internal_wallet_credit_"+role,owner_ref,fingerprint_key));idem=cur.fetchone()
        if not hmac.compare_digest(str(idem["request_hash"]),key_hash):_fail(409,"IDEMPOTENCY_KEY_REUSED","Idempotency-Key was used for a different request.")
        if idem["response_status"] is not None:
            saved=json.loads(idem["response_json"]);status=int(idem["response_status"]);conn.commit();return _send(handler,status,saved)
        status,payload=credit();payload=_json_safe(payload)
        cur.execute("UPDATE extension_idempotency_keys SET response_status=%s,response_json=%s WHERE id=%s",(status,json.dumps(payload,ensure_ascii=False,separators=(",",":")),idem["id"]))
        conn.commit();return _send(handler,status,payload)
    except _ApiError as exc:
        if conn:_rollback(conn)
        return _error(handler,exc.status,exc.code,exc.message)
    except Exception:
        if conn:_rollback(conn)
        return _error(handler,500,"DATABASE_ERROR","Database operation failed.")
    finally:
        if conn:
            try:cur.close()
            except Exception:pass
            try:conn.close()
            except Exception:pass


def dispatch(handler, method, path, query, actor, db_factory) -> bool:
    """Dispatch an extension route; return False only when no route matches."""
    # Internal wallet authentication is independent of merchant JWT actor.
    if re.fullmatch(r"/api/internal/v1/wallets/(consumer|merchant)/[^/]+/credits",path):
        return _internal_dispatch(handler,method,path,db_factory)
    route = None
    if re.fullmatch(r"/api/merchant/campaigns(?:/[0-9]+(?:/(?:publish|end|copy|ad-spend))?)?",path):
        route = _dispatch_campaigns
    elif re.fullmatch(r"/api/merchant/conversations(?:/[0-9]+(?:/(?:messages|read-state))?)?",path):
        route = _dispatch_chat
    elif re.fullmatch(r"/api/merchant/reservations(?:/[0-9]+(?:/status)?)?",path):
        route = _dispatch_reservations
    elif re.fullmatch(r"/api/merchant/(?:opportunities(?:/[0-9]+(?:/applications)?)?|applications/[0-9]+)",path):
        route = _dispatch_opportunities
    elif (path in ("/api/merchant/me/notifications","/api/merchant/me/notifications/unread-count",
                   "/api/merchant/me/notifications/read-all")
          or re.fullmatch(r"/api/merchant/me/notifications/[0-9]+/read",path)):
        route = _dispatch_notifications
    elif path in ("/api/merchant/me/wallet","/api/merchant/me/wallet/ledger"):
        route = _dispatch_wallet
    elif path == "/api/merchant/me/store":
        route = _dispatch_store
    elif path in ("/api/merchant/members","/api/merchant/me/store-pin/change"):
        route = _dispatch_members_pin
    elif (path == "/api/merchant/me/support-tickets"
          or re.fullmatch(r"/api/merchant/me/support-tickets/[0-9]+(?:/messages)?",path)):
        route = _dispatch_support
    if route is None:
        return False
    try:
        result=route(handler,method,path,query or {},actor,db_factory)
        if result is not False:
            return result
        return _error(handler,405,"METHOD_NOT_ALLOWED","Method not allowed.")
    except _ApiError as exc:
        return _error(handler,exc.status,exc.code,exc.message)
    except Exception:
        return _error(handler,500,"DATABASE_ERROR","Database operation failed.")
