"""Consumer extension API routes for the TKB v2 service.

This module is intentionally self-contained so the existing server can delegate
matching requests without changing its authentication or HTTP machinery.
"""

import hashlib
import hmac
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs


UTC = timezone.utc
SEOUL = timezone(timedelta(hours=9))
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_ID_RE = re.compile(r"^[0-9]+$")
_MAX_LIMIT = 100

_ERROR_MESSAGES = {
    "INVALID_REQUEST": "요청 형식이 올바르지 않습니다.",
    "INVALID_IDEMPOTENCY_KEY": "Idempotency-Key 형식이 올바르지 않습니다.",
    "IDEMPOTENCY_KEY_REUSED": "같은 요청 키가 다른 요청에 사용되었습니다.",
    "INVALID_LIMIT": "조회 개수가 올바르지 않습니다.",
    "INVALID_STATUS": "상태 검색 조건이 올바르지 않습니다.",
    "NOT_FOUND": "요청한 항목을 찾을 수 없습니다.",
    "CONFLICT": "요청한 작업을 처리할 수 없습니다.",
    "INTERNAL_ERROR": "요청을 처리할 수 없습니다.",
}


class _ApiError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


def _error(handler, status, code):
    handler.send_json(status, {"error": {"code": code, "message": _ERROR_MESSAGES.get(code, _ERROR_MESSAGES["INVALID_REQUEST"])}})


def _api_error(status, code):
    raise _ApiError(status, code)


def _positive_id(value):
    text = str(value) if isinstance(value, int) else value
    if not isinstance(text, str) or not _ID_RE.fullmatch(text):
        _api_error(400, "INVALID_REQUEST")
    number = int(text)
    if number < 1 or number > 18446744073709551615:
        _api_error(400, "INVALID_REQUEST")
    return number


def _limit(query, default=50):
    raw = query.get("limit", [str(default)])[0]
    if not isinstance(raw, str) or not _ID_RE.fullmatch(raw):
        _api_error(400, "INVALID_LIMIT")
    value = int(raw)
    if value < 1 or value > _MAX_LIMIT:
        _api_error(400, "INVALID_LIMIT")
    return value


def _parse_query(raw, allowed):
    if isinstance(raw, dict):
        parsed = {}
        for key, value in raw.items():
            values = value if isinstance(value, (list, tuple)) else [value]
            parsed[str(key)] = [str(item) for item in values]
    else:
        try:
            parsed = parse_qs(raw or "", keep_blank_values=True, strict_parsing=False)
        except (TypeError, ValueError):
            _api_error(400, "INVALID_REQUEST")
    if set(parsed) - set(allowed) or any(len(v) != 1 for v in parsed.values()):
        _api_error(400, "INVALID_REQUEST")
    return parsed


def _timestamp(value, nullable=True):
    if value is None:
        if nullable:
            return None
        _api_error(400, "INVALID_REQUEST")
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            _api_error(400, "INVALID_REQUEST")
    if not isinstance(value, datetime):
        return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    value = value.astimezone(SEOUL)
    return value.isoformat(timespec="microseconds" if value.microsecond else "seconds")


def _db_datetime(value):
    if not isinstance(value, str) or not value.strip():
        _api_error(400, "INVALID_REQUEST")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        _api_error(400, "INVALID_REQUEST")
    if parsed.tzinfo is None:
        _api_error(400, "INVALID_REQUEST")
    return parsed.astimezone(UTC).replace(tzinfo=None)


def _body(handler):
    try:
        if callable(getattr(handler, "request_body", None)):
            value = handler.request_body()
        else:
            value = handler.read_json(required=True)
    except _ApiError:
        raise
    except Exception as exc:
        status = getattr(exc, "status", None)
        code = getattr(exc, "code", None)
        if status and code:
            raise _ApiError(status, code)
        _api_error(400, "INVALID_REQUEST")
    if not isinstance(value, dict):
        _api_error(400, "INVALID_REQUEST")
    return value


def _check_fields(data, required, optional=()):
    if not set(required).issubset(data) or set(data) - set(required) - set(optional):
        _api_error(400, "INVALID_REQUEST")


def _text(value, minimum=1, maximum=None, allow_empty=False):
    if not isinstance(value, str):
        _api_error(400, "INVALID_REQUEST")
    text = value.strip()
    if (not allow_empty and len(text) < minimum) or (allow_empty and len(text) < 0):
        _api_error(400, "INVALID_REQUEST")
    if maximum is not None and len(text) > maximum:
        _api_error(400, "INVALID_REQUEST")
    return text


def _idempotency_key(handler):
    headers = getattr(handler, "headers", {})
    try:
        value = headers.get("Idempotency-Key", "")
    except AttributeError:
        value = ""
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        _api_error(400, "INVALID_IDEMPOTENCY_KEY")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError):
        _api_error(400, "INVALID_IDEMPOTENCY_KEY")
    if parsed.variant != uuid.RFC_4122:
        _api_error(400, "INVALID_IDEMPOTENCY_KEY")
    return str(parsed)


def _request_hash(operation, actor_ref, target, payload):
    secret = os.environ.get("REDEMPTION_CODE_SECRET") or os.environ.get("CONSUMER_JWT_SECRET")
    if not secret:
        _api_error(503, "INTERNAL_ERROR")
    canonical = json.dumps(
        {"operation": operation, "actor_ref": actor_ref, "target": str(target), "payload": payload},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def _reserve_idem(cur, operation, actor_ref, key, request_hash):
    try:
        cur.execute(
            "INSERT INTO extension_idempotency_keys "
            "(operation,actor_ref,idempotency_key,request_hash,response_status,response_json,expires_at) "
            "VALUES (%s,%s,%s,%s,NULL,NULL,DATE_ADD(UTC_TIMESTAMP(), INTERVAL 24 HOUR))",
            (operation, actor_ref, key, request_hash),
        )
        return None
    except Exception as exc:
        if getattr(exc, "errno", None) != 1062:
            raise
    cur.execute(
        "SELECT request_hash,response_status,response_json FROM extension_idempotency_keys "
        "WHERE operation=%s AND actor_ref=%s AND idempotency_key=%s FOR UPDATE",
        (operation, actor_ref, key),
    )
    row = cur.fetchone()
    if not row:
        raise RuntimeError("idempotency row unavailable")
    if not hmac.compare_digest(str(row["request_hash"]), request_hash):
        _api_error(409, "IDEMPOTENCY_KEY_REUSED")
    if row["response_status"] is None or row["response_json"] is None:
        _api_error(503, "INTERNAL_ERROR")
    try:
        return int(row["response_status"]), json.loads(row["response_json"])
    except (TypeError, ValueError, json.JSONDecodeError):
        _api_error(503, "INTERNAL_ERROR")


def _save_idem(cur, operation, actor_ref, key, status, body):
    cur.execute(
        "UPDATE extension_idempotency_keys SET response_status=%s,response_json=%s "
        "WHERE operation=%s AND actor_ref=%s AND idempotency_key=%s",
        (status, json.dumps(body, ensure_ascii=False, separators=(",", ":")), operation, actor_ref, key),
    )


def _transaction(handler, db_factory, work):
    conn = None
    cur = None
    try:
        conn = db_factory()
        cur = conn.cursor(dictionary=True)
        if callable(getattr(conn, "start_transaction", None)):
            conn.start_transaction()
        status, payload = work(cur)
        conn.commit()
    except _ApiError:
        if conn is not None:
            conn.rollback()
        raise
    except Exception:
        if conn is not None:
            try:
                conn.rollback()
            except Exception:
                pass
        raise
    finally:
        if cur is not None:
            try:
                cur.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    handler.send_json(status, payload)
    return True


def _dict_row(row):
    result = dict(row)
    for key, value in list(result.items()):
        if isinstance(value, datetime):
            result[key] = _timestamp(value)
    return result


def _item_list(rows):
    return [_dict_row(row) for row in rows]


def _owned_conversation(cur, conversation_id, actor_ref, lock=False):
    cur.execute(
        "SELECT id,consumer_ref,merchant_ref,status,last_message_at,created_at,updated_at "
        "FROM chat_conversations WHERE id=%s AND consumer_ref=%s" + (" FOR UPDATE" if lock else ""),
        (conversation_id, actor_ref),
    )
    row = cur.fetchone()
    if not row:
        _api_error(404, "NOT_FOUND")
    return row


def _owned_ticket(cur, ticket_id, actor_ref, lock=False):
    cur.execute(
        "SELECT id,consumer_ref,merchant_ref,subject,status,created_at,updated_at FROM support_tickets "
        "WHERE id=%s AND consumer_ref=%s" + (" FOR UPDATE" if lock else ""),
        (ticket_id, actor_ref),
    )
    row = cur.fetchone()
    if not row:
        _api_error(404, "NOT_FOUND")
    return row


def _idempotent(handler, db_factory, actor_ref, operation, target, payload, work):
    key = _idempotency_key(handler)
    digest = _request_hash(operation, actor_ref, target, payload)

    def transaction_work(cur):
        replay = _reserve_idem(cur, operation, actor_ref, key, digest)
        if replay:
            return replay
        status, body = work(cur)
        _save_idem(cur, operation, actor_ref, key, status, body)
        return status, body

    return _transaction(handler, db_factory, transaction_work)


def _create_conversation(handler, actor_ref, db_factory):
    data = _body(handler)
    _check_fields(data, {"merchant_ref"})
    merchant_ref = _text(data["merchant_ref"], 1, 64)

    def work(cur):
        cur.execute(
            "SELECT id,consumer_ref,merchant_ref,status,last_message_at,created_at,updated_at "
            "FROM chat_conversations WHERE consumer_ref=%s AND merchant_ref=%s FOR UPDATE",
            (actor_ref, merchant_ref),
        )
        existing = cur.fetchone()
        if existing:
            response = {"conversation": _dict_row(existing)}
            return 200, response
        try:
            cur.execute(
                "INSERT INTO chat_conversations (consumer_ref,merchant_ref,status,created_at,updated_at) "
                "VALUES (%s,%s,'open',UTC_TIMESTAMP(),UTC_TIMESTAMP())",
                (actor_ref, merchant_ref),
            )
            conversation_id = cur.lastrowid
        except Exception as exc:
            if getattr(exc, "errno", None) != 1062:
                raise
            cur.execute(
                "SELECT id,consumer_ref,merchant_ref,status,last_message_at,created_at,updated_at "
                "FROM chat_conversations WHERE consumer_ref=%s AND merchant_ref=%s FOR UPDATE",
                (actor_ref, merchant_ref),
            )
            existing = cur.fetchone()
            if not existing:
                raise
            return 200, {"conversation": _dict_row(existing)}
        cur.execute(
            "SELECT id,consumer_ref,merchant_ref,status,last_message_at,created_at,updated_at "
            "FROM chat_conversations WHERE id=%s AND consumer_ref=%s",
            (conversation_id, actor_ref),
        )
        row = cur.fetchone()
        return 201, {"conversation": _dict_row(row)}

    return _idempotent(handler, db_factory, actor_ref, "consumer_chat_create", "pair", {"merchant_ref": merchant_ref}, work)


def _post_chat_message(handler, actor_ref, db_factory, conversation_id):
    data = _body(handler)
    _check_fields(data, {"body"})
    text = _text(data["body"], 1, 4000)

    def work(cur):
        convo = _owned_conversation(cur, conversation_id, actor_ref, lock=True)
        if convo["status"] != "open":
            _api_error(409, "CONFLICT")
        cur.execute(
            "INSERT INTO chat_messages (conversation_id,sender_role,sender_ref,body,created_at) "
            "VALUES (%s,'consumer',%s,%s,UTC_TIMESTAMP())",
            (conversation_id, actor_ref, text),
        )
        message_id = cur.lastrowid
        cur.execute(
            "UPDATE chat_conversations SET last_message_at=UTC_TIMESTAMP(),updated_at=UTC_TIMESTAMP() "
            "WHERE id=%s AND consumer_ref=%s",
            (conversation_id, actor_ref),
        )
        cur.execute("SELECT id,conversation_id,sender_role,sender_ref,body,created_at FROM chat_messages WHERE id=%s", (message_id,))
        return 201, {"message": _dict_row(cur.fetchone())}

    return _idempotent(handler, db_factory, actor_ref, "consumer_chat_message", conversation_id, {"body": text}, work)


def _post_read_state(handler, actor_ref, db_factory, conversation_id):
    data = _body(handler)
    _check_fields(data, {"through_message_id"})
    message_id = _positive_id(data["through_message_id"])

    def work(cur):
        _owned_conversation(cur, conversation_id, actor_ref, lock=True)
        cur.execute("SELECT id FROM chat_messages WHERE id=%s AND conversation_id=%s", (message_id, conversation_id))
        if not cur.fetchone():
            _api_error(404, "NOT_FOUND")
        cur.execute(
            "INSERT INTO chat_participant_reads (conversation_id,participant_role,participant_ref,last_read_message_id,read_at) "
            "VALUES (%s,'consumer',%s,%s,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE "
            "last_read_message_id=GREATEST(COALESCE(last_read_message_id,0),VALUES(last_read_message_id)),"
            "read_at=IF(VALUES(last_read_message_id)>=COALESCE(last_read_message_id,0),UTC_TIMESTAMP(),read_at)",
            (conversation_id, actor_ref, message_id),
        )
        cur.execute(
            "SELECT conversation_id,participant_role,participant_ref,last_read_message_id,read_at "
            "FROM chat_participant_reads WHERE conversation_id=%s AND participant_role='consumer' AND participant_ref=%s",
            (conversation_id, actor_ref),
        )
        return 200, {"read_state": _dict_row(cur.fetchone())}

    return _transaction(handler, db_factory, work)


def _create_reservation(handler, actor_ref, db_factory):
    data = _body(handler)
    _check_fields(data, {"merchant_ref", "appointment_at"}, {"party_size", "note"})
    merchant_ref = _text(data["merchant_ref"], 1, 64)
    appointment_at = _db_datetime(data["appointment_at"])
    party_size = data.get("party_size", 1)
    if isinstance(party_size, bool) or not isinstance(party_size, int) or party_size < 1 or party_size > 32767:
        _api_error(400, "INVALID_REQUEST")
    note = data.get("note")
    if note is not None:
        note = _text(note, 0, 500, allow_empty=True)

    def work(cur):
        cur.execute(
            "INSERT INTO reservations (consumer_ref,merchant_ref,appointment_at,party_size,note,status,version,created_at,updated_at) "
            "VALUES (%s,%s,%s,%s,%s,'pending',1,UTC_TIMESTAMP(),UTC_TIMESTAMP())",
            (actor_ref, merchant_ref, appointment_at, party_size, note),
        )
        reservation_id = cur.lastrowid
        cur.execute(
            "INSERT INTO reservation_events (reservation_id,actor_role,actor_ref,from_status,to_status,created_at) "
            "VALUES (%s,'consumer',%s,NULL,'pending',UTC_TIMESTAMP())",
            (reservation_id, actor_ref),
        )
        cur.execute(
            "SELECT id,consumer_ref,merchant_ref,appointment_at,party_size,note,status,version,created_at,updated_at "
            "FROM reservations WHERE id=%s AND consumer_ref=%s",
            (reservation_id, actor_ref),
        )
        return 201, {"reservation": _dict_row(cur.fetchone())}

    return _idempotent(handler, db_factory, actor_ref, "consumer_reservation_create", "", {
        "merchant_ref": merchant_ref, "appointment_at": appointment_at.isoformat(), "party_size": party_size, "note": note,
    }, work)


def _cancel_reservation(handler, actor_ref, db_factory, reservation_id):
    data = _body(handler)
    _check_fields(data, set())

    def work(cur):
        cur.execute(
            "SELECT id,consumer_ref,merchant_ref,appointment_at,party_size,note,status,version,created_at,updated_at "
            "FROM reservations WHERE id=%s AND consumer_ref=%s FOR UPDATE",
            (reservation_id, actor_ref),
        )
        row = cur.fetchone()
        if not row:
            _api_error(404, "NOT_FOUND")
        if row["status"] != "pending":
            _api_error(409, "CONFLICT")
        cur.execute(
            "UPDATE reservations SET status='cancelled',version=version+1,updated_at=UTC_TIMESTAMP() "
            "WHERE id=%s AND consumer_ref=%s AND status='pending'",
            (reservation_id, actor_ref),
        )
        cur.execute(
            "INSERT INTO reservation_events (reservation_id,actor_role,actor_ref,from_status,to_status,created_at) "
            "VALUES (%s,'consumer',%s,'pending','cancelled',UTC_TIMESTAMP())",
            (reservation_id, actor_ref),
        )
        cur.execute(
            "SELECT id,consumer_ref,merchant_ref,appointment_at,party_size,note,status,version,created_at,updated_at "
            "FROM reservations WHERE id=%s AND consumer_ref=%s",
            (reservation_id, actor_ref),
        )
        return 200, {"reservation": _dict_row(cur.fetchone())}

    return _idempotent(handler, db_factory, actor_ref, "consumer_reservation_cancel", reservation_id, {}, work)


def _apply_opportunity(handler, actor_ref, db_factory, opportunity_id):
    data = _body(handler)
    _check_fields(data, {"answer"})
    answer = _text(data["answer"], 0, 1000, allow_empty=True)

    def work(cur):
        cur.execute(
            "SELECT id,merchant_ref,kind,title,description,status,deadline_at FROM merchant_opportunities "
            "WHERE id=%s AND status='published' AND (deadline_at IS NULL OR deadline_at>UTC_TIMESTAMP()) FOR UPDATE",
            (opportunity_id,),
        )
        opportunity = cur.fetchone()
        if not opportunity:
            _api_error(404, "NOT_FOUND")
        cur.execute(
            "SELECT id FROM opportunity_applications WHERE opportunity_id=%s AND consumer_ref=%s",
            (opportunity_id, actor_ref),
        )
        if cur.fetchone():
            _api_error(409, "CONFLICT")
        try:
            cur.execute(
                "INSERT INTO opportunity_applications (opportunity_id,merchant_ref,consumer_ref,answer,status,created_at,updated_at) "
                "VALUES (%s,%s,%s,%s,'submitted',UTC_TIMESTAMP(),UTC_TIMESTAMP())",
                (opportunity_id, opportunity["merchant_ref"], actor_ref, answer),
            )
        except Exception as exc:
            if getattr(exc, "errno", None) == 1062:
                _api_error(409, "CONFLICT")
            raise
        application_id = cur.lastrowid
        cur.execute(
            "INSERT INTO application_events (application_id,actor_role,actor_ref,action,created_at) "
            "VALUES (%s,'consumer',%s,'submitted',UTC_TIMESTAMP())",
            (application_id, actor_ref),
        )
        cur.execute(
            "SELECT id,opportunity_id,merchant_ref,consumer_ref,answer,status,created_at,updated_at,archived_at "
            "FROM opportunity_applications WHERE id=%s AND consumer_ref=%s",
            (application_id, actor_ref),
        )
        return 201, {"application": _dict_row(cur.fetchone())}

    return _idempotent(handler, db_factory, actor_ref, "consumer_opportunity_apply", opportunity_id, {"answer": answer}, work)


def _cancel_application(handler, actor_ref, db_factory, application_id):
    def work(cur):
        cur.execute(
            "SELECT id,opportunity_id,merchant_ref,consumer_ref,answer,status,created_at,updated_at,archived_at "
            "FROM opportunity_applications WHERE id=%s AND consumer_ref=%s FOR UPDATE",
            (application_id, actor_ref),
        )
        row = cur.fetchone()
        if not row:
            _api_error(404, "NOT_FOUND")
        if row["status"] != "submitted":
            _api_error(409, "CONFLICT")
        cur.execute(
            "UPDATE opportunity_applications SET status='cancelled',updated_at=UTC_TIMESTAMP() "
            "WHERE id=%s AND consumer_ref=%s AND status='submitted'",
            (application_id, actor_ref),
        )
        cur.execute(
            "INSERT INTO application_events (application_id,actor_role,actor_ref,action,created_at) "
            "VALUES (%s,'consumer',%s,'cancelled',UTC_TIMESTAMP())",
            (application_id, actor_ref),
        )
        cur.execute(
            "SELECT id,opportunity_id,merchant_ref,consumer_ref,answer,status,created_at,updated_at,archived_at "
            "FROM opportunity_applications WHERE id=%s AND consumer_ref=%s",
            (application_id, actor_ref),
        )
        return 200, {"application": _dict_row(cur.fetchone())}

    return _transaction(handler, db_factory, work)


def _create_ticket(handler, actor_ref, db_factory):
    data = _body(handler)
    _check_fields(data, {"merchant_ref", "subject", "body"})
    merchant_ref = _text(data["merchant_ref"], 1, 64)
    subject = _text(data["subject"], 1, 160)
    message = _text(data["body"], 1, 4000)

    def work(cur):
        cur.execute(
            "INSERT INTO support_tickets (consumer_ref,merchant_ref,subject,status,created_at,updated_at) "
            "VALUES (%s,%s,%s,'open',UTC_TIMESTAMP(),UTC_TIMESTAMP())",
            (actor_ref, merchant_ref, subject),
        )
        ticket_id = cur.lastrowid
        cur.execute(
            "INSERT INTO support_ticket_messages (ticket_id,sender_role,sender_ref,body,created_at) "
            "VALUES (%s,'consumer',%s,%s,UTC_TIMESTAMP())",
            (ticket_id, actor_ref, message),
        )
        cur.execute(
            "INSERT INTO support_ticket_events (ticket_id,actor_role,actor_ref,action,created_at) "
            "VALUES (%s,'consumer',%s,'created',UTC_TIMESTAMP())",
            (ticket_id, actor_ref),
        )
        cur.execute(
            "SELECT id,consumer_ref,merchant_ref,subject,status,created_at,updated_at FROM support_tickets "
            "WHERE id=%s AND consumer_ref=%s",
            (ticket_id, actor_ref),
        )
        return 201, {"ticket": _dict_row(cur.fetchone())}

    return _idempotent(handler, db_factory, actor_ref, "consumer_support_ticket_create", "", {
        "merchant_ref": merchant_ref, "subject": subject, "body": message,
    }, work)


def _post_ticket_message(handler, actor_ref, db_factory, ticket_id):
    data = _body(handler)
    _check_fields(data, {"body"})
    text = _text(data["body"], 1, 4000)

    def work(cur):
        ticket = _owned_ticket(cur, ticket_id, actor_ref, lock=True)
        if ticket["status"] == "closed":
            _api_error(409, "CONFLICT")
        cur.execute(
            "INSERT INTO support_ticket_messages (ticket_id,sender_role,sender_ref,body,created_at) "
            "VALUES (%s,'consumer',%s,%s,UTC_TIMESTAMP())",
            (ticket_id, actor_ref, text),
        )
        message_id = cur.lastrowid
        cur.execute(
            "UPDATE support_tickets SET status='waiting_merchant',updated_at=UTC_TIMESTAMP() "
            "WHERE id=%s AND consumer_ref=%s",
            (ticket_id, actor_ref),
        )
        cur.execute(
            "INSERT INTO support_ticket_events (ticket_id,actor_role,actor_ref,action,created_at) "
            "VALUES (%s,'consumer',%s,'message_added',UTC_TIMESTAMP())",
            (ticket_id, actor_ref),
        )
        cur.execute(
            "SELECT id,ticket_id,sender_role,sender_ref,body,created_at FROM support_ticket_messages "
            "WHERE id=%s AND ticket_id=%s",
            (message_id, ticket_id),
        )
        return 201, {"message": _dict_row(cur.fetchone())}

    return _idempotent(handler, db_factory, actor_ref, "consumer_support_ticket_message", ticket_id, {"body": text}, work)


def _close_ticket(handler, actor_ref, db_factory, ticket_id):
    data = _body(handler)
    _check_fields(data, {"status"})
    if data["status"] != "closed":
        _api_error(400, "INVALID_REQUEST")

    def work(cur):
        ticket = _owned_ticket(cur, ticket_id, actor_ref, lock=True)
        if ticket["status"] != "closed":
            cur.execute(
                "UPDATE support_tickets SET status='closed',updated_at=UTC_TIMESTAMP() WHERE id=%s AND consumer_ref=%s",
                (ticket_id, actor_ref),
            )
            cur.execute(
                "INSERT INTO support_ticket_events (ticket_id,actor_role,actor_ref,action,created_at) "
                "VALUES (%s,'consumer',%s,'closed',UTC_TIMESTAMP())",
                (ticket_id, actor_ref),
            )
        cur.execute(
            "SELECT id,consumer_ref,merchant_ref,subject,status,created_at,updated_at FROM support_tickets "
            "WHERE id=%s AND consumer_ref=%s",
            (ticket_id, actor_ref),
        )
        return 200, {"ticket": _dict_row(cur.fetchone())}

    return _transaction(handler, db_factory, work)


def _route(method, path):
    # Return a route label and captures, or None for a route this dispatcher
    # does not own. Paths are exact; the host server retains all other behavior.
    if method == "GET" and path == "/api/consumer/feed": return ("feed", ())
    if path == "/api/consumer/me/conversations":
        if method == "GET": return ("conversations", ())
        if method == "POST": return ("conversation_create", ())
    if path == "/api/consumer/reservations" and method == "POST": return ("reservation_create", ())
    if path == "/api/consumer/me/reservations" and method == "GET": return ("reservations", ())
    if path == "/api/consumer/opportunities" and method == "GET": return ("opportunities", ())
    if path == "/api/consumer/me/applications" and method == "GET": return ("applications", ())
    if path == "/api/consumer/me/notifications" and method == "GET": return ("notifications", ())
    if path == "/api/consumer/me/notifications/unread-count" and method == "GET": return ("notification_count", ())
    if path == "/api/consumer/me/notifications/read-all" and method == "POST": return ("notification_read_all", ())
    if path == "/api/consumer/me/wallet" and method == "GET": return ("wallet", ())
    if path == "/api/consumer/me/wallet/ledger" and method == "GET": return ("wallet_ledger", ())
    if path == "/api/consumer/me/support-tickets":
        if method == "GET": return ("tickets", ())
        if method == "POST": return ("ticket_create", ())
    m = re.fullmatch(r"/api/consumer/me/conversations/([0-9]+)", path)
    if m and method == "GET": return ("conversation_detail", (m.group(1),))
    m = re.fullmatch(r"/api/consumer/me/conversations/([0-9]+)/messages", path)
    if m:
        if method == "GET": return ("chat_messages", (m.group(1),))
        if method == "POST": return ("chat_message_create", (m.group(1),))
    m = re.fullmatch(r"/api/consumer/me/conversations/([0-9]+)/read-state", path)
    if m and method == "POST": return ("chat_read_state", (m.group(1),))
    m = re.fullmatch(r"/api/consumer/me/reservations/([0-9]+)/cancel", path)
    if m and method == "PATCH": return ("reservation_cancel", (m.group(1),))
    m = re.fullmatch(r"/api/consumer/opportunities/([0-9]+)/applications", path)
    if m and method == "POST": return ("application_create", (m.group(1),))
    m = re.fullmatch(r"/api/consumer/me/applications/([0-9]+)", path)
    if m:
        if method == "GET": return ("application_detail", (m.group(1),))
        if method == "DELETE": return ("application_cancel", (m.group(1),))
    m = re.fullmatch(r"/api/consumer/me/notifications/([0-9]+)/read", path)
    if m and method == "PATCH": return ("notification_read", (m.group(1),))
    m = re.fullmatch(r"/api/consumer/me/support-tickets/([0-9]+)", path)
    if m:
        if method == "GET": return ("ticket_detail", (m.group(1),))
        if method == "PATCH": return ("ticket_close", (m.group(1),))
    m = re.fullmatch(r"/api/consumer/me/support-tickets/([0-9]+)/messages", path)
    if m:
        if method == "GET": return ("ticket_messages", (m.group(1),))
        if method == "POST": return ("ticket_message_create", (m.group(1),))
    return None


def dispatch(handler, method, path, query, actor_ref, db_factory):
    """Handle one extension API request; return False for unowned routes."""
    # Community APIs live in a separate additive module; preserve all existing routes.
    import community
    if community.dispatch(handler, method, path, query, actor_ref, db_factory):
        return True
    route = _route(str(method).upper(), path)
    if route is None:
        return False
    name, captures = route
    try:
        if not isinstance(actor_ref, str) or not actor_ref or len(actor_ref) > 64:
            _api_error(401, "INVALID_REQUEST")
        if name == "feed":
            params = _parse_query(query, {"limit"})
            limit = _limit(params)
            return _transaction(handler, db_factory, lambda cur: _feed(cur, limit))
        if name == "conversation_create": return _create_conversation(handler, actor_ref, db_factory)
        if name == "conversations":
            params = _parse_query(query, set()); limit = _limit(params)
            return _transaction(handler, db_factory, lambda cur: _conversations(cur, actor_ref, limit))
        if name == "conversation_detail":
            conversation_id = _positive_id(captures[0])
            return _transaction(handler, db_factory, lambda cur: (200, {"conversation": _dict_row(_owned_conversation(cur, conversation_id, actor_ref))}))
        if name == "chat_messages":
            conversation_id = _positive_id(captures[0]); params = _parse_query(query, {"limit"}); limit = _limit(params)
            return _transaction(handler, db_factory, lambda cur: _messages(cur, conversation_id, actor_ref, limit))
        if name == "chat_message_create": return _post_chat_message(handler, actor_ref, db_factory, _positive_id(captures[0]))
        if name == "chat_read_state": return _post_read_state(handler, actor_ref, db_factory, _positive_id(captures[0]))
        if name == "reservation_create": return _create_reservation(handler, actor_ref, db_factory)
        if name == "reservations":
            params = _parse_query(query, {"status", "limit"}); limit = _limit(params)
            return _transaction(handler, db_factory, lambda cur: _reservations(cur, actor_ref, params, limit))
        if name == "reservation_cancel": return _cancel_reservation(handler, actor_ref, db_factory, _positive_id(captures[0]))
        if name == "opportunities":
            params = _parse_query(query, {"kind", "limit"}); limit = _limit(params)
            return _transaction(handler, db_factory, lambda cur: _opportunities(cur, params, limit))
        if name == "application_create": return _apply_opportunity(handler, actor_ref, db_factory, _positive_id(captures[0]))
        if name == "applications":
            params = _parse_query(query, {"limit"}); limit = _limit(params)
            return _transaction(handler, db_factory, lambda cur: _applications(cur, actor_ref, limit))
        if name == "application_detail": return _transaction(handler, db_factory, lambda cur: _application_detail(cur, actor_ref, _positive_id(captures[0])))
        if name == "application_cancel": return _cancel_application(handler, actor_ref, db_factory, _positive_id(captures[0]))
        if name == "notifications":
            params = _parse_query(query, {"limit", "unread_only"}); limit = _limit(params)
            return _transaction(handler, db_factory, lambda cur: _notifications(cur, actor_ref, params, limit))
        if name == "notification_count":
            params = _parse_query(query, set())
            return _transaction(handler, db_factory, lambda cur: _notification_count(cur, actor_ref))
        if name == "notification_read_all": return _notification_read_all(handler, actor_ref, db_factory)
        if name == "notification_read": return _notification_read(handler, actor_ref, db_factory, _positive_id(captures[0]))
        if name == "wallet":
            params = _parse_query(query, set())
            return _transaction(handler, db_factory, lambda cur: _wallet(cur, actor_ref))
        if name == "wallet_ledger":
            params = _parse_query(query, {"limit"}); limit = _limit(params)
            return _transaction(handler, db_factory, lambda cur: _wallet_ledger(cur, actor_ref, limit))
        if name == "ticket_create": return _create_ticket(handler, actor_ref, db_factory)
        if name == "tickets":
            params = _parse_query(query, {"limit"}); limit = _limit(params)
            return _transaction(handler, db_factory, lambda cur: _tickets(cur, actor_ref, limit))
        if name == "ticket_detail": return _transaction(handler, db_factory, lambda cur: _ticket_detail(cur, actor_ref, _positive_id(captures[0])))
        if name == "ticket_messages":
            params = _parse_query(query, {"limit"}); limit = _limit(params)
            return _transaction(handler, db_factory, lambda cur: _ticket_messages(cur, actor_ref, _positive_id(captures[0]), limit))
        if name == "ticket_message_create": return _post_ticket_message(handler, actor_ref, db_factory, _positive_id(captures[0]))
        if name == "ticket_close": return _close_ticket(handler, actor_ref, db_factory, _positive_id(captures[0]))
        return False
    except _ApiError as exc:
        _error(handler, exc.status, exc.code)
        return True
    except Exception:
        _error(handler, 500, "INTERNAL_ERROR")
        return True


def _feed(cur, limit):
    cur.execute(
        "SELECT p.id,p.merchant_ref,p.title,p.body,p.linked_coupon_id,p.community_placement,"
        "p.linked_meeting_id,p.starts_at,p.ends_at,p.created_at,"
        "c.image_url,c.video_url,c.thumbnail_url FROM campaigns p "
        "LEFT JOIN coupons c ON c.id=p.linked_coupon_id "
        "WHERE p.status='published' AND p.deleted_at IS NULL "
        "AND (p.starts_at IS NULL OR p.starts_at<=UTC_TIMESTAMP()) "
        "AND (p.ends_at IS NULL OR p.ends_at>UTC_TIMESTAMP()) ORDER BY p.created_at DESC,p.id DESC LIMIT %s",
        (limit,),
    )
    return 200, {"items": _item_list(cur.fetchall()), "next_cursor": None}


def _conversations(cur, actor_ref, limit):
    cur.execute(
        "SELECT id,consumer_ref,merchant_ref,status,last_message_at,created_at,updated_at FROM chat_conversations "
        "WHERE consumer_ref=%s ORDER BY COALESCE(last_message_at,created_at) DESC,id DESC LIMIT %s",
        (actor_ref, limit),
    )
    return 200, {"items": _item_list(cur.fetchall())}


def _messages(cur, conversation_id, actor_ref, limit):
    _owned_conversation(cur, conversation_id, actor_ref)
    cur.execute(
        "SELECT id,conversation_id,sender_role,sender_ref,body,created_at FROM chat_messages "
        "WHERE conversation_id=%s ORDER BY id DESC LIMIT %s",
        (conversation_id, limit),
    )
    rows = cur.fetchall()
    rows.reverse()
    return 200, {"items": _item_list(rows)}


def _reservations(cur, actor_ref, params, limit):
    status = params.get("status", ["all"])[0]
    allowed = {"all", "pending", "approved", "rejected", "visited", "no_show", "cancelled"}
    if status not in allowed:
        _api_error(400, "INVALID_STATUS")
    sql = "SELECT id,consumer_ref,merchant_ref,appointment_at,party_size,note,status,version,created_at,updated_at FROM reservations WHERE consumer_ref=%s"
    values = [actor_ref]
    if status != "all":
        sql += " AND status=%s"; values.append(status)
    sql += " ORDER BY appointment_at DESC,id DESC LIMIT %s"; values.append(limit)
    cur.execute(sql, tuple(values))
    return 200, {"items": _item_list(cur.fetchall())}


def _opportunities(cur, params, limit):
    kind = params.get("kind", [""])[0]
    if kind and kind not in {"trial", "job"}:
        _api_error(400, "INVALID_REQUEST")
    sql = "SELECT id,merchant_ref,kind,title,description,status,deadline_at,created_at,updated_at FROM merchant_opportunities WHERE status='published' AND (deadline_at IS NULL OR deadline_at>UTC_TIMESTAMP())"
    values = []
    if kind:
        sql += " AND kind=%s"; values.append(kind)
    sql += " ORDER BY COALESCE(deadline_at,'9999-12-31 23:59:59') ASC,id DESC LIMIT %s"; values.append(limit)
    cur.execute(sql, tuple(values))
    return 200, {"items": _item_list(cur.fetchall())}


def _applications(cur, actor_ref, limit):
    cur.execute(
        "SELECT id,opportunity_id,merchant_ref,consumer_ref,answer,status,created_at,updated_at,archived_at "
        "FROM opportunity_applications WHERE consumer_ref=%s ORDER BY created_at DESC,id DESC LIMIT %s",
        (actor_ref, limit),
    )
    return 200, {"items": _item_list(cur.fetchall())}


def _application_detail(cur, actor_ref, application_id):
    cur.execute(
        "SELECT id,opportunity_id,merchant_ref,consumer_ref,answer,status,created_at,updated_at,archived_at "
        "FROM opportunity_applications WHERE id=%s AND consumer_ref=%s",
        (application_id, actor_ref),
    )
    row = cur.fetchone()
    if not row:
        _api_error(404, "NOT_FOUND")
    return 200, {"application": _dict_row(row)}


def _notifications(cur, actor_ref, params, limit):
    unread_only = params.get("unread_only", ["false"])[0]
    if unread_only not in {"true", "false"}:
        _api_error(400, "INVALID_REQUEST")
    sql = "SELECT id,owner_role,owner_ref,title,body,related_type,related_id,created_at,read_at FROM app_notifications WHERE owner_role='consumer' AND owner_ref=%s"
    values = [actor_ref]
    if unread_only == "true":
        sql += " AND read_at IS NULL"
    sql += " ORDER BY created_at DESC,id DESC LIMIT %s"; values.append(limit)
    cur.execute(sql, tuple(values))
    return 200, {"items": _item_list(cur.fetchall())}


def _notification_count(cur, actor_ref):
    cur.execute(
        "SELECT COUNT(*) AS unread_count FROM app_notifications WHERE owner_role='consumer' AND owner_ref=%s AND read_at IS NULL",
        (actor_ref,),
    )
    return 200, {"unread_count": int(cur.fetchone()["unread_count"])}


def _notification_read(handler, actor_ref, db_factory, notification_id):
    def work(cur):
        cur.execute(
            "UPDATE app_notifications SET read_at=COALESCE(read_at,UTC_TIMESTAMP()) "
            "WHERE id=%s AND owner_role='consumer' AND owner_ref=%s",
            (notification_id, actor_ref),
        )
        cur.execute(
            "SELECT id,owner_role,owner_ref,title,body,related_type,related_id,created_at,read_at "
            "FROM app_notifications WHERE id=%s AND owner_role='consumer' AND owner_ref=%s",
            (notification_id, actor_ref),
        )
        row = cur.fetchone()
        if not row:
            _api_error(404, "NOT_FOUND")
        return 200, {"notification": _dict_row(row)}
    return _transaction(handler, db_factory, work)


def _notification_read_all(handler, actor_ref, db_factory):
    data = _body(handler)
    _check_fields(data, set())
    def work(cur):
        cur.execute(
            "UPDATE app_notifications SET read_at=UTC_TIMESTAMP() WHERE owner_role='consumer' AND owner_ref=%s AND read_at IS NULL",
            (actor_ref,),
        )
        return 200, {"updated": int(cur.rowcount)}
    return _transaction(handler, db_factory, work)


def _wallet(cur, actor_ref):
    cur.execute(
        "SELECT owner_role,owner_ref,currency,balance,updated_at FROM wallet_accounts "
        "WHERE owner_role='consumer' AND owner_ref=%s AND currency='KRW'",
        (actor_ref,),
    )
    row = cur.fetchone()
    if row:
        wallet = _dict_row(row)
    else:
        wallet = {"owner_role": "consumer", "owner_ref": actor_ref, "currency": "KRW", "balance": 0, "updated_at": None}
    return 200, {"wallet": wallet}


def _wallet_ledger(cur, actor_ref, limit):
    cur.execute(
        "SELECT id,owner_role,owner_ref,amount,currency,entry_type,reference_id,idempotency_key,created_at "
        "FROM wallet_ledger WHERE owner_role='consumer' AND owner_ref=%s AND currency='KRW' "
        "ORDER BY id DESC LIMIT %s",
        (actor_ref, limit),
    )
    return 200, {"items": _item_list(cur.fetchall())}


def _tickets(cur, actor_ref, limit):
    cur.execute(
        "SELECT id,consumer_ref,merchant_ref,subject,status,created_at,updated_at FROM support_tickets "
        "WHERE consumer_ref=%s ORDER BY updated_at DESC,id DESC LIMIT %s",
        (actor_ref, limit),
    )
    return 200, {"items": _item_list(cur.fetchall())}


def _ticket_detail(cur, actor_ref, ticket_id):
    return 200, {"ticket": _dict_row(_owned_ticket(cur, ticket_id, actor_ref))}


def _ticket_messages(cur, actor_ref, ticket_id, limit):
    _owned_ticket(cur, ticket_id, actor_ref)
    cur.execute(
        "SELECT id,ticket_id,sender_role,sender_ref,body,created_at FROM support_ticket_messages "
        "WHERE ticket_id=%s ORDER BY id DESC LIMIT %s",
        (ticket_id, limit),
    )
    rows = cur.fetchall(); rows.reverse()
    return 200, {"items": _item_list(rows)}
