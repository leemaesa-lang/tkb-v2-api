#!/usr/bin/env python3
"""Disposable-MariaDB HTTP E2E for consumer/merchant extension APIs.

Run as root in the Sandbox only. Creates a random temporary schema/user and
loopback-only service copies, then drops the schema/user/processes/files in a
finally block. Never points at production services or databases.
"""
import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone

ROOT = Path(__file__).resolve().parents[1]
MYSQL = shutil.which("mariadb")
CONSUMER_SOURCE = Path(os.environ.get("EXT_E2E_CONSUMER_SOURCE", ROOT / "consumer/server.py"))
MERCHANT_SOURCE = Path(os.environ.get("EXT_E2E_MERCHANT_SOURCE", ROOT / "merchant/server.py"))
MIGRATION = ROOT / "migrations/20261230_extension_api.sql"
COMMUNITY_MIGRATION = ROOT / "migrations/20261230_community_api.sql"
STAGE = "preflight"


def root_sql(sql, check=True):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"}
    result = subprocess.run(
        [MYSQL, "--protocol=socket", "-uroot", "--batch", "--skip-column-names"],
        input=sql, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, timeout=45,
    )
    if check and result.returncode:
        raise RuntimeError("temporary MariaDB operation failed")
    return result


def pw_hash(raw):
    iterations, salt = 210000, secrets.token_bytes(24)
    digest = hashlib.pbkdf2_hmac("sha256", raw.encode(), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations, base64.b64encode(salt).decode(), base64.b64encode(digest).decode()
    )


def reserve_ports():
    sockets, ports = [], []
    try:
        for _ in range(2):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
            ports.append(sock.getsockname()[1])
        if ports[0] == ports[1]:
            raise RuntimeError("temporary port collision")
        return ports
    finally:
        for sock in sockets:
            sock.close()


def http_json(port, method, path, payload=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    h = dict(headers or {})
    body = None if payload is None else json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if payload is not None:
        h["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=body, headers=h)
        response = conn.getresponse()
        raw = response.read()
        data = json.loads(raw.decode()) if raw else {}
        return response.status, data
    finally:
        conn.close()


def err_code(body):
    err = body.get("error") if isinstance(body, dict) else None
    return err.get("code") if isinstance(err, dict) else err


def expect(ok, label):
    if not ok:
        raise AssertionError(label)
    print(label + ": PASS", flush=True)


def wait_health(proc, port):
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError("temporary service exited")
        try:
            status, body = http_json(port, "GET", "/health")
            if status == 200 and body.get("ok"):
                return
        except Exception:
            time.sleep(.1)
    raise RuntimeError("temporary service did not start")


def main():
    global STAGE
    if os.geteuid() != 0:
        raise RuntimeError("run from Sandbox as root")
    if not MYSQL or not CONSUMER_SOURCE.is_file() or not MERCHANT_SOURCE.is_file() or not MIGRATION.is_file() or not COMMUNITY_MIGRATION.is_file():
        raise RuntimeError("required source or MariaDB client is unavailable")
    started_db_service = False
    tag = secrets.token_hex(6)
    db_name, db_user, db_pass = "tkb_ext_e2e_" + tag, "tkbext_" + tag, secrets.token_hex(24)
    consumer_ref, merchant_ref = "qa_consumer_" + tag, "qa_merchant_" + tag
    other_consumer, third_consumer, other_merchant = "qa_consumer2_" + tag, "qa_consumer3_" + tag, "qa_merchant2_" + tag
    consumer_logins = {"qa_login_" + tag: (consumer_ref, secrets.token_hex(16)),
                       "qa_login2_" + tag: (other_consumer, secrets.token_hex(16)),
                       "qa_login3_" + tag: (third_consumer, secrets.token_hex(16))}
    merchant_logins = [("qa_merchant_login_" + tag, merchant_ref, secrets.token_hex(16), "1234"),
                       ("qa_merchant_login2_" + tag, other_merchant, secrets.token_hex(16), "5678")]
    jwt_secret, red_secret, internal_secret = secrets.token_hex(32), secrets.token_hex(32), secrets.token_hex(32)
    work = Path(tempfile.mkdtemp(prefix="tkb-ext-e2e-"))
    os.chmod(work, 0o700)
    db_created, db_conn, processes, passed = False, None, [], False
    try:
        if subprocess.run(["systemctl", "is-active", "--quiet", "mariadb"]).returncode != 0:
            subprocess.run(["systemctl", "start", "mariadb"], check=True)
            started_db_service = True
        root_sql("SELECT 1;\n")
        STAGE = "temporary schema creation"
        db_created = True
        base_ddl = f"""
CREATE DATABASE `{db_name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER '{db_user}'@'127.0.0.1' IDENTIFIED BY '{db_pass}';
GRANT SELECT,INSERT,UPDATE,DELETE ON `{db_name}`.* TO '{db_user}'@'127.0.0.1';
CREATE TABLE `{db_name}`.coupons (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, merchant_ref VARCHAR(64) NOT NULL,
 title VARCHAR(120) NOT NULL, status ENUM('draft','published','closed') NOT NULL DEFAULT 'draft',
 created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE `{db_name}`.coupon_claims (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, coupon_id BIGINT UNSIGNED NOT NULL,
 consumer_ref VARCHAR(64) NOT NULL, status ENUM('claimed','redeemed','cancelled') NOT NULL DEFAULT 'claimed',
 claimed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(id), UNIQUE KEY uq_coupon_consumer(coupon_id,consumer_ref)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE `{db_name}`.merchant_store_auth (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, login_id VARCHAR(128) NOT NULL,
 merchant_ref VARCHAR(64) NOT NULL, password_hash VARCHAR(255) NOT NULL,
 store_pin_hash VARCHAR(255) NOT NULL, is_active TINYINT(1) NOT NULL DEFAULT 1,
 failed_login_attempts SMALLINT UNSIGNED NOT NULL DEFAULT 0, login_locked_until DATETIME DEFAULT NULL,
 failed_pin_attempts SMALLINT UNSIGNED NOT NULL DEFAULT 0, pin_locked_until DATETIME DEFAULT NULL,
 created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(id), UNIQUE KEY uq_login(login_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
"""
        root_sql(base_ddl)
        migration_sql = "USE `{}`;\n".format(db_name) + MIGRATION.read_text(encoding="utf-8")
        root_sql(migration_sql)
        root_sql("USE `{}`;\n".format(db_name) + COMMUNITY_MIGRATION.read_text(encoding="utf-8"))

        STAGE = "synthetic fixture creation"
        import mysql.connector
        db_conn = mysql.connector.connect(host="127.0.0.1", port=3306, user=db_user, password=db_pass,
                                          database=db_name, autocommit=True, connection_timeout=5)
        cur = db_conn.cursor()
        for login, ref, password, pin in merchant_logins:
            cur.execute("INSERT INTO merchant_store_auth (login_id,merchant_ref,password_hash,store_pin_hash,is_active) VALUES (%s,%s,%s,%s,1)",
                        (login, ref, pw_hash(password), pw_hash(pin)))
        cur.close(); db_conn.close(); db_conn = None

        STAGE = "temporary API setup"
        consumer_port, merchant_port = reserve_ports()
        consumer_service_dir = work / "consumer_service"
        merchant_service_dir = work / "merchant_service"
        consumer_service_dir.mkdir(mode=0o700)
        merchant_service_dir.mkdir(mode=0o700)
        consumer_copy = consumer_service_dir / "server.py"
        merchant_copy = merchant_service_dir / "server.py"
        consumer_copy.write_text(CONSUMER_SOURCE.read_text(encoding="utf-8").replace("PORT = 5101", f"PORT = {consumer_port}", 1), encoding="utf-8")
        merchant_text = MERCHANT_SOURCE.read_text(encoding="utf-8")
        env_anchor = 'ENV_PATH = "/opt/tkb-v2/merchant/.env"'
        if merchant_text.count(env_anchor) != 1:
            raise RuntimeError("merchant env source anchor mismatch")
        merchant_env_path = work / "merchant.env"
        merchant_env_path.write_text("DB_HOST=127.0.0.1\nDB_PORT=3306\nDB_USER={}\nDB_PASS={}\nDB_NAME={}\nAPP_PORT={}\n".format(db_user,db_pass,db_name,merchant_port), encoding="utf-8")
        os.chmod(merchant_env_path,0o600)
        merchant_copy.write_text(merchant_text.replace(env_anchor, "ENV_PATH = " + repr(str(merchant_env_path)), 1), encoding="utf-8")
        for service_dir, source_dir in ((consumer_service_dir, CONSUMER_SOURCE.parent), (merchant_service_dir, MERCHANT_SOURCE.parent)):
            ext_file = source_dir / "extensions.py"
            if not ext_file.is_file():
                raise RuntimeError("extensions.py not found beside service source")
            (service_dir / "extensions.py").write_text(ext_file.read_text(encoding="utf-8"), encoding="utf-8")
        community_file = CONSUMER_SOURCE.parent / "community.py"
        if not community_file.is_file():
            raise RuntimeError("community.py not found beside consumer source")
        (consumer_service_dir / "community.py").write_text(community_file.read_text(encoding="utf-8"), encoding="utf-8")
        for f in work.rglob("*"):
            if f.is_file(): os.chmod(f,0o600)
            elif f.is_dir(): os.chmod(f,0o700)

        consumer_registry = {login: {"consumer_ref": ref, "password_hash": pw_hash(password)}
                            for login,(ref,password) in consumer_logins.items()}
        consumer_env = {"PATH": os.environ.get("PATH","/usr/bin:/bin"), "LANG":"C.UTF-8",
                        "DB_HOST":"127.0.0.1","DB_PORT":"3306","DB_USER":db_user,"DB_PASS":db_pass,"DB_NAME":db_name,
                        "CONSUMER_JWT_SECRET":jwt_secret,"REDEMPTION_CODE_SECRET":red_secret,
                        "CONSUMER_AUTH_USERS_JSON":json.dumps(consumer_registry,separators=(",",":"))}
        merchant_env = {"PATH": os.environ.get("PATH","/usr/bin:/bin"),"LANG":"C.UTF-8",
                        "MERCHANT_JWT_SECRET":jwt_secret,"REDEMPTION_CODE_SECRET":red_secret,
                        "INTERNAL_WALLET_HMAC_SECRET":internal_secret}
        py = sys.executable
        for source,port,env,service_dir in ((consumer_copy,consumer_port,consumer_env,consumer_service_dir),(merchant_copy,merchant_port,merchant_env,merchant_service_dir)):
            processes.append(subprocess.Popen([py,str(source)],cwd=str(service_dir),env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
        cproc,mproc=processes
        wait_health(cproc,consumer_port); wait_health(mproc,merchant_port)

        STAGE = "consumer and merchant authentication"
        login_headers={"X-Forwarded-Proto":"https"}
        ctokens={}
        for login,(ref,password) in consumer_logins.items():
            status,b=http_json(consumer_port,"POST","/api/consumer/auth/login",{"login_id":login,"password":password},login_headers)
            expect(status==200 and isinstance(b.get("access_token"),str),"consumer login alias")
            ctokens[ref]=b["access_token"]
        mtokens={}
        for login,ref,password,pin in merchant_logins:
            status,b=http_json(merchant_port,"POST","/api/v1/business/auth/login",{"login_id":login,"password":password},login_headers)
            expect(status==200 and isinstance(b.get("access_token"),str),"merchant login alias")
            mtokens[ref]=b["access_token"]
        ch={r:{"Authorization":"Bearer "+t} for r,t in ctokens.items()}
        mh={r:{"Authorization":"Bearer "+t} for r,t in mtokens.items()}
        expect(http_json(consumer_port,"GET","/api/consumer/feed")[0]==401,"consumer feed requires auth")

        def idem(headers): return dict(headers, **{"Idempotency-Key":str(uuid.uuid4())})
        def post_json(port,path,payload,headers): return http_json(port,"POST",path,payload,headers)

        STAGE = "campaign and consumer feed"
        key=str(uuid.uuid4()); h=dict(mh[merchant_ref],**{"Idempotency-Key":key})
        status,b=post_json(merchant_port,"/api/merchant/campaigns",{"title":"qa campaign","body":"isolated body"},h)
        campaign=b.get("campaign",{}); camp_id=campaign.get("id")
        expect(status==201 and campaign.get("status")=="draft","campaign create")
        rs,rb=post_json(merchant_port,"/api/merchant/campaigns",{"title":"qa campaign","body":"isolated body"},h)
        expect(rs in (200,201) and rb.get("campaign",{}).get("id")==camp_id,"campaign create idempotent replay")
        bad,bb=post_json(merchant_port,"/api/merchant/campaigns",{"title":"different","body":"different"},h)
        expect(bad==409 and err_code(bb)=="IDEMPOTENCY_KEY_REUSED","campaign idempotency key reuse blocked")
        ps,pb=post_json(merchant_port,f"/api/merchant/campaigns/{camp_id}/publish",{},idem(mh[merchant_ref]))
        expect(ps==200 and pb.get("campaign",{}).get("status")=="published","campaign publish")
        fs,fb=http_json(consumer_port,"GET","/api/consumer/feed",headers=ch[consumer_ref])
        expect(fs==200 and any(x.get("id")==camp_id for x in fb.get("items",[])),"published campaign appears in consumer feed")
        cl,clb=http_json(merchant_port,"GET","/api/merchant/campaigns?status=published",headers=mh[merchant_ref])
        expect(cl==200 and any(x.get("id")==camp_id for x in clb.get("items",[])),"merchant campaign list")
        cd,cdb=http_json(merchant_port,"GET",f"/api/merchant/campaigns/{camp_id}",headers=mh[merchant_ref])
        expect(cd==200 and cdb.get("campaign",{}).get("id")==camp_id,"merchant campaign detail")
        ds,dbody=post_json(merchant_port,"/api/merchant/campaigns",{"title":"editable campaign","body":"draft"},idem(mh[merchant_ref]))
        draft_id=dbody.get("campaign",{}).get("id")
        expect(ds==201 and draft_id,"editable campaign draft create")
        edit_status,edit_body=http_json(merchant_port,"PATCH",f"/api/merchant/campaigns/{draft_id}",{"title":"edited campaign","expected_version":1},idem(mh[merchant_ref]))
        expect(edit_status==200 and edit_body.get("campaign",{}).get("title")=="edited campaign" and edit_body.get("campaign",{}).get("version")==2,"campaign update with version check")
        cp_status,cp_body=post_json(merchant_port,f"/api/merchant/campaigns/{camp_id}/copy",{},idem(mh[merchant_ref]))
        copied_id=cp_body.get("campaign",{}).get("id")
        expect(cp_status==201 and cp_body.get("campaign",{}).get("status")=="draft","campaign copy")
        del_status,del_body=http_json(merchant_port,"DELETE",f"/api/merchant/campaigns/{copied_id}",headers=idem(mh[merchant_ref]))
        expect(del_status==200 and del_body.get("status")=="deleted","campaign soft delete")
        hidden_campaign,http_hidden=http_json(merchant_port,"GET",f"/api/merchant/campaigns/{copied_id}",headers=mh[merchant_ref])
        expect(hidden_campaign==404,"deleted campaign hidden")
        other,ob=http_json(merchant_port,"GET",f"/api/merchant/campaigns/{camp_id}",headers=mh[other_merchant])
        expect(other==404,"campaign tenant isolation")

        STAGE = "community meetings, capacity, event attendance, and campaign placements"
        unauth_status, unauth_body = http_json(consumer_port,"GET","/api/consumer/community/meetings")
        expect(unauth_status==401,"community API requires consumer authentication")
        create_meeting={"title":"QA community meeting","topic":"취미","region_label":"산본동","description":"isolated community e2e","max_members":2,"partner_merchant_ref":merchant_ref}
        meeting_key=str(uuid.uuid4())
        ms,mb=post_json(consumer_port,"/api/consumer/community/meetings",create_meeting,dict(ch[consumer_ref],**{"Idempotency-Key":meeting_key}))
        meeting=mb.get("meeting",{}); meeting_id=meeting.get("id")
        expect(ms==201 and meeting.get("is_owner") and meeting.get("member_count")==1,"community meeting create and host membership [HTTP {} {}]".format(ms,err_code(mb)))
        ms2,mb2=post_json(consumer_port,"/api/consumer/community/meetings",create_meeting,dict(ch[consumer_ref],**{"Idempotency-Key":meeting_key}))
        expect(ms2==201 and mb2.get("meeting",{}).get("id")==meeting_id,"community meeting creation idempotent replay")
        join_key=str(uuid.uuid4())
        j1,jb1=post_json(consumer_port,f"/api/consumer/community/meetings/{meeting_id}/members",{},dict(ch[other_consumer],**{"Idempotency-Key":join_key}))
        j1r,jb1r=post_json(consumer_port,f"/api/consumer/community/meetings/{meeting_id}/members",{},dict(ch[other_consumer],**{"Idempotency-Key":join_key}))
        expect(j1==201 and j1r==201 and jb1r.get("meeting",{}).get("member_count")==2,"meeting join and idempotent replay")
        duplicate_join,duplicate_body=post_json(consumer_port,f"/api/consumer/community/meetings/{meeting_id}/members",{},idem(ch[other_consumer]))
        expect(duplicate_join==409 and err_code(duplicate_body)=="ALREADY_MEMBER","duplicate meeting join blocked [HTTP {} {}]".format(duplicate_join,err_code(duplicate_body)))
        third_join,third_body=post_json(consumer_port,f"/api/consumer/community/meetings/{meeting_id}/members",{},idem(ch[third_consumer]))
        expect(third_join==409 and err_code(third_body)=="RECRUITMENT_CLOSED","full meeting closes recruitment")
        cancel_member,cancel_member_body=http_json(consumer_port,"DELETE",f"/api/consumer/community/meetings/{meeting_id}/members/me",headers=ch[other_consumer])
        reopen,reopen_body=http_json(consumer_port,"PATCH",f"/api/consumer/community/meetings/{meeting_id}/recruitment",{"status":"open","expected_version":2},idem(ch[consumer_ref]))
        rejoin,rejoin_body=post_json(consumer_port,f"/api/consumer/community/meetings/{meeting_id}/members",{},idem(ch[third_consumer]))
        expect(cancel_member==200 and reopen==200 and rejoin==201 and rejoin_body.get("meeting",{}).get("recruitment_status")=="closed","member cancellation permits owner reopening until full capacity")
        ml,mlb=http_json(consumer_port,"GET","/api/consumer/community/meetings?region=%EC%82%B0%EB%B3%B8%EB%8F%99&status=all",headers=ch[consumer_ref])
        expect(ml==200 and any(x.get("id")==meeting_id for x in mlb.get("items",[])),"community meeting list filters")
        md,mdb=http_json(consumer_port,"GET",f"/api/consumer/community/meetings/{meeting_id}",headers=ch[consumer_ref])
        expect(md==200 and mdb.get("meeting",{}).get("member_count")==2,"community meeting detail and member projection")

        # A second meeting provides a 4-person roster for event-capacity checks.
        room_meeting_payload={"title":"QA event meeting","topic":"산책","region_label":"산본동","description":"future event e2e","max_members":4}
        ems,emb=post_json(consumer_port,"/api/consumer/community/meetings",room_meeting_payload,idem(ch[consumer_ref]))
        event_meeting_id=emb.get("meeting",{}).get("id")
        ej1,ejb1=post_json(consumer_port,f"/api/consumer/community/meetings/{event_meeting_id}/members",{},idem(ch[other_consumer]))
        ej2,ejb2=post_json(consumer_port,f"/api/consumer/community/meetings/{event_meeting_id}/members",{},idem(ch[third_consumer]))
        event_at=(datetime.now(timezone.utc)+timedelta(days=1)).isoformat(timespec="seconds").replace("+00:00","Z")
        event_payload={"title":"QA future event","starts_at":event_at,"place":"Sanbon","capacity":1}
        es,eb=post_json(consumer_port,f"/api/consumer/community/meetings/{event_meeting_id}/events",event_payload,idem(ch[consumer_ref]))
        event=eb.get("event",{}); event_id=event.get("id")
        expect(ems==201 and ej1==201 and ej2==201 and es==201 and event_id,"meeting event creation by active member")
        my_events,my_events_body=http_json(consumer_port,"GET","/api/consumer/community/me/events",headers=ch[other_consumer])
        expect(my_events==200 and any(x.get("id")==event_id for x in my_events_body.get("items",[])),"consumer upcoming meeting events")
        attend_status,attend_body=post_json(consumer_port,f"/api/consumer/community/events/{event_id}/attendees/me",{},idem(ch[other_consumer]))
        full_status,full_body=post_json(consumer_port,f"/api/consumer/community/events/{event_id}/attendees/me",{},idem(ch[third_consumer]))
        expect(attend_status==201 and full_status==409 and err_code(full_body)=="EVENT_FULL","event attendance capacity enforced [HTTP {} {}, {} {}]".format(attend_status,err_code(attend_body),full_status,err_code(full_body)))
        event_detail_status,event_detail_body=http_json(consumer_port,"GET",f"/api/consumer/community/meetings/{event_meeting_id}",headers=ch[other_consumer])
        expect(event_detail_status==200 and event_detail_body["meeting"]["events"][0]["attendee_count"]==1,"meeting detail projects attendance")
        cancel_attend,http_cancel_attend=http_json(consumer_port,"DELETE",f"/api/consumer/community/events/{event_id}/attendees/me",headers=ch[other_consumer])
        expect(cancel_attend==200 and http_cancel_attend.get("attendance",{}).get("status")=="cancelled","event attendance cancellation")

        meeting_room_status,meeting_room_body=post_json(consumer_port,f"/api/consumer/community/meetings/{event_meeting_id}/chat-room",{},idem(ch[other_consumer]))
        meeting_room_id=meeting_room_body.get("room",{}).get("id")
        group_send,group_msg=post_json(consumer_port,f"/api/consumer/community/chat/rooms/{meeting_room_id}/messages",{"body":"meeting room message"},idem(ch[other_consumer]))
        group_reply,group_reply_body=post_json(consumer_port,f"/api/consumer/community/chat/rooms/{meeting_room_id}/messages",{"body":"meeting host reply"},idem(ch[consumer_ref]))
        group_read,group_read_body=post_json(consumer_port,f"/api/consumer/community/chat/rooms/{meeting_room_id}/read-state",{"through_message_id":group_reply_body.get("message",{}).get("id")},ch[other_consumer])
        group_history,group_history_body=http_json(consumer_port,"GET",f"/api/consumer/community/chat/rooms/{meeting_room_id}/messages",headers=ch[other_consumer])
        expect(meeting_room_status in (200,201) and group_send==201 and group_reply==201 and group_read==200 and len(group_history_body.get("items",[]))==2,"meeting group chat, messages, and read state")
        room_member_status,room_member_body=http_json(consumer_port,"GET",f"/api/consumer/community/chat/rooms/{meeting_room_id}",headers=ch[other_consumer])
        room_host_status,room_host_body=http_json(consumer_port,"GET",f"/api/consumer/community/chat/rooms/{meeting_room_id}",headers=ch[consumer_ref])
        member_close,member_close_body=http_json(consumer_port,"POST",f"/api/consumer/community/chat/rooms/{meeting_room_id}/close",{},ch[other_consumer])
        host_close,host_close_body=http_json(consumer_port,"POST",f"/api/consumer/community/chat/rooms/{meeting_room_id}/close",{},ch[consumer_ref])
        expect(room_member_status==200 and room_member_body.get("room",{}).get("can_close") is False and room_host_status==200 and room_host_body.get("room",{}).get("can_close") is True and member_close==403 and host_close==200 and host_close_body.get("status")=="closed","meeting chat close is owner-only")

        market_payload={"title":"QA market item","category":"기타","description":"synthetic listing","price":4500,"region_label":"산본동"}
        market_status,market_body=post_json(consumer_port,"/api/consumer/market-items",market_payload,idem(ch[consumer_ref]))
        item=market_body.get("item",{}); item_id=item.get("id")
        market_list_status,market_list_body=http_json(consumer_port,"GET","/api/consumer/market-items?status=available&region=%EC%82%B0%EB%B3%B8%EB%8F%99",headers=ch[consumer_ref])
        market_detail_status,market_detail_body=http_json(consumer_port,"GET",f"/api/consumer/market-items/{item_id}",headers=ch[other_consumer])
        expect(market_status==201 and market_list_status==200 and any(x.get("id")==item_id for x in market_list_body.get("items",[])) and market_detail_status==200,"market create, list, and detail")
        market_room_status,market_room_body=post_json(consumer_port,f"/api/consumer/market-items/{item_id}/chat-room",{},idem(ch[other_consumer]))
        market_room_id=market_room_body.get("room",{}).get("id")
        market_message_key=str(uuid.uuid4())
        market_message_headers=dict(ch[other_consumer],**{"Idempotency-Key":market_message_key})
        market_send,market_msg=post_json(consumer_port,f"/api/consumer/community/chat/rooms/{market_room_id}/messages",{"body":"market buyer message"},market_message_headers)
        market_replay,market_replay_body=post_json(consumer_port,f"/api/consumer/community/chat/rooms/{market_room_id}/messages",{"body":"market buyer message"},market_message_headers)
        market_reply,market_reply_body=post_json(consumer_port,f"/api/consumer/community/chat/rooms/{market_room_id}/messages",{"body":"market seller reply"},idem(ch[consumer_ref]))
        market_read,market_read_body=post_json(consumer_port,f"/api/consumer/community/chat/rooms/{market_room_id}/read-state",{"through_message_id":market_reply_body.get("message",{}).get("id")},ch[other_consumer])
        market_history,market_history_body=http_json(consumer_port,"GET",f"/api/consumer/community/chat/rooms/{market_room_id}/messages",headers=ch[consumer_ref])
        expect(market_room_status in (200,201) and market_send==201 and market_replay in (200,201) and market_replay_body.get("message",{}).get("id")==market_msg.get("message",{}).get("id") and market_reply==201 and market_read==200 and len(market_history_body.get("items",[]))==2,"market chat, idempotent message replay, bidirectional delivery, and read state")
        status_reserved,reserved_body=http_json(consumer_port,"PATCH",f"/api/consumer/market-items/{item_id}/status",{"status":"reserved","expected_version":1},idem(ch[consumer_ref]))
        status_available,available_body=http_json(consumer_port,"PATCH",f"/api/consumer/market-items/{item_id}/status",{"status":"available","expected_version":2},idem(ch[consumer_ref]))
        status_sold,sold_body=http_json(consumer_port,"PATCH",f"/api/consumer/market-items/{item_id}/status",{"status":"sold","expected_version":3},idem(ch[consumer_ref]))
        closed_rooms,closed_rooms_body=http_json(consumer_port,"GET","/api/consumer/community/chat/rooms?type=market&status=closed",headers=ch[other_consumer])
        expect(status_reserved==200 and status_available==200 and status_sold==200 and sold_body.get("item",{}).get("status")=="sold" and any(x.get("id")==market_room_id for x in closed_rooms_body.get("items",[])),"market status transitions close linked chat room")

        detail_campaign_payload={"title":"QA linked meeting campaign","body":"synthetic placement","community_placement":"meeting_detail","linked_meeting_id":meeting_id,"linked_coupon_id":None}
        lcs,lcb=post_json(merchant_port,"/api/merchant/campaigns",detail_campaign_payload,idem(mh[merchant_ref]))
        linked_campaign=lcb.get("campaign",{}); linked_campaign_id=linked_campaign.get("id")
        expect(lcs==201 and linked_campaign.get("linked_coupon_id") is None and linked_campaign.get("community_placement")=="meeting_detail","campaign stores separate meeting placement and coupon link")
        forged_link,forged_link_body=post_json(merchant_port,"/api/merchant/campaigns",{"title":"forged placement","body":"test","community_placement":"meeting_detail","linked_meeting_id":meeting_id},idem(mh[other_merchant]))
        expect(forged_link==403 and err_code(forged_link_body)=="COMMUNITY_PLACEMENT_DENIED","campaign placement validates partner merchant ownership")
        linked_pub,linked_pub_body=post_json(merchant_port,f"/api/merchant/campaigns/{linked_campaign_id}/publish",{},idem(mh[merchant_ref]))
        detail_after_publish,detail_after_publish_body=http_json(consumer_port,"GET",f"/api/consumer/community/meetings/{meeting_id}",headers=ch[consumer_ref])
        feed_after_publish,feed_after_publish_body=http_json(consumer_port,"GET","/api/consumer/feed",headers=ch[consumer_ref])
        expect(linked_pub==200 and any(x.get("id")==linked_campaign_id for x in detail_after_publish_body.get("meeting",{}).get("campaigns",[])),"published linked campaign appears in meeting detail")
        expect(any(x.get("id")==linked_campaign_id and x.get("community_placement")=="meeting_detail" and x.get("linked_meeting_id")==meeting_id for x in feed_after_publish_body.get("items",[])),"meeting-linked campaign appears in general consumer feed")
        feed_campaign_payload={"title":"QA meeting feed campaign","body":"feed placement","community_placement":"meeting_feed"}
        fcs,fcb=post_json(merchant_port,"/api/merchant/campaigns",feed_campaign_payload,idem(mh[merchant_ref]))
        feed_campaign_id=fcb.get("campaign",{}).get("id")
        fpub,fpubb=post_json(merchant_port,f"/api/merchant/campaigns/{feed_campaign_id}/publish",{},idem(mh[merchant_ref]))
        meeting_list_after_campaign,http_meeting_list_after_campaign=http_json(consumer_port,"GET","/api/consumer/community/meetings",headers=ch[consumer_ref])
        meeting_feed_detail,meeting_feed_detail_body=http_json(consumer_port,"GET",f"/api/consumer/community/meetings/{meeting_id}",headers=ch[consumer_ref])
        expect(fcs==201 and fpub==200 and any(x.get("id")==feed_campaign_id for x in http_meeting_list_after_campaign.get("campaigns",[])),"published meeting-feed campaign appears on community listing")
        expect(meeting_feed_detail==200 and any(x.get("id")==feed_campaign_id for x in meeting_feed_detail_body.get("meeting",{}).get("campaigns",[])),"meeting-feed campaign appears in meeting detail")

        STAGE = "store profile and member PIN"
        profile={"store_name":"QA store","address":"Sandbox only","phone":"0000000000","latitude":37.4,"longitude":127.1}
        us,ub=http_json(merchant_port,"PUT","/api/merchant/me/store",profile,mh[merchant_ref])
        expect(us==200 and ub.get("store",{}).get("store_name")=="QA store","store profile update")
        gs,gb=http_json(merchant_port,"GET","/api/merchant/me/store",headers=mh[merchant_ref])
        expect(gs==200 and gb.get("store",{}).get("address")=="Sandbox only","store profile read")
        ms,mb=http_json(merchant_port,"GET","/api/merchant/members",headers=mh[merchant_ref])
        expect(ms==200 and any(x.get("login_id")==merchant_logins[0][0] for x in mb.get("items",[])),"merchant member list")
        ps,pb=http_json(merchant_port,"POST","/api/merchant/me/store-pin/change",{"current_pin":"1234","new_pin":"4321"},mh[merchant_ref])
        expect(ps==200 and pb.get("updated") is True,"account-scoped store PIN change")

        STAGE = "consumer merchant chat"
        kh=idem(ch[consumer_ref])
        cs,cb=post_json(consumer_port,"/api/consumer/me/conversations",{"merchant_ref":merchant_ref},kh)
        conv=cb.get("conversation",{}); conv_id=conv.get("id")
        expect(cs==201 and conv.get("merchant_ref")==merchant_ref,"consumer chat create")
        crs,crb=post_json(consumer_port,"/api/consumer/me/conversations",{"merchant_ref":merchant_ref},kh)
        expect(crs in (200,201) and crb.get("conversation",{}).get("id")==conv_id,"chat create idempotent replay")
        msend,mmsg=post_json(consumer_port,f"/api/consumer/me/conversations/{conv_id}/messages",{"body":"hello from consumer"},idem(ch[consumer_ref]))
        expect(msend==201 and mmsg.get("message",{}).get("sender_role")=="consumer","consumer chat message")
        mrecv,mrmsg=post_json(merchant_port,f"/api/merchant/conversations/{conv_id}/messages",{"body":"hello from merchant"},idem(mh[merchant_ref]))
        expect(mrecv==201 and mrmsg.get("message",{}).get("sender_role")=="merchant","merchant chat reply")
        foreign,fb=http_json(consumer_port,"GET",f"/api/consumer/me/conversations/{conv_id}",headers=ch[other_consumer])
        expect(foreign==404,"chat conversation consumer isolation")
        cmsgs,cmb=http_json(consumer_port,"GET",f"/api/consumer/me/conversations/{conv_id}/messages",headers=ch[consumer_ref])
        expect(cmsgs==200 and len(cmb.get("items",[]))==2,"chat message listing")
        read,readb=post_json(consumer_port,f"/api/consumer/me/conversations/{conv_id}/read-state",{"through_message_id":mmsg["message"]["id"]},ch[consumer_ref])
        expect(read==200,"chat read watermark")

        STAGE = "reservations and consumer state projection"
        rs,rb=post_json(consumer_port,"/api/consumer/reservations",{"merchant_ref":merchant_ref,"appointment_at":"2030-01-02T03:00:00Z","party_size":2},idem(ch[consumer_ref]))
        reservation=rb.get("reservation",{}); reservation_id=reservation.get("id")
        expect(rs==201 and reservation.get("status")=="pending","reservation create")
        rlist,rbody=http_json(merchant_port,"GET","/api/merchant/reservations?status=pending",headers=mh[merchant_ref])
        expect(rlist==200 and any(x.get("id")==reservation_id for x in rbody.get("items",[])),"merchant reservation list")
        status,b= http_json(merchant_port,"PATCH",f"/api/merchant/reservations/{reservation_id}/status",{"status":"approved","expected_version":1},idem(mh[merchant_ref]))
        expect(status==200 and b.get("reservation",{}).get("status")=="approved","reservation approve transition")
        status,b=http_json(consumer_port,"GET","/api/consumer/me/reservations?status=approved",headers=ch[consumer_ref])
        expect(status==200 and any(x.get("id")==reservation_id for x in b.get("items",[])),"consumer sees approved reservation")
        bad,badbody=http_json(merchant_port,"PATCH",f"/api/merchant/reservations/{reservation_id}/status",{"status":"pending","expected_version":2},idem(mh[merchant_ref]))
        expect(bad==409,"invalid reservation transition rejected")
        hidden,hb=http_json(consumer_port,"GET","/api/consumer/me/reservations?status=approved",headers=ch[other_consumer])
        expect(hidden==200 and all(x.get("id")!=reservation_id for x in hb.get("items",[])),"reservation consumer isolation")
        for index,(initial,target) in enumerate((("pending","rejected"),("pending","cancelled"),("approved","visited"),("approved","no_show"),("approved","cancelled")),start=3):
            create_status,create_body=post_json(consumer_port,"/api/consumer/reservations",{"merchant_ref":merchant_ref,"appointment_at":f"2030-01-{index:02d}T03:00:00Z"},idem(ch[consumer_ref]))
            rid=create_body.get("reservation",{}).get("id")
            expect(create_status==201 and rid,"additional reservation create")
            version=1
            if initial=="approved":
                approve_status,approve_body=http_json(merchant_port,"PATCH",f"/api/merchant/reservations/{rid}/status",{"status":"approved","expected_version":version},idem(mh[merchant_ref]))
                expect(approve_status==200 and approve_body.get("reservation",{}).get("status")=="approved","reservation transition to approved")
                version=2
            transition_status,transition_body=http_json(merchant_port,"PATCH",f"/api/merchant/reservations/{rid}/status",{"status":target,"expected_version":version},idem(mh[merchant_ref]))
            expect(transition_status==200 and transition_body.get("reservation",{}).get("status")==target,"reservation transition {} to {}".format(initial,target))
        cancel_status,cancel_body=post_json(consumer_port,"/api/consumer/reservations",{"merchant_ref":merchant_ref,"appointment_at":"2030-01-09T03:00:00Z"},idem(ch[consumer_ref]))
        cancel_id=cancel_body.get("reservation",{}).get("id")
        consumer_cancel_status,consumer_cancel_body=http_json(consumer_port,"PATCH",f"/api/consumer/me/reservations/{cancel_id}/cancel",{},idem(ch[consumer_ref]))
        expect(cancel_status==201 and consumer_cancel_status==200 and consumer_cancel_body.get("reservation",{}).get("status")=="cancelled","consumer cancels pending reservation")

        STAGE = "trial job application lifecycle"
        osx,ob=post_json(merchant_port,"/api/merchant/opportunities",{"kind":"trial","title":"QA trial","description":"test only"},idem(mh[merchant_ref]))
        opportunity=ob.get("opportunity",{}); opp_id=opportunity.get("id")
        expect(osx==201 and opportunity.get("kind")=="trial","merchant opportunity create")
        ol,olb=http_json(consumer_port,"GET","/api/consumer/opportunities?kind=trial",headers=ch[consumer_ref])
        expect(ol==200 and any(x.get("id")==opp_id for x in olb.get("items",[])),"consumer opportunity feed")
        aps,apb=post_json(consumer_port,f"/api/consumer/opportunities/{opp_id}/applications",{"answer":"sandbox applicant"},idem(ch[consumer_ref]))
        application=apb.get("application",{}); app_id=application.get("id")
        expect(aps==201 and application.get("status")=="submitted","consumer application submit")
        als,alb=http_json(merchant_port,"GET",f"/api/merchant/opportunities/{opp_id}/applications?status=submitted",headers=mh[merchant_ref])
        expect(als==200 and any(x.get("id")==app_id for x in alb.get("items",[])),"merchant applicant list")
        decision,dbody=http_json(merchant_port,"PATCH",f"/api/merchant/applications/{app_id}",{"status":"selected"},idem(mh[merchant_ref]))
        expect(decision==200 and dbody.get("application",{}).get("status")=="selected","merchant select applicant")
        appread,arb=http_json(consumer_port,"GET",f"/api/consumer/me/applications/{app_id}",headers=ch[consumer_ref])
        expect(appread==200 and arb.get("application",{}).get("status")=="selected","consumer application status projection")
        appforeign,afb=http_json(merchant_port,"GET",f"/api/merchant/applications/{app_id}",headers=mh[other_merchant])
        expect(appforeign==404,"application tenant isolation")
        other_apply,other_apply_body=post_json(consumer_port,f"/api/consumer/opportunities/{opp_id}/applications",{"answer":"second synthetic applicant"},idem(ch[other_consumer]))
        rejected_id=other_apply_body.get("application",{}).get("id")
        reject_status,reject_body=http_json(merchant_port,"PATCH",f"/api/merchant/applications/{rejected_id}",{"status":"rejected"},idem(mh[merchant_ref]))
        expect(other_apply==201 and reject_status==200 and reject_body.get("application",{}).get("status")=="rejected","merchant rejects applicant")
        job_status,job_body=post_json(merchant_port,"/api/merchant/opportunities",{"kind":"job","title":"QA job","description":"synthetic job"},idem(mh[merchant_ref]))
        job_id=job_body.get("opportunity",{}).get("id")
        job_apply,job_apply_body=post_json(consumer_port,f"/api/consumer/opportunities/{job_id}/applications",{"answer":"job applicant"},idem(ch[consumer_ref]))
        cancel_app_id=job_apply_body.get("application",{}).get("id")
        app_cancel,app_cancel_body=http_json(consumer_port,"DELETE",f"/api/consumer/me/applications/{cancel_app_id}",headers=ch[consumer_ref])
        expect(job_status==201 and job_apply==201 and app_cancel==200 and app_cancel_body.get("application",{}).get("status")=="cancelled","consumer cancels application")
        archive_status,archive_body=post_json(merchant_port,"/api/merchant/opportunities",{"kind":"trial","title":"QA archive","description":"synthetic archive"},idem(mh[merchant_ref]))
        archive_opp_id=archive_body.get("opportunity",{}).get("id")
        archive_apply,archive_apply_body=post_json(consumer_port,f"/api/consumer/opportunities/{archive_opp_id}/applications",{"answer":"archive applicant"},idem(ch[consumer_ref]))
        archive_app_id=archive_apply_body.get("application",{}).get("id")
        app_archive,app_archive_body=http_json(merchant_port,"DELETE",f"/api/merchant/applications/{archive_app_id}",headers=idem(mh[merchant_ref]))
        expect(archive_status==201 and archive_apply==201 and app_archive==200 and app_archive_body.get("application",{}).get("status")=="archived" and app_archive_body.get("application",{}).get("archived_at"),"merchant archives application without deleting row")

        STAGE = "wallet internal credit and ad spend"
        def internal_credit(owner_role,owner_ref,amount,key):
            path=f"/api/internal/v1/wallets/{owner_role}/{owner_ref}/credits"
            payload={"amount":amount,"reason":"isolated qa credit"}
            raw=json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
            ts=str(int(time.time()))
            message=f"POST\n{path}\n{ts}\n{key}\n".encode()+raw
            sig=hmac.new(internal_secret.encode(),message,hashlib.sha256).hexdigest()
            return http_json(merchant_port,"POST",path,payload,{"Idempotency-Key":key,"X-Internal-Timestamp":ts,"X-Internal-Signature":sig})
        wkey=str(uuid.uuid4()); ws,wb=internal_credit("merchant",merchant_ref,10000,wkey)
        expect(ws==201 and wb.get("wallet",{}).get("balance")==10000,"internal wallet credit")
        wrs,wrb=internal_credit("merchant",merchant_ref,10000,wkey)
        expect(wrs in (200,201) and wrb.get("wallet",{}).get("balance")==10000,"wallet credit idempotent replay")
        consumer_wallet_key=str(uuid.uuid4()); cws,cwb=internal_credit("consumer",consumer_ref,5000,consumer_wallet_key)
        expect(cws==201 and cwb.get("wallet",{}).get("balance")==5000,"consumer wallet credit")
        wview,wvb=http_json(merchant_port,"GET","/api/merchant/me/wallet",headers=mh[merchant_ref])
        expect(wview==200 and wvb.get("wallet",{}).get("balance")==10000,"merchant wallet read")
        forged_headers=dict(mh[merchant_ref],**{"X-Merchant-Ref":other_merchant})
        forged_status,forged_body=http_json(merchant_port,"GET","/api/merchant/me/wallet",headers=forged_headers)
        expect(forged_status==403 and err_code(forged_body)=="STORE_ACCESS_DENIED","extension wallet rejects forged merchant header")
        # Publish a second campaign for billable ad-spend test.
        cps,cpb=post_json(merchant_port,"/api/merchant/campaigns",{"title":"ad campaign","body":"test"},idem(mh[merchant_ref]))
        ad_id=cpb.get("campaign",{}).get("id")
        http_json(merchant_port,"POST",f"/api/merchant/campaigns/{ad_id}/publish",{},idem(mh[merchant_ref]))
        ass,asb=post_json(merchant_port,f"/api/merchant/campaigns/{ad_id}/ad-spend",{"amount":2500},idem(mh[merchant_ref]))
        expect(ass==200 and asb.get("wallet",{}).get("balance")==7500,"campaign ad spend internal ledger debit")
        led,ledb=http_json(merchant_port,"GET","/api/merchant/me/wallet/ledger?limit=20",headers=mh[merchant_ref])
        expect(led==200 and len(ledb.get("items",[]))>=2,"wallet ledger list")
        badsig=http_json(merchant_port,"POST",f"/api/internal/v1/wallets/merchant/{merchant_ref}/credits",{"amount":1,"reason":"test"},{"Idempotency-Key":str(uuid.uuid4()),"X-Internal-Timestamp":str(int(time.time())),"X-Internal-Signature":"0"*64})
        expect(badsig[0]==401,"internal wallet rejects forged signature")

        STAGE = "notifications read state"
        ns,nb=http_json(consumer_port,"GET","/api/consumer/me/notifications/unread-count",headers=ch[consumer_ref])
        expect(ns==200 and nb.get("unread_count",0)>=1,"consumer receives application status notification")
        nl,nlb=http_json(consumer_port,"GET","/api/consumer/me/notifications?unread_only=true",headers=ch[consumer_ref])
        expect(nl==200 and len(nlb.get("items",[]))>=1,"consumer notification list")
        nid=nlb["items"][0]["id"]
        nr,nrb=http_json(consumer_port,"PATCH",f"/api/consumer/me/notifications/{nid}/read",{},ch[consumer_ref])
        expect(nr==200,"consumer notification read")
        mn,mnb=http_json(merchant_port,"GET","/api/merchant/me/notifications/unread-count",headers=mh[merchant_ref])
        expect(mn==200,"merchant notification count endpoint")
        mread,mrb=http_json(merchant_port,"POST","/api/merchant/me/notifications/read-all",{},mh[merchant_ref])
        expect(mread==200,"merchant read all notifications")

        STAGE = "support ticket workflow"
        ts,tb=post_json(consumer_port,"/api/consumer/me/support-tickets",{"merchant_ref":merchant_ref,"subject":"QA help","body":"sandbox question"},idem(ch[consumer_ref]))
        ticket=tb.get("ticket",{}); ticket_id=ticket.get("id")
        expect(ts==201 and ticket.get("status")=="open","consumer support ticket create")
        tls,tlb=http_json(merchant_port,"GET","/api/merchant/me/support-tickets",headers=mh[merchant_ref])
        expect(tls==200 and any(x.get("id")==ticket_id for x in tlb.get("items",[])),"merchant support inbox")
        tr,treply=post_json(merchant_port,f"/api/merchant/me/support-tickets/{ticket_id}/messages",{"body":"sandbox reply"},idem(mh[merchant_ref]))
        expect(tr==201,"merchant support reply")
        tr2,treply2=post_json(consumer_port,f"/api/consumer/me/support-tickets/{ticket_id}/messages",{"body":"thanks"},idem(ch[consumer_ref]))
        expect(tr2==201,"consumer support reply")
        close,closebody=http_json(consumer_port,"PATCH",f"/api/consumer/me/support-tickets/{ticket_id}",{"status":"closed"},ch[consumer_ref])
        expect(close==200 and closebody.get("ticket",{}).get("status")=="closed","consumer closes support ticket")
        foreign,foreignbody=http_json(consumer_port,"GET",f"/api/consumer/me/support-tickets/{ticket_id}",headers=ch[other_consumer])
        expect(foreign==404,"support ticket consumer isolation")

        STAGE = "cross-domain notifications and final state"
        # Reservation approval generated an in-app alert; status read is tenant scoped.
        alln,allnb=http_json(consumer_port,"GET","/api/consumer/me/notifications?limit=100",headers=ch[consumer_ref])
        expect(alln==200 and len(allnb.get("items",[]))>=2,"consumer notifications reflect approved reservation and application")
        # Ensure a campaign end removes it from the public feed and owner soft-delete leaves no feed row.
        es,eb=post_json(merchant_port,f"/api/merchant/campaigns/{camp_id}/end",{},idem(mh[merchant_ref]))
        expect(es==200 and eb.get("campaign",{}).get("status")=="ended","campaign end")
        fs2,fb2=http_json(consumer_port,"GET","/api/consumer/feed",headers=ch[consumer_ref])
        expect(fs2==200 and all(x.get("id")!=camp_id for x in fb2.get("items",[])),"ended campaign removed from feed")
        # Coupon API remains available and its current contract is unchanged.
        coupon_status,coupon_body=http_json(consumer_port,"GET","/api/consumer/coupons",headers=ch[consumer_ref])
        expect(coupon_status==200 and coupon_body.get("coupons")==[],"existing consumer coupon list remains intact")
        passed=True
    finally:
        if db_conn is not None:
            try: db_conn.close()
            except Exception: pass
        for proc in reversed(processes):
            try:
                proc.terminate(); proc.wait(timeout=5)
            except Exception:
                try: proc.kill(); proc.wait(timeout=5)
                except Exception: pass
        cleanup_ok=all(proc.poll() is not None for proc in processes)
        if db_created:
            result=root_sql(f"DROP DATABASE IF EXISTS `{db_name}`;\nDROP USER IF EXISTS '{db_user}'@'127.0.0.1';\n",check=False)
            verify=root_sql("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='{}';\nSELECT COUNT(*) FROM mysql.user WHERE User='{}' AND Host='127.0.0.1';\n".format(db_name,db_user),check=False) if result.returncode==0 else result
            cleanup_ok=cleanup_ok and result.returncode==0 and verify.returncode==0 and verify.stdout.splitlines()==["0","0"]
        shutil.rmtree(work,ignore_errors=True)
        cleanup_ok=cleanup_ok and not work.exists()
        if started_db_service:
            stop=subprocess.run(["systemctl","stop","mariadb"],check=False)
            inactive=subprocess.run(["systemctl","is-active","--quiet","mariadb"],check=False).returncode!=0
            cleanup_ok=cleanup_ok and stop.returncode==0 and inactive
        if cleanup_ok:
            print("temporary database/user/processes/files removed",flush=True)
        else:
            print("CLEANUP REQUIRED: isolated resource cleanup verification failed",flush=True)
            raise RuntimeError("isolated cleanup verification failed")
    if not passed:
        raise RuntimeError("isolated E2E did not complete")
    print("PASS: only synthetic data; no production DB, services, dashboard, Nginx, CORS, Publish, or Auto Top-Up touched",flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        detail = ": " + str(exc) if isinstance(exc, AssertionError) else ""
        print("FAIL at phase: " + STAGE + " (" + type(exc).__name__ + ")" + detail,flush=True)
        sys.exit(1)
