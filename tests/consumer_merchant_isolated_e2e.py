#!/usr/bin/env python3
"""Isolated consumer-to-merchant coupon E2E for the v1 handlers.

Run on the server as OS root with the merchant venv Python. This creates a
uniquely named temporary MariaDB schema and restricted user, inserts only
synthetic fixtures, runs temporary copies of the 5101/5102 source on 127.0.0.1
ephemeral ports, exercises the HTTP handlers, then stops both
processes and drops the temporary schema/user/files. It never connects to or
copies the production tkb_v2 database and does not touch systemd, Nginx, CORS,
or the deployed source files. Set COUPON_E2E_CONSUMER_SOURCE to test a candidate
5101 file without installing it into the system service first.
"""
import base64
import hashlib
import http.client
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid
import zlib
from pathlib import Path

MYSQL = shutil.which("mariadb")
CONSUMER_SOURCE = Path(os.environ.get("COUPON_E2E_CONSUMER_SOURCE", "/opt/tkb-v2/consumer/server.py"))
MERCHANT_SOURCE = Path(os.environ.get("COUPON_E2E_MERCHANT_SOURCE", "/opt/tkb-v2/merchant/server.py"))
MYSQL_SOCKET = os.environ.get("COUPON_E2E_MYSQL_SOCKET")
DB_PORT = int(os.environ.get("COUPON_E2E_DB_PORT", "3306"))
MEDIA_MIGRATION = Path(__file__).resolve().parents[1] / "migrations" / "20261231_coupon_media_fields.sql"
CURRENT_STAGE = "preflight"


def make_test_png():
    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xffffffff))

    pixels = b"\x00" + bytes((240, 96, 24, 255)) * 2
    pixels += b"\x00" + bytes((32, 120, 220, 255)) * 2
    header = struct.pack(">IIBBBBB", 2, 2, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(pixels)) + chunk(b"IEND", b""))


def make_test_mp4(work_dir):
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise RuntimeError("ffmpeg is required to generate the isolated MP4 fixture")
    fixture_path = work_dir / "qa-e2e-tiny.mp4"
    result = subprocess.run(
        [ffmpeg, "-v", "error", "-f", "lavfi", "-i", "color=c=blue:s=16x16:r=2:d=0.5",
         "-an", "-c:v", "mpeg4", "-movflags", "+faststart", "-y", str(fixture_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError("ffmpeg could not generate the isolated MP4 fixture")
    content = fixture_path.read_bytes()
    if len(content) < 12 or content[4:8] != b"ftyp":
        raise RuntimeError("generated isolated video is not an MP4 file")
    return content


def root_sql(sql, check=True):
    if not MYSQL:
        raise RuntimeError("mariadb CLI unavailable")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"}
    command = [MYSQL, "--protocol=socket", "-uroot", "--batch", "--skip-column-names"]
    if MYSQL_SOCKET:
        command.extend(["--socket", MYSQL_SOCKET])
    result = subprocess.run(
        command,
        input=sql,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=30,
    )
    if check and result.returncode != 0:
        raise RuntimeError("MariaDB administrative operation failed")
    return result


def password_hash(raw):
    iterations = 210000
    salt = secrets.token_bytes(24)
    digest = hashlib.pbkdf2_hmac("sha256", raw.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def new_port():
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def http_json(port, method, path, payload=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    body = None if payload is None else json.dumps(payload, separators=(",", ":"))
    request_headers = dict(headers or {})
    if payload is not None:
        request_headers["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=body, headers=request_headers)
        response = conn.getresponse()
        raw = response.read()
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
        return response.status, parsed
    finally:
        conn.close()


def http_multipart(port, path, filename, mime_type, content, headers=None, field_name="file"):
    boundary = "----CouponMediaE2E" + secrets.token_hex(12)
    if any(ch in filename for ch in '\r\n"') or any(ch in field_name for ch in '\r\n"'):
        raise ValueError("unsafe test multipart header value")
    body = (
        ("--" + boundary + "\r\n").encode("ascii")
        + (f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n').encode("ascii")
        + (f"Content-Type: {mime_type}\r\n\r\n").encode("ascii")
        + content
        + ("\r\n--" + boundary + "--\r\n").encode("ascii")
    )
    request_headers = dict(headers or {})
    request_headers["Content-Type"] = "multipart/form-data; boundary=" + boundary
    request_headers["Content-Length"] = str(len(body))
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request("POST", path, body=body, headers=request_headers)
        response = conn.getresponse()
        raw = response.read()
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
        return response.status, parsed
    finally:
        conn.close()


def http_media_get(port, url, headers=None):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme:
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.port != port:
            raise RuntimeError("test media URL escaped the loopback API origin")
        path = parsed.path + (("?" + parsed.query) if parsed.query else "")
    else:
        path = url
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request("GET", path, headers=dict(headers or {}))
        response = conn.getresponse()
        content = response.read()
        return response.status, response.getheader("Content-Type", ""), content, response.getheaders()
    finally:
        conn.close()


def get_error_code(body):
    error = body.get("error") if isinstance(body, dict) else None
    if isinstance(error, dict):
        return error.get("code")
    return error if isinstance(error, str) else None


def expect(condition, label):
    if not condition:
        raise AssertionError(label)
    print(label + ": PASS")


def call_expect(port, method, path, payload, headers, status_expected, code_expected, label):
    status, body = http_json(port, method, path, payload, headers)
    expect(status == status_expected and get_error_code(body) == code_expected, label)
    return body


def reserve_ports():
    # Bind two different loopback ports at once to avoid selecting the same one.
    sockets = []
    try:
        for _ in range(2):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
        ports = [sock.getsockname()[1] for sock in sockets]
        if ports[0] == ports[1]:
            raise RuntimeError("temporary port allocation collision")
        return ports
    finally:
        for sock in sockets:
            sock.close()


def start_service(python, source_path, env, cwd, processes):
    proc = subprocess.Popen(
        [python, str(source_path)],
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    processes.append(proc)
    return proc


def wait_health(proc, port):
    for _ in range(80):
        if proc.poll() is not None:
            raise RuntimeError("temporary API process exited")
        try:
            status, body = http_json(port, "GET", "/health")
            if status == 200 and body.get("ok") is True:
                return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError("temporary API health check timed out")


def main():
    global CURRENT_STAGE
    if os.geteuid() != 0:
        raise RuntimeError("run as OS root")
    if not CONSUMER_SOURCE.is_file() or not MERCHANT_SOURCE.is_file():
        raise RuntimeError("deployed API source not found")

    # Validate both test-only configuration substitution points before creating DB objects.
    consumer_text = CONSUMER_SOURCE.read_text(encoding="utf-8")
    merchant_text = MERCHANT_SOURCE.read_text(encoding="utf-8")
    if consumer_text.count("PORT = 5101") != 1:
        raise RuntimeError("consumer port config anchor mismatch")
    merchant_anchor = 'ENV_PATH = "/opt/tkb-v2/merchant/.env"'
    if merchant_text.count(merchant_anchor) != 1:
        raise RuntimeError("merchant env config anchor mismatch")

    CURRENT_STAGE = "MariaDB root socket preflight"
    probe = root_sql("SELECT 1;\n")
    if probe.stdout.strip() != "1":
        raise RuntimeError("MariaDB root socket preflight failed")

    tag = secrets.token_hex(6)
    db_name = "tkb_coupon_e2e_" + tag
    db_user = "tkbqa_e2e_" + tag
    db_pass = secrets.token_hex(24)
    jwt_secret = secrets.token_hex(32)
    redemption_secret = secrets.token_hex(32)
    consumer_ref = "qa_consumer_" + tag
    merchant_ref = "qa_merchant_" + tag
    consumer_login = "qa_consumer_login_" + tag
    merchant_login = "qa_merchant_login_" + tag
    consumer_password = secrets.token_hex(18)
    merchant_password = secrets.token_hex(18)
    store_pin = "%04d" % secrets.randbelow(10000)
    wrong_pin = "%04d" % ((int(store_pin) + 1) % 10000)

    work = Path(tempfile.mkdtemp(prefix="tkb-coupon-e2e-"))
    os.chmod(work, 0o700)
    cleanup_required = False
    processes = []
    db_conn = None
    passed = False

    try:
        CURRENT_STAGE = "temporary schema creation"
        cleanup_required = True
        ddl = f"""
CREATE DATABASE `{db_name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER '{db_user}'@'127.0.0.1' IDENTIFIED BY '{db_pass}';
GRANT SELECT, INSERT, UPDATE ON `{db_name}`.* TO '{db_user}'@'127.0.0.1';
CREATE TABLE `{db_name}`.coupons (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  merchant_ref VARCHAR(64) NOT NULL,
  title VARCHAR(120) NOT NULL,
  status ENUM('draft','published','closed') NOT NULL DEFAULT 'draft',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE `{db_name}`.coupon_claims (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  coupon_id BIGINT UNSIGNED NOT NULL,
  consumer_ref VARCHAR(64) NOT NULL,
  status ENUM('claimed','redeemed','cancelled') NOT NULL DEFAULT 'claimed',
  claimed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_coupon_consumer (coupon_id, consumer_ref),
  CONSTRAINT fk_claim_coupon FOREIGN KEY (coupon_id) REFERENCES `{db_name}`.coupons (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE `{db_name}`.coupon_api_rules (
  coupon_id BIGINT UNSIGNED NOT NULL,
  api_status ENUM('scheduled','published','paused','ended') NOT NULL DEFAULT 'scheduled',
  usage_starts_at DATETIME NOT NULL,
  usage_ends_at DATETIME NOT NULL,
  description TEXT DEFAULT NULL,
  benefit VARCHAR(255) DEFAULT NULL,
  store_id VARCHAR(64) NOT NULL,
  store_name VARCHAR(255) NOT NULL,
  store_address VARCHAR(512) DEFAULT NULL,
  membership_required TINYINT(1) NOT NULL DEFAULT 0,
  adult_only TINYINT(1) NOT NULL DEFAULT 0,
  stock_limit INT UNSIGNED DEFAULT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (coupon_id),
  KEY idx_coupon_api_status_period (api_status, usage_starts_at, usage_ends_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE `{db_name}`.idempotency_keys (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  operation VARCHAR(48) NOT NULL,
  actor_ref VARCHAR(64) NOT NULL,
  idempotency_key VARCHAR(128) NOT NULL,
  request_hash CHAR(64) NOT NULL,
  response_status SMALLINT UNSIGNED DEFAULT NULL,
  response_json MEDIUMTEXT DEFAULT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at DATETIME NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_idempotency_operation_actor_key (operation, actor_ref, idempotency_key),
  KEY idx_idempotency_expiry (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE `{db_name}`.coupon_redemptions (
  redemption_id VARCHAR(48) NOT NULL,
  consumer_coupon_id BIGINT UNSIGNED NOT NULL,
  coupon_id BIGINT UNSIGNED NOT NULL,
  consumer_ref VARCHAR(64) NOT NULL,
  merchant_ref VARCHAR(64) NOT NULL,
  verification_code_hash CHAR(64) NOT NULL,
  status ENUM('pending','redeemed','expired','cancelled') NOT NULL DEFAULT 'pending',
  pin_attempts SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  expires_at DATETIME NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  redeemed_at DATETIME DEFAULT NULL,
  PRIMARY KEY (redemption_id),
  KEY idx_redemption_claim_status (consumer_coupon_id, status),
  KEY idx_redemption_merchant_status (merchant_ref, status, expires_at),
  KEY idx_redemption_code_hash (verification_code_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE `{db_name}`.merchant_store_auth (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  login_id VARCHAR(128) NOT NULL,
  merchant_ref VARCHAR(64) NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  store_pin_hash VARCHAR(255) NOT NULL,
  is_active TINYINT(1) NOT NULL DEFAULT 1,
  failed_login_attempts SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  login_locked_until DATETIME DEFAULT NULL,
  failed_pin_attempts SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  pin_locked_until DATETIME DEFAULT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_merchant_store_auth_login (login_id),
  KEY idx_merchant_store_auth_ref (merchant_ref)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE `{db_name}`.campaigns (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  merchant_ref VARCHAR(64) NOT NULL,
  title VARCHAR(120) NOT NULL,
  body TEXT NOT NULL,
  linked_coupon_id BIGINT UNSIGNED DEFAULT NULL,
  community_placement ENUM('none','meeting_feed','meeting_detail') NOT NULL DEFAULT 'none',
  linked_meeting_id BIGINT UNSIGNED DEFAULT NULL,
  status ENUM('draft','published','ended','deleted') NOT NULL DEFAULT 'draft',
  starts_at DATETIME DEFAULT NULL,
  ends_at DATETIME DEFAULT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  deleted_at DATETIME DEFAULT NULL,
  PRIMARY KEY (id),
  KEY idx_campaign_feed (status,starts_at,ends_at,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
"""
        root_sql(ddl)
        CURRENT_STAGE = "additive coupon media migration"
        migration = MEDIA_MIGRATION.read_text(encoding="utf-8")
        root_sql(f"USE `{db_name}`;\n" + migration)

        CURRENT_STAGE = "synthetic fixture creation"
        mysql_connector = __import__("mysql.connector", fromlist=["connect"])
        db_conn = mysql_connector.connect(
            host="127.0.0.1", port=DB_PORT, user=db_user, password=db_pass,
            database=db_name, autocommit=True, connection_timeout=5,
        )
        cur = db_conn.cursor()
        coupon_specs = [
            ("qa-e2e-main-" + tag, "published", "past", "future"),
            ("qa-e2e-paused-" + tag, "paused", "past", "future"),
            ("qa-e2e-ended-" + tag, "ended", "past", "future"),
            ("qa-e2e-expired-" + tag, "published", "past", "past"),
            ("qa-e2e-scheduled-" + tag, "scheduled", "future", "future"),
        ]
        coupon_ids = {}
        for title, api_status, start_state, end_state in coupon_specs:
            cur.execute(
                "INSERT INTO coupons (merchant_ref,title,status,created_at) "
                "VALUES (%s,%s,'published',UTC_TIMESTAMP())",
                (merchant_ref, title),
            )
            coupon_id = cur.lastrowid
            coupon_ids[title] = coupon_id
            start_expr = "DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 HOUR)" if start_state == "past" else "DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 HOUR)"
            end_expr = "DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 MINUTE)" if end_state == "past" else "DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 DAY)"
            cur.execute(
                "INSERT INTO coupon_api_rules "
                "(coupon_id,api_status,usage_starts_at,usage_ends_at,description,benefit,store_id,store_name,store_address,membership_required,adult_only,stock_limit) "
                f"VALUES (%s,%s,{start_expr},{end_expr},%s,%s,%s,%s,%s,0,0,20)",
                (coupon_id, api_status, "synthetic e2e fixture", "synthetic benefit", "qa-store-" + tag, "isolated QA store", "local test only"),
            )
        usable_coupon_id = coupon_ids["qa-e2e-main-" + tag]
        cur.execute(
            "INSERT INTO merchant_store_auth (login_id,merchant_ref,password_hash,store_pin_hash,is_active) "
            "VALUES (%s,%s,%s,%s,1)",
            (merchant_login, merchant_ref, password_hash(merchant_password), password_hash(store_pin)),
        )
        cur.close()
        db_conn.close()
        db_conn = None

        CURRENT_STAGE = "temporary API setup"
        consumer_port, merchant_port = reserve_ports()
        consumer_dir = work / "consumer_service"
        merchant_dir = work / "merchant_service"
        consumer_dir.mkdir(mode=0o700)
        merchant_dir.mkdir(mode=0o700)
        consumer_copy = consumer_dir / "server.py"
        merchant_copy = merchant_dir / "server.py"
        consumer_copy.write_text(consumer_text.replace("PORT = 5101", f"PORT = {consumer_port}", 1), encoding="utf-8")
        consumer_extensions = CONSUMER_SOURCE.with_name("extensions.py")
        consumer_community = CONSUMER_SOURCE.with_name("community.py")
        merchant_extensions = MERCHANT_SOURCE.with_name("extensions.py")
        if not consumer_extensions.is_file() or not consumer_community.is_file() or not merchant_extensions.is_file():
            raise RuntimeError("service extension module not found")
        (consumer_dir / "extensions.py").write_text(consumer_extensions.read_text(encoding="utf-8"), encoding="utf-8")
        (consumer_dir / "community.py").write_text(consumer_community.read_text(encoding="utf-8"), encoding="utf-8")
        (merchant_dir / "extensions.py").write_text(merchant_extensions.read_text(encoding="utf-8"), encoding="utf-8")
        merchant_env_path = work / "merchant.env"
        merchant_env_path.write_text(
            "DB_HOST=127.0.0.1\n"
            f"DB_PORT={DB_PORT}\n"
            f"DB_USER={db_user}\nDB_PASS={db_pass}\nDB_NAME={db_name}\nAPP_PORT={merchant_port}\n",
            encoding="utf-8",
        )
        os.chmod(consumer_copy, 0o600)
        os.chmod(merchant_env_path, 0o600)
        merchant_copy.write_text(
            merchant_text.replace(merchant_anchor, "ENV_PATH = " + repr(str(merchant_env_path)), 1),
            encoding="utf-8",
        )
        os.chmod(merchant_copy, 0o600)

        consumer_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "DB_HOST": "127.0.0.1",
            "DB_PORT": str(DB_PORT),
            "DB_USER": db_user,
            "DB_PASS": db_pass,
            "DB_NAME": db_name,
            "CONSUMER_JWT_SECRET": jwt_secret,
            "REDEMPTION_CODE_SECRET": redemption_secret,
            "CONSUMER_AUTH_USERS_JSON": json.dumps({
                consumer_login: {
                    "consumer_ref": consumer_ref,
                    "password_hash": password_hash(consumer_password),
                }
            }, separators=(",", ":")),
        }
        merchant_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "MERCHANT_JWT_SECRET": jwt_secret,
            "REDEMPTION_CODE_SECRET": redemption_secret,
            "MEDIA_STORAGE_DIR": str(work / "media_storage"),
            "MEDIA_PUBLIC_BASE_URL": f"http://127.0.0.1:{merchant_port}",
        }
        python = sys.executable
        consumer_proc = start_service(python, consumer_copy, consumer_env, consumer_dir, processes)
        merchant_proc = start_service(python, merchant_copy, merchant_env, merchant_dir, processes)
        wait_health(consumer_proc, consumer_port)
        wait_health(merchant_proc, merchant_port)

        CURRENT_STAGE = "consumer auth and login route check"
        unauth_status, unauth_body = http_json(consumer_port, "GET", "/api/consumer/coupons")
        expect(unauth_status == 401 and get_error_code(unauth_body) == "AUTH_REQUIRED", "consumer unauthenticated request 401")
        login_payload = {"login_id": consumer_login, "password": consumer_password}
        secure_login_headers = {"X-Forwarded-Proto": "https"}
        alias_status, alias_body = http_json(
            consumer_port, "POST", "/api/consumer/auth/login", login_payload, secure_login_headers
        )
        alias_token = alias_body.get("access_token")
        expect(
            alias_status == 200 and isinstance(alias_token, str) and bool(alias_token),
            "consumer login alias /api/consumer/auth/login",
        )

        alias_bad_status, _ = http_json(
            consumer_port,
            "POST",
            "/api/consumer/auth/login",
            {"login_id": consumer_login, "password": consumer_password + "-wrong"},
            secure_login_headers,
        )
        expect(alias_bad_status == 401, "consumer login alias wrong password 401")

        status, body = http_json(
            consumer_port, "POST", "/api/v1/auth/login",
            {"login_id": consumer_login, "password": consumer_password + "-wrong"},
            secure_login_headers,
        )
        expect(status == 401, "consumer legacy login wrong password 401")
        login_status, login_body = http_json(
            consumer_port, "POST", "/api/v1/auth/login", login_payload,
            secure_login_headers,
        )
        legacy_token = login_body.get("access_token")
        expect(
            login_status == 200 and isinstance(legacy_token, str) and bool(legacy_token),
            "consumer legacy login backward compatibility",
        )
        consumer_token = alias_token
        consumer_headers = {"Authorization": "Bearer " + consumer_token}

        CURRENT_STAGE = "consumer coupon list/detail and request validation"
        list_status, list_body = http_json(consumer_port, "GET", "/api/consumer/coupons", headers=consumer_headers)
        if list_status != 200 or len(list_body.get("coupons", [])) != 5:
            print(
                "coupon list diagnostic: status=" + str(list_status)
                + " error_code=" + str(get_error_code(list_body))
                + " coupon_count=" + str(len(list_body.get("coupons", [])))
            )
        expect(list_status == 200 and len(list_body.get("coupons", [])) == 5, "consumer coupon list API")
        detail_status, detail_body = http_json(
            consumer_port, "GET", f"/api/consumer/coupons/{usable_coupon_id}", headers=consumer_headers
        )
        expect(detail_status == 200 and detail_body.get("coupon", {}).get("id") == usable_coupon_id, "consumer coupon detail API")
        invalid_status, invalid_body = http_json(
            consumer_port, "GET", "/api/consumer/me/coupons?status=not-a-status", headers=consumer_headers
        )
        expect(invalid_status == 400 and get_error_code(invalid_body) == "INVALID_STATUS", "invalid coupon-box filter 400")

        CURRENT_STAGE = "consumer claim, idempotency, and status guards"
        claim_path = f"/api/consumer/coupons/{usable_coupon_id}/claims"
        missing_key_status, missing_key_body = http_json(
            consumer_port, "POST", claim_path, headers=consumer_headers
        )
        expect(missing_key_status == 400 and get_error_code(missing_key_body) == "INVALID_IDEMPOTENCY_KEY", "claim without Idempotency-Key 400")
        claim_key = str(uuid.uuid4())
        claim_headers = dict(consumer_headers, **{"Idempotency-Key": claim_key})
        claim_status, claim_body = http_json(consumer_port, "POST", claim_path, headers=claim_headers)
        claim = claim_body.get("claim", {})
        claim_id = claim.get("consumer_coupon_id")
        expect(claim_status == 201 and claim.get("status") == "usable" and isinstance(claim_id, int), "consumer claim API")
        replay_status, replay_body = http_json(consumer_port, "POST", claim_path, headers=claim_headers)
        expect(replay_status == 200 and replay_body.get("claim", {}).get("consumer_coupon_id") == claim_id, "claim same-key idempotent replay")
        duplicate_status, duplicate_body = http_json(
            consumer_port, "POST", claim_path,
            headers=dict(consumer_headers, **{"Idempotency-Key": str(uuid.uuid4())}),
        )
        expect(duplicate_status == 409 and get_error_code(duplicate_body) == "ALREADY_CLAIMED", "duplicate claim blocked")

        expected_blockers = [
            (coupon_ids["qa-e2e-paused-" + tag], "COUPON_PAUSED"),
            (coupon_ids["qa-e2e-ended-" + tag], "COUPON_ENDED"),
            (coupon_ids["qa-e2e-expired-" + tag], "COUPON_EXPIRED"),
            (coupon_ids["qa-e2e-scheduled-" + tag], "COUPON_NOT_STARTED"),
        ]
        for blocked_coupon_id, expected_code in expected_blockers:
            blocked_status, blocked_body = http_json(
                consumer_port,
                "POST",
                f"/api/consumer/coupons/{blocked_coupon_id}/claims",
                headers=dict(consumer_headers, **{"Idempotency-Key": str(uuid.uuid4())}),
            )
            expect(
                blocked_status == 409 and get_error_code(blocked_body) == expected_code,
                "claim guard " + expected_code,
            )

        box_status, box_body = http_json(
            consumer_port, "GET", "/api/consumer/me/coupons?status=usable", headers=consumer_headers
        )
        expect(
            box_status == 200 and len(box_body.get("items", [])) == 1
            and box_body["items"][0].get("consumer_coupon_id") == claim_id,
            "consumer coupon box usable after claim",
        )

        CURRENT_STAGE = "redemption intent and merchant confirmation"
        intent_path = f"/api/consumer/me/coupons/{claim_id}/redemption-intents"
        intent_key = str(uuid.uuid4())
        intent_headers = dict(consumer_headers, **{"Idempotency-Key": intent_key})
        intent_status, intent_body = http_json(consumer_port, "POST", intent_path, headers=intent_headers)
        redemption = intent_body.get("redemption", {})
        redemption_id = redemption.get("id")
        verification_code = redemption.get("verification_code")
        expect(
            intent_status == 201 and redemption.get("status") == "pending"
            and isinstance(redemption_id, str) and isinstance(verification_code, str)
            and len(verification_code) == 8,
            "consumer redemption-intent API",
        )
        expect(redemption_id.startswith("rdm_"), "redemption.id uses rdm_ identifier")
        replay_intent_status, replay_intent_body = http_json(
            consumer_port, "POST", intent_path, headers=intent_headers
        )
        expect(
            replay_intent_status == 200
            and replay_intent_body.get("redemption", {}).get("verification_code") == verification_code,
            "redemption intent same-key replay regenerates same code",
        )
        pending_status, pending_body = http_json(
            consumer_port,
            "POST",
            intent_path,
            headers=dict(consumer_headers, **{"Idempotency-Key": str(uuid.uuid4())}),
        )
        expect(pending_status == 409 and get_error_code(pending_body) == "REDEMPTION_PENDING", "second pending intent blocked")

        CURRENT_STAGE = "merchant login and confirmation authorization"
        merchant_login = {"login_id": merchant_login, "password": merchant_password}
        merchant_login_headers = {"X-Forwarded-Proto": "https"}
        bad_login_status, _ = http_json(
            merchant_port, "POST", "/api/v1/business/auth/login",
            {"login_id": merchant_login["login_id"], "password": merchant_password + "-wrong"},
            merchant_login_headers,
        )
        expect(bad_login_status == 401, "merchant business login alias wrong password 401")
        merchant_status, merchant_body = http_json(
            merchant_port, "POST", "/api/v1/business/auth/login", merchant_login, merchant_login_headers
        )
        merchant_token = merchant_body.get("access_token")
        expect(
            merchant_status == 200 and isinstance(merchant_token, str) and bool(merchant_token),
            "merchant business login alias valid PBKDF2 credentials",
        )
        confirm_path = "/api/v1/business/redemptions/" + urllib.parse.quote(redemption_id, safe="") + "/confirm"
        confirm_payload = {"verification_code": verification_code, "store_pin": wrong_pin}
        wrong_ref_status, wrong_ref_body = http_json(
            merchant_port, "POST", confirm_path, confirm_payload,
            {
                "Authorization": "Bearer " + merchant_token,
                "X-Merchant-Ref": "qa-forged-" + tag,
                "Idempotency-Key": str(uuid.uuid4()),
            },
        )
        expect(wrong_ref_status == 403 and get_error_code(wrong_ref_body) == "STORE_ACCESS_DENIED", "forged X-Merchant-Ref blocked")
        wrong_pin_status, wrong_pin_body = http_json(
            merchant_port, "POST", confirm_path, confirm_payload,
            {
                "Authorization": "Bearer " + merchant_token,
                "X-Merchant-Ref": merchant_ref,
                "Idempotency-Key": str(uuid.uuid4()),
            },
        )
        expect(wrong_pin_status == 401 and get_error_code(wrong_pin_body) == "INVALID_STORE_PIN", "business confirmation wrong store PIN rejected and recorded")
        confirm_key = str(uuid.uuid4())
        confirm_status, confirm_body = http_json(
            merchant_port, "POST", confirm_path,
            {"verification_code": verification_code, "store_pin": store_pin},
            {
                "Authorization": "Bearer " + merchant_token,
                "X-Merchant-Ref": merchant_ref,
                "Idempotency-Key": confirm_key,
            },
        )
        expect(
            confirm_status == 200 and confirm_body.get("redemption", {}).get("status") == "redeemed",
            "business confirmation alias redeems rdm_ redemption",
        )
        confirm_replay_status, _ = http_json(
            merchant_port, "POST", confirm_path,
            {"verification_code": verification_code, "store_pin": store_pin},
            {
                "Authorization": "Bearer " + merchant_token,
                "X-Merchant-Ref": merchant_ref,
                "Idempotency-Key": confirm_key,
            },
        )
        expect(confirm_replay_status == 200, "merchant confirmation idempotent replay")
        double_status, double_body = http_json(
            merchant_port, "POST", confirm_path,
            {"verification_code": verification_code, "store_pin": store_pin},
            {
                "Authorization": "Bearer " + merchant_token,
                "X-Merchant-Ref": merchant_ref,
                "Idempotency-Key": str(uuid.uuid4()),
            },
        )
        expect(double_status == 409 and get_error_code(double_body) == "ALREADY_REDEEMED", "already-redeemed request blocked")

        CURRENT_STAGE = "post-redemption and secret-storage assertions"
        redeemed_box_status, redeemed_box = http_json(
            consumer_port, "GET", "/api/consumer/me/coupons?status=redeemed", headers=consumer_headers
        )
        expect(
            redeemed_box_status == 200 and len(redeemed_box.get("items", [])) == 1
            and redeemed_box["items"][0].get("consumer_coupon_id") == claim_id,
            "consumer coupon box reflects redeemed state",
        )
        usable_box_status, usable_box = http_json(
            consumer_port, "GET", "/api/consumer/me/coupons?status=usable", headers=consumer_headers
        )
        expect(usable_box_status == 200 and usable_box.get("items") == [], "redeemed coupon no longer appears usable")

        CURRENT_STAGE = "coupon media create/edit/publish and consumer round-trip"
        media_headers = {"Authorization": "Bearer " + merchant_token, "X-Merchant-Ref": merchant_ref}
        upload_path = "/api/v1/business/media/upload"
        test_png = make_test_png()
        test_mp4 = make_test_mp4(work)
        expect(test_png.startswith(b"\x89PNG\r\n\x1a\n"), "generated image fixture has PNG signature")
        expect(test_mp4[4:8] == b"ftyp", "generated video fixture has MP4 signature")
        unauth_upload_status, unauth_upload_body = http_multipart(
            merchant_port, upload_path, "unauth.png", "image/png", test_png
        )
        expect(
            unauth_upload_status == 401 and get_error_code(unauth_upload_body) == "AUTH_REQUIRED",
            "media upload requires merchant bearer token",
        )
        wrong_field_status, wrong_field_body = http_multipart(
            merchant_port, upload_path, "ignored.png", "image/png", test_png,
            media_headers, field_name="other",
        )
        expect(
            wrong_field_status == 400 and get_error_code(wrong_field_body) == "FILE_REQUIRED",
            "media upload requires multipart file field",
        )
        unsupported_status, unsupported_body = http_multipart(
            merchant_port, upload_path, "unsupported.gif", "image/gif", test_png, media_headers
        )
        expect(
            unsupported_status == 415 and get_error_code(unsupported_body) == "UNSUPPORTED_MEDIA_TYPE",
            "unsupported media MIME rejected",
        )
        mismatch_status, mismatch_body = http_multipart(
            merchant_port, upload_path, "mismatch.png", "image/png", test_mp4, media_headers
        )
        expect(
            mismatch_status == 415 and get_error_code(mismatch_body) == "MEDIA_SIGNATURE_MISMATCH",
            "media bytes must match declared MIME",
        )
        oversized_image = b"\x89PNG\r\n\x1a\n" + (b"\0" * (10 * 1024 * 1024))
        oversized_status, oversized_body = http_multipart(
            merchant_port, upload_path, "oversized.png", "image/png", oversized_image, media_headers
        )
        expect(
            oversized_status == 413 and get_error_code(oversized_body) == "FILE_TOO_LARGE",
            "image upload size limit enforced",
        )

        image_status, image_body = http_multipart(
            merchant_port, upload_path, "../../escape.png", "image/png", test_png, media_headers
        )
        expect(
            image_status == 201 and image_body.get("kind") == "image"
            and image_body.get("mime_type") == "image/png"
            and image_body.get("size_bytes") == len(test_png)
            and image_body.get("thumbnail_url") is None
            and re.fullmatch(r"http://127\.0\.0\.1:[0-9]+/uploads/media/[0-9a-f]{32}\.png", image_body.get("url", "")),
            "merchant uploads PNG to UUID-only media path",
        )
        image_url = image_body["url"]
        image_get_status, image_get_type, image_get_bytes, _ = http_media_get(merchant_port, image_url)
        expect(
            image_get_status == 200 and image_get_type == "image/png" and image_get_bytes == test_png,
            "uploaded image served byte-exactly with Content-Type",
        )

        video_status, video_body = http_multipart(
            merchant_port, upload_path, "clip.mp4", "video/mp4", test_mp4, media_headers
        )
        expect(
            video_status == 201 and video_body.get("kind") == "video"
            and video_body.get("mime_type") == "video/mp4"
            and video_body.get("size_bytes") == len(test_mp4)
            and video_body.get("thumbnail_url") is None
            and re.fullmatch(r"http://127\.0\.0\.1:[0-9]+/uploads/media/[0-9a-f]{32}\.mp4", video_body.get("url", "")),
            "merchant uploads MP4 to UUID-only media path",
        )
        video_url = video_body["url"]
        video_get_status, video_get_type, video_get_bytes, _ = http_media_get(merchant_port, video_url)
        expect(
            video_get_status == 200 and video_get_type == "video/mp4" and video_get_bytes == test_mp4,
            "uploaded MP4 served byte-exactly with Content-Type",
        )
        range_status, range_type, range_bytes, range_headers = http_media_get(
            merchant_port, video_url, {"Range": "bytes=0-7"}
        )
        expect(
            range_status == 206 and range_type == "video/mp4" and range_bytes == test_mp4[:8]
            and any(name.lower() == "content-range" and value == f"bytes 0-7/{len(test_mp4)}" for name, value in range_headers),
            "video static route supports byte ranges",
        )
        traversal_status, _, _, _ = http_media_get(merchant_port, "/uploads/media/../../etc/passwd")
        expect(traversal_status == 404, "media static route blocks path traversal")

        thumbnail_url = None
        create_status, create_body = http_json(
            merchant_port, "POST", "/api/coupons",
            {"title": "qa-e2e-media-" + tag, "image_url": image_url, "video_url": video_url,
             "thumbnail_url": thumbnail_url}, media_headers,
        )
        media_coupon_id = create_body.get("id")
        expect(
            create_status == 201 and isinstance(media_coupon_id, int)
            and create_body.get("image_url") == image_url and create_body.get("video_url") == video_url
            and create_body.get("thumbnail_url") is None,
            "merchant creates coupon with uploaded media URLs",
        )
        merchant_detail_status, merchant_detail_body = http_json(
            merchant_port, "GET", f"/api/coupons/{media_coupon_id}", headers=media_headers
        )
        merchant_coupon = merchant_detail_body.get("coupon", {})
        expect(
            merchant_detail_status == 200
            and (merchant_coupon.get("image_url"), merchant_coupon.get("video_url"), merchant_coupon.get("thumbnail_url"))
            == (image_url, video_url, thumbnail_url),
            "merchant detail returns persisted media URLs",
        )
        # The legacy coupon writer does not author v1.1 rules. Add only synthetic
        # rules inside this disposable schema so consumer detail/claim can run.
        db_conn = __import__("mysql.connector", fromlist=["connect"]).connect(
            host="127.0.0.1", port=DB_PORT, user=db_user, password=db_pass,
            database=db_name, autocommit=True, connection_timeout=5,
        )
        cur = db_conn.cursor()
        cur.execute(
            "INSERT INTO coupon_api_rules "
            "(coupon_id,api_status,usage_starts_at,usage_ends_at,description,benefit,store_id,store_name,store_address,stock_limit) "
            "VALUES (%s,'published',DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 HOUR),DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 DAY),%s,%s,%s,%s,%s,20)",
            (media_coupon_id, "isolated media fixture", "media test", "qa-media-store", "QA Media Store", "Sandbox only"),
        )
        db_conn.close()
        db_conn = None
        publish_status, publish_body = http_json(
            merchant_port, "POST", f"/api/coupons/{media_coupon_id}/publish", {}, media_headers
        )
        expect(publish_status == 200 and publish_body.get("status") == "published", "merchant publishes media coupon")

        media_list_status, media_list_body = http_json(
            consumer_port, "GET", "/api/consumer/coupons", headers=consumer_headers
        )
        media_list_item = next((x for x in media_list_body.get("coupons", []) if x.get("id") == media_coupon_id), {})
        expect(
            media_list_status == 200
            and (media_list_item.get("image_url"), media_list_item.get("video_url"), media_list_item.get("thumbnail_url"))
            == (image_url, video_url, thumbnail_url),
            "consumer coupon list returns identical media URLs",
        )
        media_detail_status, media_detail_body = http_json(
            consumer_port, "GET", f"/api/consumer/coupons/{media_coupon_id}", headers=consumer_headers
        )
        media_detail = media_detail_body.get("coupon", {})
        expect(
            media_detail_status == 200
            and (media_detail.get("image_url"), media_detail.get("video_url"), media_detail.get("thumbnail_url"))
            == (image_url, video_url, thumbnail_url),
            "consumer coupon detail returns identical media URLs",
        )
        media_claim_status, media_claim_body = http_json(
            consumer_port, "POST", f"/api/consumer/coupons/{media_coupon_id}/claims",
            headers=dict(consumer_headers, **{"Idempotency-Key": str(uuid.uuid4())}),
        )
        media_claim_id = media_claim_body.get("claim", {}).get("consumer_coupon_id")
        expect(media_claim_status == 201 and isinstance(media_claim_id, int), "consumer claims media coupon for wallet test")
        media_wallet_status, media_wallet_body = http_json(
            consumer_port, "GET", "/api/consumer/me/coupons?status=usable", headers=consumer_headers
        )
        media_wallet_item = next((x for x in media_wallet_body.get("items", []) if x.get("consumer_coupon_id") == media_claim_id), {})
        expect(
            media_wallet_status == 200
            and (media_wallet_item.get("image_url"), media_wallet_item.get("video_url"), media_wallet_item.get("thumbnail_url"))
            == (image_url, video_url, thumbnail_url),
            "consumer coupon box returns identical media URLs",
        )
        db_conn = __import__("mysql.connector", fromlist=["connect"]).connect(
            host="127.0.0.1", port=DB_PORT, user=db_user, password=db_pass,
            database=db_name, autocommit=True, connection_timeout=5,
        )
        cur = db_conn.cursor()
        cur.execute(
            "INSERT INTO campaigns "
            "(merchant_ref,title,body,linked_coupon_id,community_placement,status,created_at) "
            "VALUES (%s,%s,%s,%s,'none','published',UTC_TIMESTAMP())",
            (merchant_ref, "qa-e2e media feed " + tag, "isolated media feed fixture", media_coupon_id),
        )
        db_conn.close()
        db_conn = None
        feed_status, feed_body = http_json(consumer_port, "GET", "/api/consumer/feed", headers=consumer_headers)
        feed_item = next((x for x in feed_body.get("items", []) if x.get("linked_coupon_id") == media_coupon_id), {})
        expect(
            feed_status == 200
            and (feed_item.get("image_url"), feed_item.get("video_url"), feed_item.get("thumbnail_url"))
            == (image_url, video_url, thumbnail_url),
            "consumer feed campaign returns linked coupon media URLs",
        )

        db_conn = __import__("mysql.connector", fromlist=["connect"]).connect(
            host="127.0.0.1", port=DB_PORT, user=db_user, password=db_pass,
            database=db_name, autocommit=True, connection_timeout=5,
        )
        cur = db_conn.cursor(dictionary=True)
        cur.execute(
            "SELECT r.status AS redemption_status,r.pin_attempts,cc.status AS claim_status, "
            "a.failed_login_attempts,a.failed_pin_attempts "
            "FROM coupon_redemptions r JOIN coupon_claims cc ON cc.id=r.consumer_coupon_id "
            "JOIN merchant_store_auth a ON a.merchant_ref=r.merchant_ref "
            "WHERE r.redemption_id=%s",
            (redemption_id,),
        )
        final_state = cur.fetchone()
        expect(
            final_state and final_state["redemption_status"] == "redeemed"
            and final_state["claim_status"] == "redeemed"
            and int(final_state["pin_attempts"]) == 1
            and int(final_state["failed_login_attempts"]) == 0
            and int(final_state["failed_pin_attempts"]) == 0,
            "isolated DB final state and counters",
        )
        cur.execute(
            "SELECT response_json FROM idempotency_keys "
            "WHERE operation='consumer_redemption_intent_v1' AND actor_ref=%s AND idempotency_key=%s",
            (consumer_ref, intent_key),
        )
        stored_intent = cur.fetchone()["response_json"]
        expect(verification_code not in stored_intent, "verification code absent from idempotency response storage")
        cur.close()
        db_conn.close()
        db_conn = None
        passed = True
    finally:
        if db_conn is not None:
            try:
                db_conn.close()
            except Exception:
                pass
        for proc in reversed(processes):
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=5)
                except Exception:
                    pass
        cleanup_ok = True
        if cleanup_required:
            cleanup = root_sql(
                f"DROP DATABASE IF EXISTS `{db_name}`;\n"
                f"DROP USER IF EXISTS '{db_user}'@'127.0.0.1';\n",
                check=False,
            )
            cleanup_ok = cleanup.returncode == 0
        shutil.rmtree(work, ignore_errors=True)
        if cleanup_ok and cleanup_required:
            print("temporary DB/user, API processes, and test files removed")
        elif cleanup_required:
            print(f"CLEANUP REQUIRED: DROP DATABASE `{db_name}`; DROP USER '{db_user}'@'127.0.0.1';")

    if not passed:
        raise RuntimeError("isolated E2E failed")
    print("PASS: only synthetic fixtures were used; production DB/services/Nginx/CORS were not touched")


def handle_signal(signum, frame):
    raise KeyboardInterrupt()


if __name__ == "__main__":
    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, handle_signal)
    try:
        main()
    except AssertionError as exc:
        # Assertion labels are fixed test text and contain no credentials or payloads.
        print("FAIL at phase: " + CURRENT_STAGE + " (" + str(exc) + ")")
        sys.exit(1)
    except Exception as exc:
        print("FAIL at phase: " + CURRENT_STAGE + " (" + type(exc).__name__ + ")")
        sys.exit(1)
