#!/usr/bin/env python3
"""Run the real merchant HTTP handlers against a disposable local MariaDB schema.

This script must be run as OS root on the server with the merchant venv Python.
It does not read, copy, or connect to the production tkb_v2 database. It creates
synthetic test rows in a uniquely named schema, starts a loopback-only temporary
server on an ephemeral port, tests login and PIN confirmation, then drops the
schema/user and removes its temporary files.
"""
import base64
import hashlib
import hmac
import http.client
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid
from pathlib import Path

MYSQL = shutil.which("mariadb")
SOURCE = Path("/opt/tkb-v2/merchant/server.py")


def root_sql(sql, check=True):
    if not MYSQL:
        raise RuntimeError("mariadb CLI unavailable")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"}
    result = subprocess.run(
        [MYSQL, "--protocol=socket", "-uroot", "--batch", "--skip-column-names"],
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


def make_password_hash(raw):
    iterations = 210000
    salt = secrets.token_bytes(24)
    digest = hashlib.pbkdf2_hmac("sha256", raw.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def b64u(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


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


def assert_result(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    if os.geteuid() != 0:
        raise RuntimeError("run as OS root")
    if not SOURCE.is_file():
        raise RuntimeError("deployed merchant source not found")

    stage = "MariaDB root socket preflight"
    probe = root_sql("SELECT 1;\n")
    if probe.stdout.strip() != "1":
        raise RuntimeError("MariaDB root socket preflight failed")

    tag = secrets.token_hex(5)
    db_name = "tkb_coupon_qa_" + tag
    db_user = "tkbqa_" + tag
    db_pass = secrets.token_hex(24)
    merchant_ref = "qa_store_" + tag
    login_id = "qa_login_" + tag
    login_password = secrets.token_hex(18)
    store_pin = "%04d" % secrets.randbelow(10000)
    wrong_pin = "%04d" % ((int(store_pin) + 1) % 10000)
    jwt_secret = secrets.token_hex(32)
    code_secret = secrets.token_hex(32)
    redemption_id = "rdm_" + secrets.token_hex(12)
    test_dir = Path(tempfile.mkdtemp(prefix="tkb-coupon-qa-"))
    os.chmod(test_dir, 0o700)
    proc = None
    test_conn = None
    cleanup_required = False
    success = False
    stage = "temporary schema creation"

    try:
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
"""
        root_sql(ddl)

        stage = "synthetic fixture creation"
        test_conn = __import__("mysql.connector", fromlist=["connect"]).connect(
            host="127.0.0.1",
            port=3306,
            user=db_user,
            password=db_pass,
            database=db_name,
            autocommit=True,
            connection_timeout=5,
        )
        cur = test_conn.cursor()
        cur.execute(
            "INSERT INTO coupons (merchant_ref,title,status,created_at) "
            "VALUES (%s,%s,'published',UTC_TIMESTAMP())",
            (merchant_ref, "isolated-api-test"),
        )
        coupon_id = cur.lastrowid
        cur.execute(
            "INSERT INTO coupon_claims (coupon_id,consumer_ref,status,claimed_at) "
            "VALUES (%s,%s,'claimed',UTC_TIMESTAMP())",
            (coupon_id, "qa_consumer_" + tag),
        )
        claim_id = cur.lastrowid
        cur.execute(
            "INSERT INTO coupon_api_rules "
            "(coupon_id,api_status,usage_starts_at,usage_ends_at,description,benefit,store_id,store_name,store_address,membership_required,adult_only,stock_limit) "
            "VALUES (%s,'published',DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 HOUR),DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 DAY),%s,%s,%s,%s,%s,0,0,10)",
            (coupon_id, "temporary test rule", "temporary test benefit", "qa-store-" + tag, "isolated-test-store", "localhost-only"),
        )
        cur.execute(
            "INSERT INTO merchant_store_auth (login_id,merchant_ref,password_hash,store_pin_hash,is_active) "
            "VALUES (%s,%s,%s,%s,1)",
            (login_id, merchant_ref, make_password_hash(login_password), make_password_hash(store_pin)),
        )
        code_message = (
            b"coupon-redemption-code-v1\0"
            + redemption_id.encode("utf-8")
            + b"\0"
            + str(claim_id).encode("ascii")
        )
        verification_code = base64.b32encode(
            hmac.new(code_secret.encode("utf-8"), code_message, hashlib.sha256).digest()
        ).decode("ascii").rstrip("=")[:8]
        code_hash = hmac.new(
            code_secret.encode("utf-8"),
            b"verification-code:" + verification_code.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        cur.execute(
            "INSERT INTO coupon_redemptions "
            "(redemption_id,consumer_coupon_id,coupon_id,consumer_ref,merchant_ref,verification_code_hash,status,pin_attempts,expires_at,created_at) "
            "VALUES (%s,%s,%s,%s,%s,%s,'pending',0,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 5 MINUTE),UTC_TIMESTAMP())",
            (redemption_id, claim_id, coupon_id, "qa_consumer_" + tag, merchant_ref, code_hash),
        )
        cur.close()
        test_conn.close()
        test_conn = None

        stage = "temporary server setup"
        port_sock = socket.socket()
        port_sock.bind(("127.0.0.1", 0))
        port = port_sock.getsockname()[1]
        port_sock.close()
        env_path = test_dir / "merchant.env"
        env_text = (
            "DB_HOST=127.0.0.1\n"
            "DB_PORT=3306\n"
            f"DB_USER={db_user}\n"
            f"DB_PASS={db_pass}\n"
            f"DB_NAME={db_name}\n"
            f"APP_PORT={port}\n"
        )
        env_path.write_text(env_text, encoding="utf-8")
        os.chmod(env_path, 0o600)
        source_text = SOURCE.read_text(encoding="utf-8")
        old = 'ENV_PATH = "/opt/tkb-v2/merchant/.env"'
        if source_text.count(old) != 1:
            raise RuntimeError("merchant config anchor mismatch")
        test_source = test_dir / "merchant_server.py"
        test_source.write_text(
            source_text.replace(old, "ENV_PATH = " + repr(str(env_path)), 1),
            encoding="utf-8",
        )
        os.chmod(test_source, 0o600)
        child_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "MERCHANT_JWT_SECRET": jwt_secret,
            "REDEMPTION_CODE_SECRET": code_secret,
        }
        proc = subprocess.Popen(
            [sys.executable, str(test_source)],
            cwd=str(test_dir),
            env=child_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        ready = False
        for _ in range(60):
            if proc.poll() is not None:
                raise RuntimeError("temporary server exited before health check")
            try:
                status, body = http_json(port, "GET", "/health")
                if status == 200 and body.get("ok") is True:
                    ready = True
                    break
            except Exception:
                time.sleep(0.15)
        if not ready:
            raise RuntimeError("temporary server health check timed out")

        stage = "login API test"
        common_login_headers = {"X-Forwarded-Proto": "https"}
        status, body = http_json(
            port,
            "POST",
            "/api/merchant/auth/login",
            {"login_id": login_id, "password": login_password + "-wrong"},
            common_login_headers,
        )
        assert_result(status == 401 and body.get("error", {}).get("code") == "AUTH_REQUIRED", "wrong-password response mismatch")
        print("login wrong-password 401: PASS")
        status, body = http_json(
            port,
            "POST",
            "/api/merchant/auth/login",
            {"login_id": login_id, "password": login_password},
            common_login_headers,
        )
        token = body.get("access_token")
        assert_result(status == 200 and isinstance(token, str) and token, "valid login response mismatch")
        print("login valid PBKDF2 credential: PASS")

        stage = "PIN API test"
        confirm_path = "/api/merchant/redemptions/" + urllib.parse.quote(redemption_id, safe="") + "/confirm"
        headers = {"Authorization": "Bearer " + token, "X-Merchant-Ref": merchant_ref}
        wrong_headers = dict(headers)
        wrong_headers["Idempotency-Key"] = str(uuid.uuid4())
        status, body = http_json(
            port,
            "POST",
            confirm_path,
            {"verification_code": verification_code, "store_pin": wrong_pin},
            wrong_headers,
        )
        assert_result(status == 401 and body.get("error", {}).get("code") == "INVALID_STORE_PIN", "wrong-PIN response mismatch")
        print("PIN wrong value 401 and attempt recording: PASS")

        correct_headers = dict(headers)
        correct_headers["Idempotency-Key"] = str(uuid.uuid4())
        status, body = http_json(
            port,
            "POST",
            confirm_path,
            {"verification_code": verification_code, "store_pin": store_pin},
            correct_headers,
        )
        assert_result(status == 200 and body.get("redemption", {}).get("status") == "redeemed", "valid PIN confirmation response mismatch")

        stage = "isolated DB state assertion"
        test_conn = __import__("mysql.connector", fromlist=["connect"]).connect(
            host="127.0.0.1", port=3306, user=db_user, password=db_pass,
            database=db_name, autocommit=True, connection_timeout=5,
        )
        cur = test_conn.cursor(dictionary=True)
        cur.execute(
            "SELECT r.status AS redemption_status, r.pin_attempts, cc.status AS claim_status, "
            "a.failed_login_attempts, a.failed_pin_attempts "
            "FROM coupon_redemptions r JOIN coupon_claims cc ON cc.id=r.consumer_coupon_id "
            "JOIN merchant_store_auth a ON a.merchant_ref=r.merchant_ref "
            "WHERE r.redemption_id=%s",
            (redemption_id,),
        )
        state = cur.fetchone()
        cur.close()
        test_conn.close()
        test_conn = None
        assert_result(
            state and state["redemption_status"] == "redeemed" and state["claim_status"] == "redeemed"
            and int(state["pin_attempts"]) == 1 and int(state["failed_login_attempts"]) == 0
            and int(state["failed_pin_attempts"]) == 0,
            "isolated DB final state mismatch",
        )
        print("PIN valid value and redeemed state in isolated DB: PASS")
        success = True
    finally:
        if test_conn is not None:
            try:
                test_conn.close()
            except Exception:
                pass
        if proc is not None:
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
        shutil.rmtree(test_dir, ignore_errors=True)
        if cleanup_ok and cleanup_required:
            print("temporary DB, test user, and test files removed")
        elif cleanup_required:
            print(f"CLEANUP REQUIRED: DROP DATABASE `{db_name}`; DROP USER '{db_user}'@'127.0.0.1';")

    if not success:
        raise RuntimeError("isolated API test failed at: " + stage)
    print("PASS: production tkb_v2 database, systemd services, Nginx, and CORS were not used or modified")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Do not print exception details; they could contain connection material.
        print("FAIL: " + type(exc).__name__)
        sys.exit(1)
