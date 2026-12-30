#!/usr/bin/env python3
"""Deploy the pinned consumer/merchant sources and consumer test auth on the server."""
import base64
import datetime
import getpass
import hashlib
import json
import os
import pathlib
import secrets
import shlex
import shutil
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

REPO = "leemaesa-lang/tkb-v2-api"
SOURCE_COMMIT = "7c9d0f20f669389aa89de44e5d866dc73fc8a4f5"
TARGETS = {
    pathlib.Path("/opt/tkb-v2/consumer/server.py"): "58af52e12d5d54b404f6fa9228b524c9e9126f2d28073edb6247e7f9f425c905",
    pathlib.Path("/opt/tkb-v2/merchant/server.py"): "28fc57debc5a412dc3f6b98e0d5edfbd04cbebbf436ffb6dcc9b92db7e5c258c",
}
OLD_HASHES = {
    pathlib.Path("/opt/tkb-v2/consumer/server.py"): "8630bfeb0e87475bcb5241253c5bcb2ddf98e8495dbfe5cce9a074e075fe5e4f",
    pathlib.Path("/opt/tkb-v2/merchant/server.py"): "85b81de7b8c55097932e7652bc410cebe360f5e961915cd079a1fa8f6d42eac9",
}
CONSUMER_ENV = pathlib.Path("/opt/tkb-v2/consumer/.env")
MERCHANT_ENV = pathlib.Path("/opt/tkb-v2/merchant/.env")
DROPIN_DIR = pathlib.Path("/etc/systemd/system/tkb-v2-consumer.service.d")
DROPIN = DROPIN_DIR / "99-tkb-v2-env.conf"
SERVICES = ("tkb-v2-consumer.service", "tkb-v2-merchant.service")
LOGIN_ID = "leemaesa@gmail.com"
CONSUMER_REF = "C-SOT01"
backups = []
dropin_created = False


def fail(message):
    raise RuntimeError(message)


def parse_env(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    values = {}
    for line in lines:
        if line and not line.lstrip().startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip("\"'")
    return lines, values


def atomic_write(path, data, mode=None):
    path = pathlib.Path(path)
    if mode is None:
        mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
    fd, temp = tempfile.mkstemp(prefix=".deploy-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp, mode)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def request(method, url, payload=None, headers=None):
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def wait_health(port):
    last = "no response"
    for _ in range(40):
        try:
            code, _ = request("GET", "http://127.0.0.1:{}/health".format(port))
            if code == 200:
                return
            last = "HTTP {}".format(code)
        except urllib.error.URLError as exc:
            last = str(exc.reason)
        time.sleep(1)
    fail("port {} did not become healthy: {}".format(port, last))


def rollback():
    global dropin_created
    for original, backup in backups:
        shutil.copy2(backup, original)
    if dropin_created and DROPIN.exists():
        DROPIN.unlink()
    subprocess.run(["systemctl", "daemon-reload"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for service in SERVICES:
        subprocess.run(["systemctl", "restart", service], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for port in (5101, 5102):
        wait_health(port)


password = confirm = token = ""
try:
    if os.geteuid() != 0:
        fail("run this script as root")
    if DROPIN.exists():
        fail("target consumer drop-in already exists; no changes made")
    for path in (CONSUMER_ENV, MERCHANT_ENV):
        if not path.is_file():
            fail("required .env missing: " + str(path))
    for path, expected in OLD_HASHES.items():
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            fail("source differs from approved rollback baseline; no changes made: " + str(path))
    for service in SERVICES:
        if subprocess.check_output(["systemctl", "is-active", service], text=True).strip() != "active":
            fail(service + " must be active before deployment")
    for port in (5101, 5102):
        code, _ = request("GET", "http://127.0.0.1:{}/health".format(port))
        if code != 200:
            fail("pre-deploy health check failed on port {}".format(port))

    consumer_lines, consumer_env = parse_env(CONSUMER_ENV)
    _, merchant_env = parse_env(MERCHANT_ENV)
    required = ("DB_HOST", "DB_PORT", "DB_USER", "DB_PASS", "DB_NAME", "APP_PORT")
    for config in (consumer_env, merchant_env):
        if any(not config.get(key) for key in required):
            fail("required database/app environment key missing")

    new_files = {}
    for path, expected in TARGETS.items():
        rel = "consumer/server.py" if "/consumer/" in str(path) else "merchant/server.py"
        url = "https://raw.githubusercontent.com/{}/{}/{}/{}".format(REPO, SOURCE_COMMIT, rel, "")
        url = url.rstrip("/")
        with urllib.request.urlopen(url, timeout=20) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != expected:
            fail("GitHub SHA-256 mismatch: " + rel)
        compile(data.decode("utf-8"), str(path), "exec")
        new_files[path] = data

    rows = [line for line in consumer_lines if line.startswith("CONSUMER_AUTH_USERS_JSON=")]
    if len(rows) > 1:
        fail("duplicate consumer auth registry entries")
    users = {}
    if rows:
        raw = rows[0].split("=", 1)[1].strip()
        try:
            users = json.loads(raw)
        except json.JSONDecodeError:
            parsed = shlex.split(raw)
            if len(parsed) != 1:
                fail("existing consumer auth registry cannot be parsed safely")
            users = json.loads(parsed[0])
        if not isinstance(users, dict):
            fail("consumer auth registry must be a JSON object")

    password = getpass.getpass("테스트 비밀번호 입력(12자 이상, 화면에 표시되지 않음): ")
    confirm = getpass.getpass("같은 비밀번호 다시 입력: ")
    if len(password) < 12 or len(password) > 1024 or password != confirm:
        fail("passwords must match and be 12-1024 characters")

    salt = secrets.token_bytes(16)
    iterations = 310000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    encoded = "pbkdf2_sha256${}${}${}".format(iterations, base64.b64encode(salt).decode(), base64.b64encode(digest).decode())
    users[LOGIN_ID] = {"consumer_ref": CONSUMER_REF, "password_hash": encoded}
    registry = json.dumps(users, separators=(",", ":"), ensure_ascii=True)
    if "'" in registry or "\n" in registry:
        fail("generated auth registry cannot be stored safely")
    if len((consumer_env.get("CONSUMER_JWT_SECRET") or consumer_env.get("JWT_SECRET") or "").encode("utf-8")) < 32:
        consumer_lines = [line for line in consumer_lines if not line.startswith("CONSUMER_JWT_SECRET=")]
        consumer_lines.append("CONSUMER_JWT_SECRET=" + secrets.token_hex(32))
    consumer_lines = [line for line in consumer_lines if not line.startswith("CONSUMER_AUTH_USERS_JSON=")]
    consumer_lines.append("CONSUMER_AUTH_USERS_JSON='" + registry + "'")
    new_env = ("\n".join(consumer_lines).rstrip("\n") + "\n").encode("utf-8")

    stamp = datetime.datetime.now().strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(3)
    for path in (*TARGETS.keys(), CONSUMER_ENV):
        backup = pathlib.Path(str(path) + ".before-deploy." + stamp)
        shutil.copy2(path, backup)
        backups.append((path, backup))

    atomic_write(CONSUMER_ENV, new_env)
    for path, data in new_files.items():
        atomic_write(path, data)
    for path, expected in TARGETS.items():
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            fail("installed source hash mismatch: " + str(path))
        compile(path.read_text(encoding="utf-8"), str(path), "exec")

    DROPIN_DIR.mkdir(parents=True, exist_ok=True)
    dropin_created = True
    atomic_write(DROPIN, b"[Service]\nEnvironmentFile=/opt/tkb-v2/consumer/.env\n", 0o644)
    subprocess.run(["systemctl", "daemon-reload"], check=True, timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    loaded = subprocess.check_output(["systemctl", "show", SERVICES[0], "-p", "EnvironmentFiles", "--value"], text=True)
    if str(CONSUMER_ENV) not in loaded:
        fail("consumer .env is not loaded by systemd")
    for service in SERVICES:
        subprocess.run(["systemctl", "restart", service], check=True, timeout=60, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for port in (5101, 5102):
        wait_health(port)
    for service in SERVICES:
        if subprocess.check_output(["systemctl", "is-active", service], text=True).strip() != "active":
            fail(service + " is not active")

    code, _ = request("GET", "http://127.0.0.1:5101/api/v1/coupons")
    if code != 401:
        fail("consumer no-token check expected 401; got {}".format(code))
    code, body = request("POST", "http://127.0.0.1:5101/api/v1/auth/login", {"login_id": LOGIN_ID, "password": password}, {"Content-Type": "application/json", "X-Forwarded-Proto": "https"})
    if code != 200:
        fail("consumer login check failed: HTTP {}".format(code))
    token = json.loads(body).get("access_token", "")
    if not token:
        fail("consumer login response did not include an access token")
    code, _ = request("GET", "http://127.0.0.1:5101/api/v1/coupons", headers={"Authorization": "Bearer " + token})
    token = ""
    if code != 200:
        fail("authenticated consumer read failed: HTTP {}".format(code))
    code, _ = request("GET", "http://127.0.0.1:5102/api/coupons", headers={"X-Merchant-Ref": "test-merchant-01"})
    if code != 200:
        fail("read-only merchant GET failed: HTTP {}".format(code))

    print("DEPLOYED: pinned GitHub files verified; consumer auth configured")
    print("CHECKS: both health 200; consumer no-token 401; login/read 200; merchant GET 200")
    print("BACKUPS: " + ", ".join(str(backup) for _, backup in backups))
    print("dashboard/5103 untouched; no DB writes performed")
except BaseException as error:
    if backups:
        try:
            rollback()
            print("ROLLBACK: original files and consumer .env restored; services healthy")
        except BaseException:
            print("ROLLBACK WARNING: restore or health verification failed; do not rerun")
    print("FAILED: {}: {}".format(type(error).__name__, str(error)))
finally:
    password = confirm = token = ""
