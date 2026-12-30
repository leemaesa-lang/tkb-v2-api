#!/usr/bin/env python3
import json
import os
import re
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

ENV_PATH = "/opt/tkb-v2/merchant/.env"
ALLOWED_KEYS = {"DB_HOST", "DB_PORT", "DB_USER", "DB_PASS", "DB_NAME", "APP_PORT"}


def load_config():
    config = {}
    with open(ENV_PATH, encoding="utf-8") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip()
            if key not in ALLOWED_KEYS:
                continue
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            config[key] = value

    missing = [key for key in ALLOWED_KEYS if not config.get(key)]
    if missing:
        raise RuntimeError("Missing required .env keys: " + ", ".join(sorted(missing)))

    db_port, app_port = int(config["DB_PORT"]), int(config["APP_PORT"])
    if not 1 <= db_port <= 65535 or not 1 <= app_port <= 65535:
        raise RuntimeError("Invalid port in .env")
    config["DB_PORT"], config["APP_PORT"] = str(db_port), str(app_port)
    return config


CFG = load_config()
APP_PORT = int(CFG["APP_PORT"])


def sql_text(value):
    encoded = str(value).encode("utf-8").hex()
    return "CONVERT(X'" + encoded + "' USING utf8mb4) COLLATE utf8mb4_unicode_ci"


def run_sql(sql):
    env = os.environ.copy()
    env["MYSQL_PWD"] = CFG["DB_PASS"]
    result = subprocess.run(
        [
            "mariadb", "--batch", "--skip-column-names", "--raw",
            "--default-character-set=utf8mb4", "--connect-timeout=5",
            "-h", CFG["DB_HOST"], "-P", CFG["DB_PORT"],
            "-u", CFG["DB_USER"], CFG["DB_NAME"], "-e", sql,
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return result.stdout.splitlines()


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("Invalid content length") from exc
        if length < 0 or length > 65536:
            raise ValueError("Invalid request size")
        if length == 0:
            return {}
        data = json.loads(self.rfile.read(length))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def merchant_ref(self, body=None):
        value = self.headers.get("X-Merchant-Ref")
        if not value and isinstance(body, dict):
            value = body.get("merchant_ref")
        if not isinstance(value, str):
            return ""
        return value.strip()

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/health":
            return self.send_json(200, {"ok": True})
        if path != "/api/coupons":
            return self.send_json(404, {"error": "not_found"})

        merchant_ref = self.merchant_ref()
        if not merchant_ref:
            return self.send_json(401, {"error": "merchant_ref_required"})

        sql = (
            "SELECT JSON_OBJECT(" 
            "'id', id, 'merchant_ref', merchant_ref, 'title', title, "
            "'status', status, 'created_at', created_at) "
            "FROM coupons WHERE merchant_ref = " + sql_text(merchant_ref) + " ORDER BY id DESC;"
        )
        try:
            rows = run_sql(sql)
            coupons = [json.loads(row) for row in rows if row.strip()]
            return self.send_json(200, {"coupons": coupons})
        except (OSError, subprocess.SubprocessError, ValueError):
            return self.send_json(500, {"error": "database_error"})

    def do_POST(self):
        path = urlparse(self.path).path
        redeem_match = re.fullmatch(r"/api/merchant/coupon-claims/([0-9]+)/redeem", path)
        publish_match = re.fullmatch(r"/api/coupons/([0-9]+)/publish", path)
        if publish_match:
            merchant_ref = self.merchant_ref()
            if not merchant_ref:
                return self.send_json(401, {"error": "merchant_ref_required"})

            coupon_id = int(publish_match.group(1))
            select_sql = (
                "SELECT status FROM coupons WHERE id = " + str(coupon_id)
                + " AND merchant_ref = " + sql_text(merchant_ref) + ";"
            )
            try:
                rows = run_sql(select_sql)
                if not rows or not rows[0].strip():
                    return self.send_json(404, {"error": "not_found"})

                status = rows[0].strip()
                if status == "published":
                    return self.send_json(200, {"status": "published"})
                if status != "draft":
                    return self.send_json(409, {"error": "invalid_status"})

                update_sql = (
                    "UPDATE coupons SET status='published' WHERE id=" + str(coupon_id)
                    + " AND merchant_ref=" + sql_text(merchant_ref)
                    + " AND status='draft'; SELECT ROW_COUNT();"
                )
                update_rows = run_sql(update_sql)
                affected = int(update_rows[-1].strip()) if update_rows else 0
                if affected == 1:
                    return self.send_json(200, {"status": "published"})

                rows = run_sql(select_sql)
                if not rows or not rows[0].strip():
                    return self.send_json(404, {"error": "not_found"})
                if rows[0].strip() == "published":
                    return self.send_json(200, {"status": "published"})
                return self.send_json(409, {"error": "invalid_status"})
            except (OSError, subprocess.SubprocessError, ValueError, IndexError):
                return self.send_json(503, {"error": "database_error"})

        if path != "/api/coupons" and not redeem_match:
            return self.send_json(404, {"error": "not_found"})

        try:
            body = self.read_json()
        except (ValueError, json.JSONDecodeError):
            return self.send_json(400, {"error": "invalid_json"})

        merchant_ref = self.merchant_ref(body)
        if not merchant_ref:
            return self.send_json(401, {"error": "merchant_ref_required"})

        if path == "/api/coupons":
            title = body.get("title")
            if not isinstance(title, str):
                return self.send_json(400, {"error": "title_required"})
            title = title.strip()
            if not title or len(title) > 120:
                return self.send_json(400, {"error": "invalid_title"})

            sql = (
                "INSERT INTO coupons (merchant_ref, title, status, created_at) VALUES ("
                + sql_text(merchant_ref) + ", " + sql_text(title)
                + ", 'draft', NOW()); SELECT LAST_INSERT_ID();"
            )
            try:
                rows = run_sql(sql)
                coupon_id = int(rows[-1].strip())
                return self.send_json(201, {"id": coupon_id, "status": "draft"})
            except (OSError, subprocess.SubprocessError, ValueError, IndexError):
                return self.send_json(500, {"error": "database_error"})

        claim_id = int(redeem_match.group(1))
        sql = (
            "UPDATE coupon_claims AS cc "
            "JOIN coupons AS c ON c.id = cc.coupon_id "
            "SET cc.status = 'redeemed' "
            "WHERE cc.id = " + str(claim_id)
            + " AND c.merchant_ref = " + sql_text(merchant_ref)
            + " AND cc.status = 'claimed'; SELECT ROW_COUNT();"
        )
        try:
            rows = run_sql(sql)
            affected = int(rows[-1].strip()) if rows else 0
            if affected == 1:
                return self.send_json(200, {"updated": True})
            return self.send_json(409, {"updated": False})
        except (OSError, subprocess.SubprocessError, ValueError, IndexError):
            return self.send_json(500, {"error": "database_error"})


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", APP_PORT), Handler).serve_forever()
