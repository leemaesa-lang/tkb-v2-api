import json, os, subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ENV = {}
with open("/opt/tkb-v2/dashboard/.env", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if line and "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            ENV[k] = v

PORT = int(ENV.get("APP_PORT", "5103"))

def query_ro(sql):
    env = os.environ.copy()
    env["MYSQL_PWD"] = ENV["DB_PASS"]
    cmd = [
        "mariadb", "-h", ENV["DB_HOST"], "-P", ENV["DB_PORT"],
        "-u", ENV["DB_USER"], "-N", "-B", ENV["DB_NAME"], "-e", sql
    ]
    out = subprocess.check_output(cmd, env=env, text=True)
    return [r.split("\t") for r in out.splitlines() if r.strip()]

class Handler(BaseHTTPRequestHandler):
    def _send(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        try:
            if path == "/health":
                rows = query_ro("SELECT COUNT(*) FROM region_master WHERE is_active=1;")
                self._send(200, {"ok": True, "service": "dashboard-v2", "region_active": int(rows[0][0])})
            elif path == "/api/regions":
                rows = query_ro(
                    "SELECT region_code, sido_name, sigungu_name, dong_name "
                    "FROM region_master WHERE is_active = 1 ORDER BY region_code LIMIT 200;"
                )
                self._send(200, [
                    {"region_code": r[0], "sido_name": r[1], "sigungu_name": r[2], "dong_name": r[3]}
                    for r in rows
                ])
            else:
                self._send(404, {"ok": False, "error": "not_found"})
        except Exception as e:
            self._send(500, {"ok": False, "error": str(e)})

    def log_message(self, *args):
        pass

ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
