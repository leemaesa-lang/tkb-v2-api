#!/usr/bin/env python3
"""Proposed replacement merchant API for 5102.

Run with /opt/tkb-v2/merchant/.venv/bin/python so mysql.connector is available.
This file is a proposal only; it never connects to a database until served.

Integration note: the verification-code digest and format must remain byte-for-
byte compatible with the consumer implementation in coupon_api_v1_consumer.py.

Integration gap: coupons/coupon_api_rules have no contract-defined v1 rules
writer. This module deliberately does not add one. Existing legacy coupon draft
creation/publication is retained, but it does not create coupon_api_rules rows.
"""

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import time
import uuid
from datetime import timedelta
from email import policy as email_policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, urlsplit

import mysql.connector

SERVICE_DIR = os.path.dirname(os.path.abspath(__file__))
if SERVICE_DIR not in sys.path:
    sys.path.insert(0, SERVICE_DIR)
import extensions

ENV_PATH = "/opt/tkb-v2/merchant/.env"
DB_KEYS = {"DB_HOST", "DB_PORT", "DB_USER", "DB_PASS", "DB_NAME", "APP_PORT"}
MAX_BODY_BYTES = 65536
MAX_IMAGE_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_VIDEO_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_MULTIPART_OVERHEAD_BYTES = 128 * 1024
MAX_UPLOAD_REQUEST_BYTES = MAX_VIDEO_UPLOAD_BYTES + MAX_MULTIPART_OVERHEAD_BYTES
JWT_TTL_SECONDS = 900
IDEMPOTENCY_TTL_HOURS = 24
PBKDF2_MIN_ITERATIONS = 210000
PBKDF2_MAX_ITERATIONS = 2000000
MEDIA_STORAGE_DIR = os.environ.get("MEDIA_STORAGE_DIR", os.path.join(SERVICE_DIR, "uploads", "media"))
MEDIA_MIME_TYPES = {
    "image/jpeg": ("image", ".jpg", MAX_IMAGE_UPLOAD_BYTES),
    "image/png": ("image", ".png", MAX_IMAGE_UPLOAD_BYTES),
    "image/webp": ("image", ".webp", MAX_IMAGE_UPLOAD_BYTES),
    "video/mp4": ("video", ".mp4", MAX_VIDEO_UPLOAD_BYTES),
    "video/webm": ("video", ".webm", MAX_VIDEO_UPLOAD_BYTES),
}
MEDIA_FILENAME_RE = re.compile(r"[0-9a-f]{32}\.(?:jpg|png|webp|mp4|webm)\Z")


def load_config():
    """Load only the six established DB/listener settings; never print values."""
    config = {}
    with open(ENV_PATH, encoding="utf-8") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip()
            if key not in DB_KEYS:
                continue
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            config[key] = value
    missing = [key for key in DB_KEYS if not config.get(key)]
    if missing:
        raise RuntimeError("Missing required .env keys: " + ", ".join(sorted(missing)))
    try:
        db_port, app_port = int(config["DB_PORT"]), int(config["APP_PORT"])
    except (TypeError, ValueError) as exc:
        raise RuntimeError("Invalid port in .env") from exc
    if not 1 <= db_port <= 65535 or not 1 <= app_port <= 65535:
        raise RuntimeError("Invalid port in .env")
    config["DB_PORT"], config["APP_PORT"] = str(db_port), str(app_port)
    return config


CFG = load_config()
APP_PORT = int(CFG["APP_PORT"])
MERCHANT_JWT_SECRET = os.environ.get("MERCHANT_JWT_SECRET", "")
REDEMPTION_CODE_SECRET = os.environ.get("REDEMPTION_CODE_SECRET", "")

MEDIA_FIELDS = ("image_url", "video_url", "thumbnail_url")
MAX_MEDIA_URL_LENGTH = 2048


def normalize_media_url(value):
    """Accept nullable HTTP(S) URLs or safe root-relative paths only."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ApiError(400, "INVALID_MEDIA_URL", "Media URL must be a string or null.")
    value = value.strip()
    if not value:
        return None
    if len(value) > MAX_MEDIA_URL_LENGTH or any(ord(ch) < 32 or ch.isspace() for ch in value):
        raise ApiError(400, "INVALID_MEDIA_URL", "Media URL is invalid.")
    if value.startswith("/"):
        if value.startswith("//") or "\\" in value:
            raise ApiError(400, "INVALID_MEDIA_URL", "Media URL is invalid.")
        return value
    parsed = urlsplit(value)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.username is not None or parsed.password is not None):
        raise ApiError(400, "INVALID_MEDIA_URL", "Media URL must use HTTP or HTTPS.")
    return value


def media_public_base_url():
    value = os.environ.get("MEDIA_PUBLIC_BASE_URL", "").strip().rstrip("/")
    if not value:
        return ""
    parsed = urlsplit(value)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment):
        raise RuntimeError("invalid media public base URL")
    return value


def media_signature_matches(mime_type, content):
    if mime_type == "image/jpeg":
        return content.startswith(b"\xff\xd8\xff") and content.endswith(b"\xff\xd9")
    if mime_type == "image/png":
        return content.startswith(b"\x89PNG\r\n\x1a\n")
    if mime_type == "image/webp":
        return len(content) >= 12 and content.startswith(b"RIFF") and content[8:12] == b"WEBP"
    if mime_type == "video/mp4":
        return len(content) >= 12 and content[4:8] == b"ftyp"
    if mime_type == "video/webm":
        return content.startswith(b"\x1a\x45\xdf\xa3")
    return False


class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message


class TokenExpiredError(Exception):
    pass


def db_connect():
    return mysql.connector.connect(
        host=CFG["DB_HOST"],
        port=int(CFG["DB_PORT"]),
        user=CFG["DB_USER"],
        password=CFG["DB_PASS"],
        database=CFG["DB_NAME"],
        autocommit=False,
        connection_timeout=5,
    )


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("bad token")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def issue_token(auth_id, merchant_ref):
    if not MERCHANT_JWT_SECRET or len(MERCHANT_JWT_SECRET.encode("utf-8")) < 32:
        raise RuntimeError("authentication configuration unavailable")
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    claims = {
        "role": "merchant",
        "sub": str(auth_id),
        "merchant_ref": merchant_ref,
        "iat": now,
        "exp": now + JWT_TTL_SECONDS,
        "jti": b64url_encode(os.urandom(16)),
    }
    encode = lambda value: b64url_encode(
        json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )
    signing_input = encode(header) + "." + encode(claims)
    signature = hmac.new(
        MERCHANT_JWT_SECRET.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256
    ).digest()
    return signing_input + "." + b64url_encode(signature)


def verify_token(raw_header):
    if not MERCHANT_JWT_SECRET or len(MERCHANT_JWT_SECRET.encode("utf-8")) < 32:
        raise ValueError("auth unavailable")
    if not isinstance(raw_header, str) or not raw_header.startswith("Bearer "):
        raise ValueError("unauthorized")
    parts = raw_header[7:].split(".")
    if len(parts) != 3:
        raise ValueError("unauthorized")
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    supplied_sig = b64url_decode(parts[2])
    expected_sig = hmac.new(
        MERCHANT_JWT_SECRET.encode("utf-8"), signing_input, hashlib.sha256
    ).digest()
    header = json.loads(b64url_decode(parts[0]).decode("utf-8"))
    claims = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    if not isinstance(header, dict) or header.get("alg") != "HS256" or header.get("typ") != "JWT":
        raise ValueError("unauthorized")
    if not hmac.compare_digest(supplied_sig, expected_sig):
        raise ValueError("unauthorized")
    if not isinstance(claims, dict) or claims.get("role") != "merchant":
        raise ValueError("unauthorized")
    auth_id = claims.get("sub")
    merchant_ref = claims.get("merchant_ref")
    if not isinstance(auth_id, str) or not re.fullmatch(r"[1-9][0-9]*", auth_id):
        raise ValueError("unauthorized")
    if not isinstance(merchant_ref, str) or not merchant_ref or len(merchant_ref) > 64:
        raise ValueError("unauthorized")
    if int(claims.get("exp", 0)) <= int(time.time()):
        raise TokenExpiredError()
    return {"auth_id": int(auth_id), "merchant_ref": merchant_ref}


def parse_password_hash(encoded):
    """Parse pbkdf2_sha256$iterations$base64salt$base64digest."""
    if not isinstance(encoded, str):
        raise ValueError("invalid hash")
    fields = encoded.split("$")
    if len(fields) != 4 or fields[0] != "pbkdf2_sha256":
        raise ValueError("invalid hash")
    iterations = int(fields[1])
    salt = base64.b64decode(fields[2], validate=True)
    expected = base64.b64decode(fields[3], validate=True)
    if not PBKDF2_MIN_ITERATIONS <= iterations <= PBKDF2_MAX_ITERATIONS:
        raise ValueError("invalid hash")
    if len(salt) < 16 or len(expected) != hashlib.sha256().digest_size:
        raise ValueError("invalid hash")
    return iterations, salt, expected


def password_matches(password, encoded):
    iterations, salt, expected = parse_password_hash(encoded)
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def _verification_code_digest(code):
    """Must match consumer verification_code_digest() exactly."""
    if not REDEMPTION_CODE_SECRET or len(REDEMPTION_CODE_SECRET.encode("utf-8")) < 32:
        raise RuntimeError("redemption configuration unavailable")
    return hmac.new(
        REDEMPTION_CODE_SECRET.encode("utf-8"), b"verification-code:" + code.encode("ascii"), hashlib.sha256
    ).hexdigest()


def _request_fingerprint(redemption_id, verification_code, store_pin):
    """Keyed fingerprint only; plaintext secrets are never stored in idempotency data."""
    if not MERCHANT_JWT_SECRET or len(MERCHANT_JWT_SECRET.encode("utf-8")) < 32:
        raise RuntimeError("authentication configuration unavailable")
    canonical = json.dumps(
        [str(redemption_id), verification_code, store_pin],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    key = MERCHANT_JWT_SECRET.encode("utf-8")
    return hmac.new(key, b"merchant-confirm-fingerprint-v1\0" + canonical, hashlib.sha256).hexdigest()


def _error_payload(code, message, nested=True):
    if nested:
        return {"error": {"code": code, "message": message}}
    return {"error": code}


class Handler(BaseHTTPRequestHandler):
    server_version = "MerchantCouponAPI/1"
    sys_version = ""

    # Never log request paths, bodies, headers, credentials, PINs, or codes.
    def log_message(self, fmt, *args):
        return

    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_error_obj(self, status, code, message, nested=True):
        return self.send_json(status, _error_payload(code, message, nested))

    def read_media_file_part(self):
        if self.headers.get("Transfer-Encoding"):
            raise ApiError(400, "INVALID_MULTIPART", "Chunked upload bodies are not supported.")
        raw_length = self.headers.get("Content-Length")
        try:
            length = int(raw_length)
        except (TypeError, ValueError) as exc:
            raise ApiError(400, "INVALID_MULTIPART", "A valid Content-Length is required.") from exc
        if length <= 0:
            raise ApiError(400, "FILE_REQUIRED", "A non-empty file field is required.")
        if length > MAX_UPLOAD_REQUEST_BYTES:
            raise ApiError(413, "REQUEST_TOO_LARGE", "The upload request is too large.")
        content_type = self.headers.get("Content-Type", "")
        if not content_type or "\r" in content_type or "\n" in content_type:
            raise ApiError(400, "MULTIPART_REQUIRED", "multipart/form-data is required.")
        try:
            header = ("Content-Type: " + content_type + "\r\nMIME-Version: 1.0\r\n\r\n").encode("ascii")
        except UnicodeEncodeError as exc:
            raise ApiError(400, "INVALID_MULTIPART", "The multipart headers are invalid.") from exc
        raw_body = self.rfile.read(length)
        if len(raw_body) != length:
            raise ApiError(400, "INCOMPLETE_UPLOAD", "The upload body is incomplete.")
        try:
            message = BytesParser(policy=email_policy.default).parsebytes(header + raw_body)
            parts = list(message.iter_parts()) if message.is_multipart() else []
        except Exception as exc:
            raise ApiError(400, "INVALID_MULTIPART", "The multipart body is invalid.") from exc
        if message.get_content_type() != "multipart/form-data" or not parts:
            raise ApiError(400, "INVALID_MULTIPART", "A multipart file field is required.")
        if len(parts) != 1:
            raise ApiError(400, "INVALID_MULTIPART", "Exactly one file field is allowed.")
        part = parts[0]
        field_name = part.get_param("name", header="content-disposition")
        submitted_filename = part.get_filename()
        if (part.get_content_disposition() != "form-data" or field_name != "file"
                or not isinstance(submitted_filename, str) or not submitted_filename):
            raise ApiError(400, "FILE_REQUIRED", "The multipart field named file is required.")
        mime_type = part.get_content_type().lower()
        media_type = MEDIA_MIME_TYPES.get(mime_type)
        if media_type is None:
            raise ApiError(415, "UNSUPPORTED_MEDIA_TYPE", "This media MIME type is not allowed.")
        content = part.get_payload(decode=True)
        if not isinstance(content, bytes) or not content:
            raise ApiError(400, "EMPTY_FILE", "The uploaded file is empty.")
        if len(content) > media_type[2]:
            raise ApiError(413, "FILE_TOO_LARGE", "The file exceeds the size limit for its media type.")
        if not media_signature_matches(mime_type, content):
            raise ApiError(415, "MEDIA_SIGNATURE_MISMATCH", "The file content does not match its MIME type.")
        return mime_type, media_type, content

    def handle_media_upload(self):
        try:
            self.require_actor()
            mime_type, (kind, extension, _max_size), content = self.read_media_file_part()
            public_base = media_public_base_url()
        except ApiError as exc:
            return self.send_error_obj(exc.status, exc.code, exc.message)
        except Exception:
            return self.send_error_obj(503, "MEDIA_STORAGE_UNAVAILABLE", "Media upload is unavailable.")

        filename = uuid.uuid4().hex + extension
        directory_fd = None
        try:
            storage_dir = os.path.abspath(os.path.expanduser(MEDIA_STORAGE_DIR))
            os.makedirs(storage_dir, mode=0o750, exist_ok=True)
            directory_fd = os.open(storage_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            file_fd = os.open(
                filename,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o640,
                dir_fd=directory_fd,
            )
            with os.fdopen(file_fd, "wb") as stored_file:
                stored_file.write(content)
        except OSError:
            if directory_fd is not None:
                try:
                    os.unlink(filename, dir_fd=directory_fd)
                except OSError:
                    pass
            return self.send_error_obj(503, "MEDIA_STORAGE_UNAVAILABLE", "Media storage is unavailable.")
        finally:
            if directory_fd is not None:
                os.close(directory_fd)

        path = "/uploads/media/" + filename
        return self.send_json(201, {
            "url": public_base + path,
            "kind": kind,
            "mime_type": mime_type,
            "size_bytes": len(content),
            "thumbnail_url": None,
        })

    def send_media_file(self, filename, include_body=True):
        if not MEDIA_FILENAME_RE.fullmatch(filename):
            return self.send_error_obj(404, "MEDIA_NOT_FOUND", "Media file was not found.")
        directory_fd = None
        try:
            storage_dir = os.path.abspath(os.path.expanduser(MEDIA_STORAGE_DIR))
            directory_fd = os.open(storage_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            file_fd = os.open(
                filename,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=directory_fd,
            )
        except FileNotFoundError:
            return self.send_error_obj(404, "MEDIA_NOT_FOUND", "Media file was not found.")
        except OSError:
            return self.send_error_obj(503, "MEDIA_STORAGE_UNAVAILABLE", "Media storage is unavailable.")
        finally:
            if directory_fd is not None:
                os.close(directory_fd)

        with os.fdopen(file_fd, "rb") as media_file:
            info = os.fstat(media_file.fileno())
            if not stat.S_ISREG(info.st_mode):
                return self.send_error_obj(404, "MEDIA_NOT_FOUND", "Media file was not found.")
            size = info.st_size
            mime_type = next(
                mime for mime, (_kind, extension, _limit) in MEDIA_MIME_TYPES.items()
                if filename.endswith(extension)
            )
            start, end, status = 0, size - 1, 200
            range_header = self.headers.get("Range") if include_body else None
            if range_header:
                match = re.fullmatch(r"bytes=(\d*)-(\d*)", range_header.strip())
                if not match or (not match.group(1) and not match.group(2)) or size <= 0:
                    self.send_response(416)
                    self.send_header("Content-Range", "bytes */" + str(size))
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if not match.group(1):
                    suffix = int(match.group(2))
                    if suffix <= 0:
                        self.send_response(416)
                        self.send_header("Content-Range", "bytes */" + str(size))
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    start, end = max(0, size - suffix), size - 1
                else:
                    start = int(match.group(1))
                    end = int(match.group(2)) if match.group(2) else size - 1
                if start >= size or end < start:
                    self.send_response(416)
                    self.send_header("Content-Range", "bytes */" + str(size))
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                end = min(end, size - 1)
                status = 206

            response_length = end - start + 1
            self.send_response(status)
            self.send_header("Content-Type", mime_type)
            self.send_header("Content-Length", str(response_length))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Cache-Control", "public, max-age=31536000, immutable")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Disposition", "inline; filename=\"" + filename + "\"")
            if status == 206:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            self.end_headers()
            if include_body:
                try:
                    media_file.seek(start)
                    remaining = response_length
                    while remaining > 0:
                        chunk = media_file.read(min(65536, remaining))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        remaining -= len(chunk)
                except (BrokenPipeError, ConnectionResetError):
                    return

    def do_HEAD(self):
        path = urlparse(self.path).path
        if path.startswith("/uploads/media/"):
            filename = path[len("/uploads/media/"):]
            return self.send_media_file(filename, include_body=False)
        return self.send_error_obj(404, "NOT_FOUND", "Not found.", nested=False)

    def read_json(self, required=True):
        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except (TypeError, ValueError) as exc:
            raise ApiError(400, "INVALID_REQUEST", "Invalid request body.") from exc
        if length < 0 or length > MAX_BODY_BYTES or (required and length == 0):
            raise ApiError(400, "INVALID_REQUEST", "Invalid request body.")
        if length == 0:
            return {}
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError(400, "INVALID_REQUEST", "Invalid JSON request body.") from exc
        if not isinstance(body, dict):
            raise ApiError(400, "INVALID_REQUEST", "A JSON object is required.")
        return body

    def require_actor(self):
        try:
            actor = verify_token(self.headers.get("Authorization", ""))
        except TokenExpiredError:
            raise ApiError(401, "TOKEN_EXPIRED", "Merchant access token has expired.")
        except ValueError:
            raise ApiError(401, "AUTH_REQUIRED", "A valid merchant access token is required.")
        for supplied in (self.headers.get("X-Merchant-Ref"),):
            if supplied is not None and supplied.strip() != actor["merchant_ref"]:
                raise ApiError(403, "STORE_ACCESS_DENIED", "Store access denied.")
        return actor

    @staticmethod
    def check_body_store(body, actor):
        if "merchant_ref" in body:
            supplied = body.get("merchant_ref")
            if not isinstance(supplied, str) or supplied.strip() != actor["merchant_ref"]:
                raise ApiError(403, "STORE_ACCESS_DENIED", "Store access denied.")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/health":
            return self.send_json(200, {"ok": True})
        if path.startswith("/uploads/media/"):
            return self.send_media_file(path[len("/uploads/media/"):])
        detail_match = re.fullmatch(r"/api/coupons/([0-9]+)", path)
        if path != "/api/coupons" and not detail_match:
            try:
                actor = self.require_actor()
                if extensions.dispatch(self, "GET", path, parsed.query, actor, db_connect):
                    return
                return self.send_error_obj(404, "NOT_FOUND", "Not found.", nested=False)
            except ApiError as exc:
                return self.send_error_obj(exc.status, exc.code, exc.message, nested=False)
            except Exception:
                return self.send_error_obj(500, "INTERNAL_ERROR", "Request failed.")
        try:
            actor = self.require_actor()
            conn = db_connect()
            try:
                cur = conn.cursor(dictionary=True)
                if detail_match:
                    cur.execute(
                        "SELECT id, merchant_ref, title, status, created_at, "
                        "image_url, video_url, thumbnail_url FROM coupons "
                        "WHERE id=%s AND merchant_ref=%s",
                        (int(detail_match.group(1)), actor["merchant_ref"]),
                    )
                    row = cur.fetchone()
                    rows = None
                else:
                    cur.execute(
                        "SELECT id, merchant_ref, title, status, created_at, "
                        "image_url, video_url, thumbnail_url "
                        "FROM coupons WHERE merchant_ref=%s ORDER BY id DESC",
                        (actor["merchant_ref"],),
                    )
                    rows = cur.fetchall()
                    row = None
                conn.commit()
                cur.close()
            finally:
                conn.close()
            if detail_match:
                if not row:
                    return self.send_error_obj(404, "NOT_FOUND", "Coupon was not found.", nested=False)
                return self.send_json(200, {"coupon": row})
            return self.send_json(200, {"coupons": rows})
        except ApiError as exc:
            return self.send_error_obj(exc.status, exc.code, exc.message, nested=False)
        except Exception:
            return self.send_error_obj(500, "DATABASE_ERROR", "Database operation failed.", nested=False)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/v1/business/media/upload":
            return self.handle_media_upload()
        if path.startswith("/api/internal/v1/wallets/"):
            try:
                if extensions.dispatch(self, "POST", path, parsed.query, None, db_connect):
                    return
                return self.send_error_obj(404, "NOT_FOUND", "Not found.")
            except Exception:
                return self.send_error_obj(500, "INTERNAL_ERROR", "Request failed.")
        if path in ("/api/merchant/auth/login", "/api/v1/business/auth/login"):
            return self.handle_login()

        # The former claim-based confirmation flow is disabled explicitly.
        legacy_redeem = re.fullmatch(r"/api/merchant/coupon-claims/[^/]+/redeem", path)
        if legacy_redeem:
            try:
                self.require_actor()
            except ApiError as exc:
                return self.send_error_obj(exc.status, exc.code, exc.message, nested=False)
            return self.send_error_obj(
                410, "LEGACY_REDEMPTION_DISABLED",
                "This redemption endpoint is disabled; use the redemption confirmation endpoint.",
                nested=False,
            )

        confirm_match = re.fullmatch(
            r"/api/(?:merchant/redemptions|v1/business/redemptions)/([^/]+)/confirm", path
        )
        if confirm_match:
            return self.handle_confirm(confirm_match.group(1))

        try:
            actor = self.require_actor()
            if extensions.dispatch(self, "POST", path, parsed.query, actor, db_connect):
                return
            body = self.read_json(required=False)
            self.check_body_store(body, actor)
        except ApiError as exc:
            return self.send_error_obj(exc.status, exc.code, exc.message, nested=False)

        publish_match = re.fullmatch(r"/api/coupons/([0-9]+)/publish", path)
        if publish_match:
            return self.handle_legacy_publish(actor, int(publish_match.group(1)))
        if path == "/api/coupons":
            return self.handle_legacy_create_coupon(actor, body)
        return self.send_error_obj(404, "NOT_FOUND", "Not found.", nested=False)

    def handle_login(self):
        peer = getattr(self, "client_address", ("", 0))[0]
        forwarded_proto = self.headers.get("X-Forwarded-Proto", "").split(",", 1)[0].strip().lower()
        if peer not in {"127.0.0.1", "::1"} or forwarded_proto != "https":
            return self.send_error_obj(403, "SECURE_TRANSPORT_REQUIRED", "HTTPS is required.")
        try:
            body = self.read_json(required=True)
            if set(body) != {"login_id", "password"}:
                raise ApiError(400, "INVALID_REQUEST", "login_id and password are required.")
            login_id, password = body.get("login_id"), body.get("password")
            if (not isinstance(login_id, str) or not login_id.strip() or len(login_id) > 128
                    or not isinstance(password, str) or not password or len(password) > 1024):
                raise ApiError(400, "INVALID_REQUEST", "login_id and password are required.")
            if not MERCHANT_JWT_SECRET or len(MERCHANT_JWT_SECRET.encode("utf-8")) < 32:
                raise ApiError(503, "AUTH_UNAVAILABLE", "Authentication is unavailable.")
            conn = db_connect()
        except ApiError as exc:
            return self.send_error_obj(exc.status, exc.code, exc.message)
        except Exception:
            return self.send_error_obj(503, "AUTH_UNAVAILABLE", "Authentication is unavailable.")

        try:
            cur = conn.cursor(dictionary=True)
            cur.execute(
                "SELECT id, login_id, merchant_ref, password_hash, is_active, "
                "failed_login_attempts, login_locked_until "
                "FROM merchant_store_auth WHERE login_id=%s FOR UPDATE",
                (login_id.strip(),),
            )
            account = cur.fetchone()
            if not account or not account["is_active"]:
                conn.rollback()
                return self.send_error_obj(401, "AUTH_REQUIRED", "Invalid login credentials.")

            # Expired lock resets the counter before a fresh attempt.
            cur.execute(
                "SELECT (login_locked_until IS NOT NULL AND login_locked_until > UTC_TIMESTAMP()) AS locked, "
                "(login_locked_until IS NOT NULL AND login_locked_until <= UTC_TIMESTAMP()) AS lock_expired "
                "FROM merchant_store_auth WHERE id=%s",
                (account["id"],),
            )
            lock_state = cur.fetchone()
            if lock_state["locked"]:
                conn.commit()
                return self.send_error_obj(401, "LOGIN_LOCKED", "Login is temporarily locked.")
            if lock_state["lock_expired"]:
                cur.execute(
                    "UPDATE merchant_store_auth SET failed_login_attempts=0, login_locked_until=NULL WHERE id=%s",
                    (account["id"],),
                )

            try:
                matched = password_matches(password, account["password_hash"])
            except (ValueError, TypeError, binascii.Error):
                conn.rollback()
                return self.send_error_obj(503, "AUTH_UNAVAILABLE", "Authentication is unavailable.")

            if not matched:
                cur.execute(
                    "UPDATE merchant_store_auth "
                    "SET failed_login_attempts=failed_login_attempts+1, "
                    "login_locked_until=CASE WHEN failed_login_attempts+1 >= 5 "
                    "THEN UTC_TIMESTAMP()+INTERVAL 15 MINUTE ELSE login_locked_until END "
                    "WHERE id=%s",
                    (account["id"],),
                )
                cur.execute(
                    "SELECT failed_login_attempts >= 5 AS locked FROM merchant_store_auth WHERE id=%s",
                    (account["id"],),
                )
                locked = bool(cur.fetchone()["locked"])
                conn.commit()  # Persist failed-attempt counter even though response is 401.
                return self.send_error_obj(
                    401, "LOGIN_LOCKED" if locked else "AUTH_REQUIRED",
                    "Login is temporarily locked." if locked else "Invalid login credentials.",
                )

            cur.execute(
                "UPDATE merchant_store_auth SET failed_login_attempts=0, login_locked_until=NULL WHERE id=%s",
                (account["id"],),
            )
            token = issue_token(account["id"], account["merchant_ref"])
            conn.commit()
            return self.send_json(200, {"access_token": token, "token_type": "Bearer", "expires_in": JWT_TTL_SECONDS})
        except Exception:
            conn.rollback()
            return self.send_error_obj(503, "AUTH_UNAVAILABLE", "Authentication is unavailable.")
        finally:
            try:
                cur.close()
            except Exception:
                pass
            conn.close()

    def handle_confirm(self, redemption_id):
        try:
            actor = self.require_actor()
            body = self.read_json(required=True)
            self.check_body_store(body, actor)
            code = body.get("verification_code")
            pin = body.get("store_pin")
            if not isinstance(code, str) or not re.fullmatch(r"[A-Z2-7]{8}", code):
                raise ApiError(400, "INVALID_VERIFICATION_CODE", "verification_code format is invalid.")
            if not isinstance(pin, str) or not re.fullmatch(r"[0-9]{4}", pin):
                raise ApiError(400, "INVALID_PIN_FORMAT", "store_pin must be four digits.")
            idem_key = self.headers.get("Idempotency-Key", "")
            try:
                parsed_key = uuid.UUID(idem_key)
            except (ValueError, AttributeError):
                raise ApiError(400, "INVALID_IDEMPOTENCY_KEY", "A UUID Idempotency-Key is required.")
            if str(parsed_key) != idem_key.lower():
                raise ApiError(400, "INVALID_IDEMPOTENCY_KEY", "A UUID Idempotency-Key is required.")
            if not REDEMPTION_CODE_SECRET:
                raise ApiError(503, "REDEMPTION_UNAVAILABLE", "Redemption confirmation is unavailable.")
            request_hash = _request_fingerprint(redemption_id, code, pin)
            code_digest = _verification_code_digest(code)
            conn = db_connect()
        except ApiError as exc:
            return self.send_error_obj(exc.status, exc.code, exc.message)
        except Exception:
            return self.send_error_obj(503, "REDEMPTION_UNAVAILABLE", "Redemption confirmation is unavailable.")

        try:
            cur = conn.cursor(dictionary=True)
            # Revalidate the token subject and store relationship against the live auth row.
            cur.execute(
                "SELECT id, merchant_ref, store_pin_hash, is_active, failed_pin_attempts, pin_locked_until "
                "FROM merchant_store_auth WHERE id=%s FOR UPDATE",
                (actor["auth_id"],),
            )
            account = cur.fetchone()
            if not account or not account["is_active"] or account["merchant_ref"] != actor["merchant_ref"]:
                conn.rollback()
                return self.send_error_obj(401, "AUTH_REQUIRED", "A valid merchant access token is required.")

            # Reserve the key transactionally. Secrets appear only in the keyed fingerprint,
            # never in request_hash or response_json as plaintext.
            cur.execute(
                "INSERT INTO idempotency_keys "
                "(operation, actor_ref, idempotency_key, request_hash, response_status, response_json, expires_at) "
                "VALUES (%s,%s,%s,%s,NULL,NULL,UTC_TIMESTAMP()+INTERVAL 24 HOUR) "
                "ON DUPLICATE KEY UPDATE id=LAST_INSERT_ID(id)",
                ("merchant_confirm", str(actor["auth_id"]), str(parsed_key), request_hash),
            )
            cur.execute(
                "SELECT id, request_hash, response_status, response_json FROM idempotency_keys "
                "WHERE operation=%s AND actor_ref=%s AND idempotency_key=%s FOR UPDATE",
                ("merchant_confirm", str(actor["auth_id"]), str(parsed_key)),
            )
            idem = cur.fetchone()
            if not hmac.compare_digest(idem["request_hash"], request_hash):
                conn.rollback()
                return self.send_error_obj(409, "IDEMPOTENCY_KEY_REUSED", "Idempotency-Key was used for a different request.")
            if idem["response_status"] is not None:
                saved = json.loads(idem["response_json"])
                conn.commit()
                return self.send_json(int(idem["response_status"]), saved)

            cur.execute(
                "SELECT r.redemption_id, r.consumer_coupon_id, r.coupon_id, r.merchant_ref, "
                "r.verification_code_hash, r.status AS redemption_status, r.pin_attempts, r.expires_at, "
                "(r.expires_at <= UTC_TIMESTAMP()) AS redemption_expired, "
                "cc.status AS claim_status, c.merchant_ref AS coupon_merchant_ref, c.status AS coupon_status, "
                "rules.api_status, rules.usage_starts_at, rules.usage_ends_at, "
                "(rules.usage_starts_at > UTC_TIMESTAMP()) AS coupon_not_started, "
                "(rules.usage_ends_at <= UTC_TIMESTAMP()) AS coupon_time_expired "
                "FROM coupon_redemptions r "
                "LEFT JOIN coupon_claims cc ON cc.id=r.consumer_coupon_id "
                "LEFT JOIN coupons c ON c.id=r.coupon_id "
                "LEFT JOIN coupon_api_rules rules ON rules.coupon_id=r.coupon_id "
                "WHERE r.redemption_id=%s FOR UPDATE",
                (redemption_id,),
            )
            redemption = cur.fetchone()
            if not redemption:
                conn.rollback()
                return self.send_error_obj(404, "REDEMPTION_NOT_FOUND", "Redemption was not found.")
            if (redemption["merchant_ref"] != actor["merchant_ref"]
                    or redemption["coupon_merchant_ref"] != actor["merchant_ref"]):
                conn.rollback()
                return self.send_error_obj(403, "STORE_ACCESS_DENIED", "Store access denied.")
            if redemption["redemption_status"] == "redeemed":
                conn.rollback()
                return self.send_error_obj(409, "ALREADY_REDEEMED", "This redemption is already complete.")
            if redemption["redemption_status"] != "pending":
                conn.rollback()
                return self.send_error_obj(409, "REDEMPTION_NOT_PENDING", "This redemption is not pending.")
            if redemption["redemption_expired"]:
                cur.execute(
                    "UPDATE coupon_redemptions SET status='expired' WHERE redemption_id=%s AND status='pending'",
                    (redemption_id,),
                )
                expired_body = _error_payload("REDEMPTION_EXPIRED", "This redemption has expired.")
                cur.execute(
                    "UPDATE idempotency_keys SET response_status=409, response_json=%s "
                    "WHERE id=%s AND response_status IS NULL",
                    (json.dumps(expired_body, ensure_ascii=False, separators=(",", ":")), idem["id"]),
                )
                conn.commit()
                return self.send_json(409, expired_body)

            cur.execute(
                "SELECT (pin_locked_until IS NOT NULL AND pin_locked_until > UTC_TIMESTAMP()) AS locked, "
                "(pin_locked_until IS NOT NULL AND pin_locked_until <= UTC_TIMESTAMP()) AS lock_expired "
                "FROM merchant_store_auth WHERE id=%s",
                (actor["auth_id"],),
            )
            pin_lock = cur.fetchone()
            if pin_lock["locked"]:
                conn.rollback()
                return self.send_error_obj(401, "INVALID_STORE_PIN", "Store PIN confirmation is temporarily locked.")
            if pin_lock["lock_expired"]:
                cur.execute(
                    "UPDATE merchant_store_auth SET failed_pin_attempts=0, pin_locked_until=NULL WHERE id=%s",
                    (actor["auth_id"],),
                )
                account["failed_pin_attempts"] = 0

            # Confirmation/code failures increment the counter; persist that counter despite 401.
            def failed_confirmation(code_error=False):
                cur.execute(
                    "UPDATE merchant_store_auth "
                    "SET failed_pin_attempts=CASE WHEN pin_locked_until IS NOT NULL "
                    "AND pin_locked_until<=UTC_TIMESTAMP() THEN 1 ELSE failed_pin_attempts+1 END, "
                    "pin_locked_until=CASE WHEN (CASE WHEN pin_locked_until IS NOT NULL "
                    "AND pin_locked_until<=UTC_TIMESTAMP() THEN 1 ELSE failed_pin_attempts+1 END)>=5 "
                    "THEN UTC_TIMESTAMP()+INTERVAL 10 MINUTE ELSE NULL END WHERE id=%s",
                    (actor["auth_id"],),
                )
                cur.execute(
                    "UPDATE coupon_redemptions SET pin_attempts=pin_attempts+1 WHERE redemption_id=%s",
                    (redemption_id,),
                )
                cur.execute(
                    "SELECT failed_pin_attempts >= 5 AS locked FROM merchant_store_auth WHERE id=%s",
                    (actor["auth_id"],),
                )
                locked_now = bool(cur.fetchone()["locked"])
                if code_error:
                    error_code = "INVALID_VERIFICATION_CODE"
                    error_message = "Verification code is invalid."
                else:
                    error_code = "INVALID_STORE_PIN"
                    error_message = "Store PIN confirmation is temporarily locked." if locked_now else "Store PIN is invalid."
                error_body = _error_payload(error_code, error_message)
                cur.execute(
                    "UPDATE idempotency_keys SET response_status=401, response_json=%s "
                    "WHERE id=%s AND response_status IS NULL",
                    (json.dumps(error_body, ensure_ascii=False, separators=(",", ":")), idem["id"]),
                )
                conn.commit()
                return self.send_json(401, error_body)

            try:
                stored_digest = str(redemption["verification_code_hash"]).lower()
                supplied_digest = code_digest.lower()
                code_ok = hmac.compare_digest(stored_digest, supplied_digest)
            except (TypeError, ValueError):
                code_ok = False
            if not code_ok:
                return failed_confirmation(code_error=True)

            rules_status = redemption["api_status"]
            if redemption["claim_status"] != "claimed":
                conn.rollback()
                return self.send_error_obj(409, "REDEMPTION_NOT_PENDING", "The coupon claim is not usable.")
            if redemption["coupon_status"] != "published" or rules_status is None:
                conn.rollback()
                return self.send_error_obj(409, "COUPON_ENDED", "The coupon is not available for redemption.")
            if rules_status == "paused":
                conn.rollback()
                return self.send_error_obj(409, "COUPON_PAUSED", "The coupon is paused.")
            if rules_status == "ended" or redemption["coupon_time_expired"]:
                conn.rollback()
                return self.send_error_obj(409, "COUPON_EXPIRED", "The coupon usage period has ended.")
            if rules_status == "scheduled" or redemption["coupon_not_started"]:
                conn.rollback()
                return self.send_error_obj(409, "COUPON_NOT_STARTED", "The coupon usage period has not started.")
            if rules_status != "published":
                conn.rollback()
                return self.send_error_obj(409, "COUPON_ENDED", "The coupon is not available for redemption.")

            try:
                pin_ok = password_matches(pin, account["store_pin_hash"])
            except (ValueError, TypeError, binascii.Error):
                conn.rollback()
                return self.send_error_obj(503, "REDEMPTION_UNAVAILABLE", "Redemption confirmation is unavailable.")
            if not pin_ok:
                return failed_confirmation(code_error=False)

            # Both consumer-facing and redemption state changes commit atomically.
            cur.execute(
                "UPDATE coupon_redemptions SET status='redeemed', redeemed_at=UTC_TIMESTAMP() "
                "WHERE redemption_id=%s AND status='pending'",
                (redemption_id,),
            )
            if cur.rowcount != 1:
                conn.rollback()
                return self.send_error_obj(409, "ALREADY_REDEEMED", "This redemption is already complete.")
            cur.execute(
                "UPDATE coupon_claims SET status='redeemed' "
                "WHERE id=%s AND coupon_id=%s AND status='claimed'",
                (redemption["consumer_coupon_id"], redemption["coupon_id"]),
            )
            if cur.rowcount != 1:
                conn.rollback()
                return self.send_error_obj(409, "REDEMPTION_NOT_PENDING", "The coupon claim is not usable.")
            cur.execute(
                "UPDATE merchant_store_auth SET failed_pin_attempts=0, pin_locked_until=NULL WHERE id=%s",
                (actor["auth_id"],),
            )
            cur.execute("SELECT UTC_TIMESTAMP() AS redeemed_at")
            redeemed_at = (cur.fetchone()["redeemed_at"] + timedelta(hours=9)).strftime("%Y-%m-%dT%H:%M:%S+09:00")
            success = {
                "redemption": {
                    "id": redemption["redemption_id"],
                    "consumer_coupon_id": redemption["consumer_coupon_id"],
                    "status": "redeemed",
                    "redeemed_at": redeemed_at,
                }
            }
            response_json = json.dumps(success, ensure_ascii=False, separators=(",", ":"))
            cur.execute(
                "UPDATE idempotency_keys SET response_status=200, response_json=%s "
                "WHERE id=%s AND response_status IS NULL",
                (response_json, idem["id"]),
            )
            conn.commit()
            return self.send_json(200, success)
        except Exception:
            conn.rollback()
            return self.send_error_obj(500, "INTERNAL_ERROR", "Redemption confirmation failed.")
        finally:
            try:
                cur.close()
            except Exception:
                pass
            conn.close()

    def handle_legacy_create_coupon(self, actor, body):
        title = body.get("title")
        if not isinstance(title, str) or not title.strip() or len(title.strip()) > 120:
            return self.send_error_obj(400, "INVALID_TITLE", "A title of 1 to 120 characters is required.", nested=False)
        try:
            media = {field: normalize_media_url(body.get(field)) for field in MEDIA_FIELDS}
        except ApiError as exc:
            return self.send_error_obj(exc.status, exc.code, exc.message, nested=False)
        conn = None
        try:
            conn = db_connect()
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO coupons "
                "(merchant_ref, title, status, created_at, image_url, video_url, thumbnail_url) "
                "VALUES (%s,%s,'draft',UTC_TIMESTAMP(),%s,%s,%s)",
                (actor["merchant_ref"], title.strip(), media["image_url"], media["video_url"], media["thumbnail_url"]),
            )
            coupon_id = cur.lastrowid
            conn.commit()
            cur.close()
            return self.send_json(201, {"id": coupon_id, "status": "draft", **media})
        except Exception:
            if conn:
                conn.rollback()
            return self.send_error_obj(500, "DATABASE_ERROR", "Database operation failed.", nested=False)
        finally:
            if conn:
                conn.close()

    def handle_legacy_update_coupon(self, actor, coupon_id, body):
        supplied = set(body)
        if not supplied or supplied - set(MEDIA_FIELDS):
            return self.send_error_obj(400, "INVALID_REQUEST", "At least one supported media field is required.", nested=False)
        try:
            media = {field: normalize_media_url(body[field]) for field in MEDIA_FIELDS if field in supplied}
        except ApiError as exc:
            return self.send_error_obj(exc.status, exc.code, exc.message, nested=False)
        conn = None
        try:
            conn = db_connect()
            cur = conn.cursor(dictionary=True)
            cur.execute(
                "SELECT status FROM coupons WHERE id=%s AND merchant_ref=%s FOR UPDATE",
                (coupon_id, actor["merchant_ref"]),
            )
            row = cur.fetchone()
            if not row:
                conn.rollback()
                return self.send_error_obj(404, "NOT_FOUND", "Coupon was not found.", nested=False)
            if row["status"] != "draft":
                conn.rollback()
                return self.send_error_obj(409, "INVALID_STATUS", "Only draft coupons can be edited.", nested=False)
            assignments = ", ".join(field + "=%s" for field in media)
            cur.execute(
                "UPDATE coupons SET " + assignments + " WHERE id=%s AND merchant_ref=%s AND status='draft'",
                tuple(media.values()) + (coupon_id, actor["merchant_ref"]),
            )
            cur.execute(
                "SELECT id,merchant_ref,title,status,created_at,image_url,video_url,thumbnail_url "
                "FROM coupons WHERE id=%s AND merchant_ref=%s",
                (coupon_id, actor["merchant_ref"]),
            )
            updated = cur.fetchone()
            conn.commit()
            cur.close()
            return self.send_json(200, {"coupon": updated})
        except Exception:
            if conn:
                conn.rollback()
            return self.send_error_obj(500, "DATABASE_ERROR", "Database operation failed.", nested=False)
        finally:
            if conn:
                conn.close()

    def handle_legacy_publish(self, actor, coupon_id):
        conn = None
        try:
            conn = db_connect()
            cur = conn.cursor(dictionary=True)
            cur.execute(
                "SELECT status FROM coupons WHERE id=%s AND merchant_ref=%s FOR UPDATE",
                (coupon_id, actor["merchant_ref"]),
            )
            row = cur.fetchone()
            if not row:
                conn.rollback()
                return self.send_error_obj(404, "NOT_FOUND", "Coupon was not found.", nested=False)
            if row["status"] == "published":
                conn.commit()
                return self.send_json(200, {"status": "published"})
            if row["status"] != "draft":
                conn.rollback()
                return self.send_error_obj(409, "INVALID_STATUS", "Coupon cannot be published.", nested=False)
            cur.execute(
                "UPDATE coupons SET status='published' WHERE id=%s AND merchant_ref=%s AND status='draft'",
                (coupon_id, actor["merchant_ref"]),
            )
            if cur.rowcount != 1:
                conn.rollback()
                return self.send_error_obj(409, "INVALID_STATUS", "Coupon cannot be published.", nested=False)
            conn.commit()
            return self.send_json(200, {"status": "published"})
        except Exception:
            if conn:
                conn.rollback()
            return self.send_error_obj(503, "DATABASE_ERROR", "Database operation failed.", nested=False)
        finally:
            if conn:
                conn.close()

    def do_PUT(self):
        return self.dispatch_extension_method("PUT")

    def do_DELETE(self):
        return self.dispatch_extension_method("DELETE")

    def do_PATCH(self):
        parsed = urlparse(self.path)
        match = re.fullmatch(r"/api/coupons/([0-9]+)", parsed.path)
        if match:
            try:
                actor = self.require_actor()
                body = self.read_json(required=True)
                self.check_body_store(body, actor)
                return self.handle_legacy_update_coupon(actor, int(match.group(1)), body)
            except ApiError as exc:
                return self.send_error_obj(exc.status, exc.code, exc.message, nested=False)
            except Exception:
                return self.send_error_obj(500, "DATABASE_ERROR", "Database operation failed.", nested=False)
        return self.dispatch_extension_method("PATCH")

    def dispatch_extension_method(self, method):
        parsed = urlparse(self.path)
        try:
            actor = self.require_actor()
            if extensions.dispatch(self, method, parsed.path, parsed.query, actor, db_connect):
                return
            return self.send_error_obj(404, "NOT_FOUND", "Not found.", nested=False)
        except ApiError as exc:
            return self.send_error_obj(exc.status, exc.code, exc.message, nested=False)
        except Exception:
            return self.send_error_obj(500, "INTERNAL_ERROR", "Request failed.")


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", APP_PORT), Handler).serve_forever()
