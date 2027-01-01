#!/usr/bin/env python3
"""Create a PBKDF2-SHA256 verifier for DASHBOARD_ADMIN_PASSWORD_HASH."""

import base64
import getpass
import hashlib
import hmac
import secrets
import sys

ITERATIONS = 600_000
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 1024


def main():
    if not sys.stdin.isatty():
        raise SystemExit("보안된 대화형 터미널에서 실행해 주세요.")
    password = getpass.getpass("대시보드 관리자 비밀번호: ")
    confirmation = getpass.getpass("비밀번호 확인: ")
    if not hmac.compare_digest(password, confirmation):
        raise SystemExit("비밀번호가 일치하지 않습니다.")
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise SystemExit("비밀번호는 12자 이상 1024자 이하여야 합니다.")

    salt = secrets.token_bytes(24)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    encoded = "pbkdf2_sha256${}${}${}".format(
        ITERATIONS,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )
    print(encoded)


if __name__ == "__main__":
    main()
