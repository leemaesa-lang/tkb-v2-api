# 대시보드 관리자 인증 설정

관리자 로그인을 사용하려면 백엔드 프로세스 환경에 다음 값을 비밀 저장소를 통해 등록합니다. 실제 값, 비밀번호 원문, 토큰은 저장소나 채팅에 기록하지 않습니다.

- `DASHBOARD_JWT_SECRET`: 기존 집계 API의 HS256 검증과 로그인 토큰 발급에 공통으로 쓰는 32바이트 이상의 비밀값입니다. 배포 설정에 등록된 기존 값을 재사용하고, 저장소에 추가하지 않습니다.
- `DASHBOARD_ADMIN_USERNAME`: 관리자 로그인 이름입니다.
- `DASHBOARD_ADMIN_PASSWORD_HASH`: `pbkdf2_sha256$반복횟수$Base64솔트$Base64다이제스트` 형식의 PBKDF2-SHA256 해시입니다. 전용 도구 `python3 dashboard/hash_admin_password.py`가 TTY에서 비밀번호를 두 번 입력받아 해시만 출력합니다. 원문을 명령행 인자에 넣지 않습니다.
- `DASHBOARD_ADMIN_STORE_PUBLIC_IDS`: 관리자가 접근할 공개 매장 ID를 쉼표로 구분한 서버 설정입니다. 클라이언트가 보낸 값은 권한으로 사용하지 않습니다.
- `DASHBOARD_ALLOWED_ORIGINS`: 교차 출처 브라우저 호출에 필요한 정확한 HTTPS Preview origin 목록입니다. 쉼표로 구분하고 경로·와일드카드는 허용하지 않습니다.

로그인 경로는 `POST /api/v1/dashboard/auth/login`이며 JSON 필드는 `username`, `password`만 허용합니다. 백엔드의 loopback reverse proxy에서 TLS를 종료하고 `X-Forwarded-Proto: https`를 덮어써야 합니다. 다른 peer 또는 HTTPS 표식이 없으면 요청은 거부됩니다. 로그인 실패는 동일한 401 응답을 반환하고, loopback peer 기준 5분 동안 실패 5회를 넘으면 잠시 차단합니다. 발급 토큰은 15분 만료이며 역할, 집계 읽기 범위, 서버 설정 매장 allowlist를 포함합니다.

대시보드 클라이언트는 토큰을 메모리에만 두고 `Authorization: Bearer` 헤더로 전송합니다. CORS는 `/api/v1/dashboard/` 경로에만 적용되고, 환경 변수에 등록된 정확한 HTTPS origin과 `GET`·`POST` 요청만 허용합니다. 와일드카드 origin과 쿠키 자격 증명은 사용하지 않습니다. 현재 환경에 관리자 자격증명이나 JWT 비밀값이 설정되지 않았다면 인증은 fail-closed로 503을 반환합니다.
