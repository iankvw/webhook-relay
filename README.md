# Webhook Relay (Cloudflare Worker)

웹훅 요청을 1시간 동안 임시로 조회할 수 있도록 저장하고, 동시에 원래 타겟 웹훅 URL로 비동기 포워딩해 주는 초경량 Cloudflare Worker입니다.

## 사용 예시

원래 웹훅 주소가 `https://aaa.com/webhooks/123`이고 릴레이 도메인이 `https://bbb.com/webhooks`라면, 아래와 같이 `?url=` 쿼리 파라미터로 연결합니다:

```text
https://bbb.com/webhooks?url=https://aaa.com/webhooks/123
```

## 동작 방식

- **Catch-all 라우팅:** `/favicon.ico`를 제외한 모든 경로(`/`, `/webhooks`, `/api/test` 등)에서 요청 메서드(`POST` / `GET`)만 구분해 처리합니다.
- **`POST` (수신 및 비동기 포워딩):**
  - `?url=` 파라미터가 있으면 `request.body.tee()`와 `ctx.waitUntil()`을 이용해 원본 Body(고용량 이미지·영상 첨부 포함)와 주요 헤더(`Content-Type`, 서명 헤더 등)를 유지한 채 대상 URL로 백그라운드 스트리밍 `POST` 포워딩합니다.
  - KV(`WEBHOOK_RELAY_KV`, 단일 키 `last_webhook`, **1시간(`expirationTtl: 3600`)** 덮어쓰기)에는 사진·영상·바이너리 첨부 데이터를 요약 표시 없이 완전히 제외하고 순수 텍스트/JSON 내용만 추출해 저장합니다. (고용량 파일이 첨부되어도 KV 25 MiB 한도 오류 없이 텍스트만 정상 표시됩니다.)
  - 발신자(Discord, GitHub 등)에게는 타임아웃 없이 즉시 `200 OK`를 반환합니다.
  - 인코딩된 URL과 인코딩되지 않은 쿼리(`?url=https://aaa.com/hook?a=1&b=2`)를 모두 지원하며, 자기 자신 호스트 및 `X-Webhook-Relayed` 헤더를 통한 무한 루프를 차단합니다.
  - KV 쓰기 제한(`429`) 등의 KV 저장 오류가 발생하더라도 포워딩과 `200 OK` 응답에는 영향을 주지 않습니다.
- **`GET` (조회):**
  - `last_webhook` 키를 조회해 데이터가 있으면 완전 검정 배경(`#000000`)과 흰 글씨(`#ffffff`)의 다크모드·상하좌우 여백이 적용된 HTML 페이지(`text/html; charset=utf-8`, XSS 이스케이프 및 CSP 적용)로 출력합니다. JSON 형식이면 자동으로 들여쓰기(Pretty-print)하여 보여줍니다.
  - 데이터가 없거나 1시간이 지나 만료된 경우에도 동일한 검정 배경(`#000000`)의 빈 화면과 함께 `404`를 반환합니다.
- **기타 메서드:** `405 Method Not Allowed` (`Allow: GET, POST`)를 반환합니다.

## 라우팅 및 보안 설정

- [`wrangler.toml`](wrangler.toml)에 `workers_dev = false`가 설정되어 있어 기본 `*.workers.dev` 엔드포인트는 비활성화됩니다.
- Cloudflare 대시보드(Workers & Pages → `webhook-relay` → Settings → Domains & Routes)에서 원하는 커스텀 도메인 또는 특정 경로 라우트(예: `bbb.com/webhooks*`)를 연결해 사용하세요.

## GitHub Actions 자동 배포 설정

`main` 브랜치에 코드가 푸시되면 [`.github/workflows/deploy.yml`](.github/workflows/deploy.yml)이 테스트 실행 후 Cloudflare Workers로 자동 배포합니다. 저장소 **Settings → Secrets and variables → Actions**에 아래 3개 시크릿이 등록되어 있어야 합니다:

| 시크릿 이름 | 설명 |
| :--- | :--- |
| `CLOUDFLARE_API_TOKEN` | Workers Scripts Write 권한이 포함된 Cloudflare API 토큰 |
| `CLOUDFLARE_ACCOUNT_ID` | Cloudflare 계정 ID |
| `WEBHOOK_RELAY_KV` | 바인딩할 Cloudflare KV 네임스페이스 ID (`wrangler.toml` 배포 시 자동 치환) |

## 로컬 테스트

외부 패키지 설치 없이 Node.js 22 이상에서 내장 테스트 러너로 실행할 수 있습니다:

```bash
node --test test/index.test.mjs
```
