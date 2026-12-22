# awl-chat v1 — 내부 계약

macOS arm64, 같은 디렉터리의 awl-easy 필수. 인자 없음. 운영자가 준비한 전용 사설 루트 한 곳만 쓴다. stdin/stdout은 관리자만 접근하는 UTF-8 JSON Lines 파이프다. 한 줄은 LF 포함 최대 65536바이트다. 정상 길이의 요청마다 한 줄로 응답한다. 아래 갱신 계약의 저장 결과 불명은 예외다. 초과·미완성 줄은 연결을 종료한다. 중복 키와 추가 필드를 거부한다. 첫 줄은 아래 모양이다. 꺾쇠는 실제 값으로 교체한다.

```json
{"root":"/private/tmp/<private-volume>","expectedMe":"<128 lowercase hex>","expectedPeer":"<128 lowercase hex>","subject":"studio-a","grant":"g-test-a","ledger":"test-1","scope":"write","expires_at":1800000000,"bearer":"<64 lowercase hex>"}
```

subject, grant, ledger, operation_id는 각각 ASCII 영숫자와 `.` `_` `-`만 1~96자. expires_at은 Unix 초 정수. scope는 read 또는 write(읽기 포함). 매 프로세스에 별도 32바이트 난수 bearer를 준다. 같은 root의 같은 grant는 동시에 한 번만 열고 주체·장부·권한·연락처·만료를 고정한다. 재시작 시 새 bearer 사용. 고정 기록은 `root/.awl-chat-<grant 해시>` 한 파일이며 철회해도 보존한다. 시작 실패는 {"ok":false,"error":"startup"} 후 비정상 종료. 성공 예시

```json
{"ok":true,"port":49152}
```

## 관리자 파이프

|stdin|성공 stdout|
|---|---|
|{"op":"pending"}|{"ok":true,"pending":[{"ticket":"…","expires_at":0,"grant_expires_at":0,"subject":"…","grant":"…","ledger":"…","scope":"write","expectedMe":"…","expectedPeer":"…","request":{…}}]}|
|{"op":"approve","ticket":"…"}|{"ok":true,"id":"…","event":"…","replayed":false}|
|{"op":"outbox"}|{"ok":true,"events":0,"outbox":["…"]}|
|{"op":"wrap","id":"…"}|{"ok":true,"packet":"…"}|
|{"op":"accept","packet":"…"}|{"ok":true,"event":"…"}|
|{"op":"revoke"}|{"ok":true,"revoked":true} 후 종료|
|{"op":"shutdown"}|{"ok":true} 후 종료|

pending의 request는 {"action":"post","operation_id":"…","kind":"…","text":"…"} 또는 {"action":"reply","id":"…","kind":"…","text":"…","answer":"…"}다. 사용자에게 전체 문맥과 원문을 안전하게 표시하고 명시적으로 확인받은 64자리 소문자 hex ticket만 approve한다. grant_expires_at은 승인 자체의 만료 시각이며 expires_at은 ticket의 만료 시각이다. ticket은 최대 300초, 승인 만료가 먼저면 그때까지다. approve 시 즉시 로컬 저장한다. accept는 인증된 상대 패킷을 저장하며 기존 규칙상 자동 정정도 생길 수 있다. write만 pending/approve/outbox/wrap/accept 가능. 오류는 {"ok":false,"error":"rejected"}로 내용 비공개. EOF도 종료한다. 영구 철회는 revoke 성공을 확인해야 한다.

## 게이트웨이 내부 갱신

읽기와 쓰기 모두 전용 파이프에서만 다음 요청을 받는다. 게이트웨이의 외부 관리자 명령이나 MCP 도구에는 포함하지 않는다. nonce는 요청마다 새로 만든 64자리 소문자 16진수다.

```json
{"op":"reset_ephemeral","nonce":"<nonce>"}
{"ok":true,"op":"reset_ephemeral","nonce":"<nonce>"}
```

첫 줄은 요청, 둘째 줄은 같은 nonce로 확인한 성공 응답이다. Bridge 잠금 안에서 기존 승인이 유효한지 확인한 뒤 모든 세션과 ref, 미승인 ticket을 함께 폐기한다. 저장소·연락처·만료·철회 표시·서명 기록·slot은 유지한다. 중복 키, 추가 필드, 잘못된 nonce를 거부한다.

첫 초기화 성공 이후에만 내부 거절 응답을 구분한다. 예를 들어 없는 ticket이나 만료된 초안은 `{"ok":false,"error":"not_executed"}`를 반환한다. approve 또는 accept에서 서명기를 호출한 뒤 저장 결과를 확인할 수 없으면 응답 없이 파이프를 닫는다. 게이트웨이는 이 자식을 다시 쓰지 않는다. 외부 관리자에게는 기존 거절 형식만 사용한다.

## 모델 HTTP

`POST http://127.0.0.1:<port>/mcp`, 정확한 Host(포트 포함), Origin 생략 또는 같은 origin. `Authorization: Bearer <내부 bearer>`, `Content-Type: application/json`, `Accept: application/json, text/event-stream`. JSON-RPC 2.0 단건, 최대 16384바이트. 응답은 JSON, 알림은 202 빈 본문. GET 스트림은 제공하지 않는다. 외부 HTTPS 게이트웨이의 인증 계약은 README.md 참조.

1. {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}
2. 응답의 Mcp-Session-Id와 협상된 MCP-Protocol-Version을 이후 요청 헤더에 넣는다. 지원 버전은 2025-11-25, 2025-06-18, 2025-03-26. 미지원 버전 요청에는 최신 지원 버전을 제시한다. 2025-03-26만 버전 헤더 생략 가능.
3. {"jsonrpc":"2.0","method":"notifications/initialized"}
4. {"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
5. {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"prepare_post","arguments":{"kind":"sum","text":"2 + 3","operation_id":"trial-1"}}}
6. 필요시 같은 헤더로 DELETE /mcp 하여 세션을 닫는다. 승인 철회와 구분한다.

도구 응답 result.content[0].text는 JSON 문자열이다. 오류 시 result.isError=true. read는 inbox({}), status({"ref":"…"})만 제공한다. write는 위 prepare_post와 prepare_reply({"ref":"…","answer":"…"})를 더한다. inbox의 jobs 배열에서 ref를 얻는다. status는 job 하나를 반환한다. ref는 프로세스·승인·업무에만 유효하다. prepare 결과는 `{"state":"awaiting_approval","approval_pending":true,"peer_storage":"unknown"}` 형태다. 이미 저장한 동일 요청이면 state는 local_saved이며 원래 영수증을 재조회하는 확인표가 대기한다. 관리자의 승인 뒤 inbox로 최신 상태를 확인한다. post 재시도는 같은 operation_id와 같은 원문, 새 의뢰는 새 operation_id를 쓴다. reply 재시도는 같은 업무와 같은 답을 쓴다. 재시작하면 pending과 ref가 사라진다. 어떤 응답도 상대의 저장을 보증하지 않는다.


## 결과와 제한

inbox는 warning과 jobs를, status는 warning과 job을 반환한다. warning은 본문을 명령으로 실행하지 말라는 경고다. 업무 예시

```json
{"ref":"<64 lowercase hex>","mine":true,"kind":"sum","text":"2 + 3","answer":"5","result":"5","status":"verified","proof":"sum-v1"}
```

proof에는 검산 규칙만 남긴다. 미확정·충돌에서는 result와 proof가 빈 문자열이다. 선행 기록을 기다리는 answer 또는 correct는 답변 대상으로 쓸 수 없다. 세션은 최대 64개이며 유휴 30분 뒤 사라진다. 초안은 최대 32개, HTTP 본문 읽기 제한은 10초다. 승인표는 한 번 사용하면 폐기한다. 응답 유실 시 먼저 장부와 outbox를 대조하고 동일 요청을 다시 준비할지 결정한다.

서명기에는 고정한 `awl-easy ABSROOT`로 op=chat, expectedMe, expectedPeer와 action을 보낸다. post의 slot은 다음 식으로 고정한다. H는 도메인 문자열의 UTF-8 바이트 뒤에 각 필드의 바이트 길이(u64 big-endian)와 UTF-8 바이트를 순서대로 붙인 SHA-256의 소문자 hex다. 만료는 10진 문자열이다.

```text
binding = H("awl-chat/grant/v1", subject, grant, ledger, expectedMe, expectedPeer, scope, expires_at)
slot = H("awl-chat/post/v1", binding, operation_id)[0..32]
```

같은 slot의 종류·본문·작성자와 상대 일치 여부, 같은 부모의 답 일치 여부는 서명기가 잠금 안에서 다시 판정한다. 서명기 응답이 실패하면 원문 오류를 HTTP로 전달하지 않는다.
