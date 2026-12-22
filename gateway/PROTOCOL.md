# awl-gateway · 폐쇄 시험용 MCP 입구

운영·실제 대화창·공개 검증은 보류 중이다. 기존 IdP가 OAuth 2.1 코드 발급, PKCE S256, 클라이언트 등록(DCR 또는 수동), 사용자 동의와 철회를 담당한다. 신뢰 프록시는 HTTPS와 정확한 공개 Host 및 경로를 검사하고 읽기와 쓰기에 서로 다른 공개 origin과 전용 프로세스를 배정한다. 프록시는 원래 Host 또는 아래 준비 응답의 127.0.0.1:port로 보내고, 중복 헤더를 합치기 전에 거부하며 본문과 인증 정보 기록을 끈다. 로컬 포트와 관리자 파이프는 신뢰 영역 안에 둔다.

## 빌드와 시작

gateway 디렉터리에서 주관자가 실행한다. 정상 실행 파일은 인자가 없고 HTTPS 조회만 허용한다.

```sh
cargo fetch
cargo build --bin awl-gateway
cargo test --bin awl-gateway
cargo test --test loopback --no-run --message-format=json
```

마지막 명령의 compiler-artifact 중 target.name이 loopback인 executable을 사용한다. 그 **시험 파일만** 인자 `--synthetic-loopback`으로 실행한다. 이때 조회 주소는 `http://127.0.0.1:<port>/introspect`만 쓴다. 정상 파일에는 전환 옵션이 없다. 선택한 실행 파일과 같은 디렉터리에 주관자가 준비한 신뢰할 수 있는 실제 awl-chat과 awl-easy가 있어야 한다. 시험 파일은 별도 임시 디렉터리에 복사해도 된다.

실제 자식과 시험할 때는 위 executable을 임시 폴더에 loopback이라는 이름으로 놓고 그 폴더에서 `./loopback --synthetic-loopback`을 실행한다. 이 파일은 테스트 실행기가 아니므로 인자 없이 실행하면 실패한다. 합성 IdP를 먼저 127.0.0.1에 열고, 아래 예시의 Basic과 test-token-A가 맞는 요청에만 active=true를 돌려준다. 시험 중에도 조회 요청을 로그로 남기지 않는다.

관리자 전용 stdin/stdout은 UTF-8 JSON Lines다. 첫 줄 예시의 expectedMe와 expectedPeer는 임시 시험 지갑의 실제 소문자 hex 128자리로, root는 그 지갑의 절대 경로로, 만료는 미래 Unix 초로 교체한다. 아래 인증 정보는 합성 예시다. 비밀을 명령 인자, 파일, 로그에 남기지 않는다.

```json
{"root":"/private/tmp/lab-a","expectedMe":"<me>","expectedPeer":"<peer>","subject":"studio-a","grant":"g-test-a","ledger":"test-1","scope":"write","expires_at":1900000000,"iss":"https://idp.example","sub":"test-user","grant_id":"ext-a","resource":"https://write.example/mcp","client_id":"test-chat","required_scopes":["awl.read","awl.write"],"introspection_url":"http://127.0.0.1:49001/introspect","introspection_client_id":"probe","introspection_client_secret":"synthetic"}
```

정상 설정에서 introspection_url은 고정 HTTPS 주소다. resource는 정규 HTTPS origin 뒤에 /mcp를 붙인다. iss는 HTTPS 발급자 URL이다. 사용자 정보, query, fragment는 URL에 넣지 않는다. scope=read에는 ["awl.read"], write에는 ["awl.read","awl.write"]만 허용한다. 순서는 무관하다. ID와 scope의 대소문자를 구분한다. 한 설정이 외부 iss/sub/grant_id/resource/client_id와 내부 root/expectedMe/expectedPeer/subject/grant/ledger/scope/expires_at을 결합한다. 재시작 시에도 운영자가 같은 대응을 유지한다.

자식에 내부 필드와 새 난수 bearer만 전달한다. 자식의 성공 응답을 확인한 후 게이트웨이가 127.0.0.1에 임의 포트를 열고 `{"ok":true,"port":49152}`처럼 **게이트웨이 포트만** 보고한다. 실패 시 `{"ok":false,"error":"startup"}` 후 비정상 종료한다.

## 조회 및 전달

유효한 MCP 요청마다, 그리고 승인 직전에 POST로 RFC 7662 조회한다. 조회 제한은 5초, 응답은 최대 65536바이트다. Basic은 introspection_client_id와 introspection_client_secret 각각을 form 인코딩한 뒤 사용한다. Content-Type은 application/x-www-form-urlencoded, 본문은 token과 token_type_hint=access_token이다. 모의 IdP의 200 application/json 예시는 다음과 같다.

```json
{"active":true,"exp":1900000000,"iss":"https://idp.example","sub":"test-user","grant_id":"ext-a","aud":"https://write.example/mcp","client_id":"test-chat","scope":"awl.read awl.write"}
```

grant_id는 필수 확장이다. aud는 단일 문자열 또는 원소 하나인 배열이다. exp는 미래 Unix 정수 초다. 철회 시험 시 다음 조회부터 {"active":false}를 반환한다. 합성 Bearer 예시는 test-token-A다. 기본 설정에서는 최초 인증에 성공한 토큰만 메모리에 고정한다. 조회 결과 캐시는 없다. 기본 설정에서 토큰을 바꾸려면 종료하고 새로 시작한다. 이전 미승인 건과 세션은 폐기된다.

* GET /.well-known/oauth-protected-resource/mcp는 resource, authorization_servers, scopes_supported를 제공한다. GET /mcp는 405다.
* POST /mcp는 `Authorization: Bearer test-token-A` 한 개와 application/json, 최대 16384바이트의 JSON-RPC 단건을 쓴다. Accept는 내부에서 application/json, text/event-stream으로 고정한다. Origin은 생략하거나 공개 origin과 일치해야 한다. query는 허용하지 않는다.
* initialize 예시 `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`. 이후 Mcp-Session-Id와 협상된 MCP-Protocol-Version을 보낸다. `{"jsonrpc":"2.0","method":"notifications/initialized"}`는 202 빈 본문, 이어 `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`를 보낸다.
* 쓰기 시험은 `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"prepare_post","arguments":{"kind":"sum","text":"2 + 3","operation_id":"trial-1"}}}` 뒤 관리자 pending으로 확인한다. DELETE /mcp는 같은 인증과 세션 헤더, 빈 본문으로 세션만 닫는다.
* 인증 실패는 401과 WWW-Authenticate의 resource_metadata, 권한 부족은 403이다. 내부 오류의 원문·쿠키·위치·기타 헤더는 내보내지 않는다. 성공 JSON, 검증된 세션 헤더, 빈 202와 DELETE 빈 성공 응답을 지원한다.

## 선택 설정으로 토큰 갱신하기

첫 줄에 `"renewal":"authoritative_latest"`를 추가한 경우에만 같은 승인 안에서 토큰을 바꿀 수 있다. 생략하면 기존 방식으로 시작하며 자식에게 초기화 명령을 보내지 않는다. `null`과 그 밖의 값은 시작 실패다. 새 모드에서는 자식 준비 후 전용 파이프로 실제 초기화를 확인하고, 자식 생존과 로컬 만료를 다시 확인한 뒤에만 포트를 연다. 이전 자식으로 자동 전환하지 않는다.

발급처가 **접근 토큰만** 인정하고 같은 grant의 최신 세대를 일관되게 반환해야 한다. `token_type_hint`만으로는 이를 확인할 수 없다. 갱신 토큰을 게이트웨이에 보내지 않는다. 발급처는 위 조회 응답에 아래 두 필드를 함께 넣는다.

```json
{"token_generation":8,"grant_generation":8}
```

두 값은 각각 접근 토큰의 세대와 해당 grant의 최신 세대다. 양의 64비트 부호 없는 정수만 허용한다. 두 값이 같고 지금까지 확인한 최신 세대 이상이어야 한다. 같은 토큰은 처음 결합한 세대만, 새 토큰은 그보다 높은 세대만 허용한다. 승인 직전 재조회에서도 같은 기준을 적용한다. 예를 들어 유효한 고정 프로필에서 7세대 토큰과 최신 8세대를 확인하면 승인을 거절하며 이후 7세대 응답도 거절한다. 관측 최댓값은 메모리에만 있으므로 재시작 후 역행 방지는 발급처에 의존한다.

새 모드의 조회 응답 `scope`에만 `offline_access`를 한 번까지 허용한다. 설정의 `required_scopes`와 공개 메타데이터는 그대로 둔다. 인증과 세대 오류는 401, 범위 불일치는 403이다.

새 토큰을 확인한 뒤 자식에서 모든 세션·ref·미승인 ticket을 지우고 같은 토큰을 다시 조회한다. 두 세대가 처음 확인한 값과 그대로 일치해야 교체한다. 이전 세션의 일반 요청과 DELETE는 404를 받는다. 세션 헤더를 빼고 initialize부터 다시 시작한 뒤 새 세션으로 notifications/initialized를 보낸다. 기존 grant, 만료, 철회 표시, 서명 기록, operation_id별 slot은 바뀌지 않는다.

자식에게 전달한 뒤 취소·시간 초과·응답 유실·검증 실패가 생기거나 초기화 이후 재조회에 실패하면 해당 게이트를 영구 폐쇄한다. 정상적인 404, 알림 202, DELETE 204, 확인된 RPC 오류와 실행 전 거절은 계속 사용할 수 있다. approve 또는 accept의 저장 여부가 불명확하면 재전송하지 않고 장부와 outbox부터 대조한다.

## 관리자

다음 명령을 각각 한 줄로 보낸다. 결과는 awl-chat의 해당 JSON 한 줄이다. 읽기 모드에서는 revoke와 shutdown만 가능하다. 실패는 {"ok":false,"error":"rejected"}다. 관리자 작업은 HTTP 요청과 직렬화된다.

```json
{"op":"pending"}
{"op":"approve","ticket":"<64 lowercase hex>"}
{"op":"outbox"}
{"op":"wrap","id":"<id>"}
{"op":"accept","packet":"<packet>"}
{"op":"revoke"}
{"op":"shutdown"}
```

pending의 전체 주체·상대·원문을 사람이 안전하게 확인한 뒤 선택한 ticket만 승인한다. approve는 같은 외부 토큰의 마지막 조회가 성공한 직후에만 자식에게 보낸다. 원격 철회와 로컬 서명은 원자적이지 않다. 승인을 거절해도 이미 시작된 서명이 취소되지는 않는다. 장애 뒤에는 저장 여부를 장부와 outbox에서 확인한다. accept는 상대가 보낸 패킷을 저장하는 별도 로컬 관리자 작업이다. revoke와 shutdown은 신규 진입을 먼저 차단한다. revoke는 외부 조회 없이 자식의 정확한 `{"ok":true,"revoked":true}` 응답을 확인한 경우에만 영구 철회 성공으로 처리한다. 실패해도 차단을 유지한다. shutdown 또는 EOF로 종료하면 영구 철회되지 않는다. 승인 명령은 HTTP로 받지 않는다.

## 주관자 확인 항목

* `src/checks.rs`는 합성 IdP와 모의 자식 HTTP 서버, 메모리 파이프로 요청 횟수와 승인 전달 여부를 검사한다. 실제 자식 시험은 별도로 진행한다.
* 실제 자식에서는 우선 정상 준비 → 승인 → outbox와 inbox 확인을 마친다. 다음 의뢰에는 새 operation_id를 쓴다. pending 직후 IdP를 비활성으로 바꾸고 approve가 거부되는지, 새 이벤트가 생기지 않았는지 확인한다. 기본 모드에서는 시험 중 다른 Bearer도 거부돼야 한다. revoke 뒤 같은 grant로 재시작하면 자식 준비 실패로 포트가 보고되지 않아야 한다.
* scope와 required_scopes를 교차한 시작은 실패해야 한다. 읽기 시험은 새 grant와 다른 resource, 그 resource에 맞는 aud와 awl.read로 진행한다. tools/list에는 inbox와 status만 있어야 한다.
* 관리자 한 줄과 내부 HTTP 응답의 상한은 각각 8 MiB다. 파이프 단절이나 승인 응답 시간초과 뒤에는 저장 여부가 불명확하다. 다시 승인하기 전에 장부와 outbox를 확인한다.
