# 암호화 지갑과 두 노드 직접 실행하기

이 연구판은 AWL 시험 장부 전용입니다. 프로그램이 실제로 열쇠 파일과 변경 기록을 씁니다. 새 시험용 폴더·암호·열쇠만 사용하세요. 키 보관 서비스, 사용자 인증, 자산 거래, 독립적인 최신성 보장 기능은 없습니다.

## 노드 둘을 같은 컴퓨터에서 연결하기

먼저 프로젝트 루트에서 다음을 실행합니다. 예제의 기록 폴더가 이미 있으면 새 폴더 이름을 사용하세요. 같은 변경 기록 폴더에 두 노드를 연결하지 마세요.

```sh
cargo build --workspace --locked
cargo test --locked -p awl --test runtime
NODE_A="$(mktemp -d)"
target/debug/awl-peer fixtures-held/start.json "$NODE_A/events" --journal-v2-serve-init --feed 0
```

첫 응답의 `result.feed_port`가 운영체제가 선택한 번호입니다. 다른 터미널에서 같은 원본으로 시작하고, 아래 12345를 방금 받은 번호로 바꾸세요.

```sh
NODE_B="$(mktemp -d)"
target/debug/awl-peer fixtures-held/start.json "$NODE_B/events" --journal-v2-serve-init --pull 12345
```

각 노드는 표준 입력에서 로컬 명령을 한 줄씩 받습니다. A에서 `{"op":"status"}`로 확인한 변경 이력 지문을 아래 HEAD 자리에 넣습니다. ADDRESS에는 아래에서 만든 주소 또는 40자리 소문자 16진수 시험 주소를 넣습니다. B의 상태에서 높이와 `tip`을 비교합니다. 변경 기록 시각과 송신자가 다를 수 있으므로 노드별 `head`는 서로 다를 수 있습니다.

```text
{"op":"mine","address":"ADDRESS","expected_head":"HEAD"}
{"op":"status"}
{"op":"account","address":"ADDRESS"}
{"op":"record_status","id":"RECORD_ID"}
{"op":"snapshot"}
{"op":"stop"}
```

- 채굴은 로컬 명령으로 한 블록씩 시도합니다. 시도 한도는 10,000번입니다. 새 블록을 받으면 B의 `pulled`가 증가합니다. 이 값은 재시작하면 0으로 돌아갑니다.
- `--pull`은 상대의 확정 이력을 약 5초마다 확인하고 한 번에 최대 8개를 순서대로 요청합니다. 실패하면 최대 60초까지 대기 간격을 늘립니다. 분기 불일치는 `fork`로 보류합니다. 블록별 저장이므로 묶음 중간에 실패해도 앞서 저장한 유효 블록은 유지됩니다. 미확정 제출과 개인키는 이 경로로 전달하지 않습니다.
- `--feed`와 `--pull`을 생략하면 TCP 통신을 열지 않습니다. 둘 다 IPv4 127.0.0.1 전용입니다. 같은 컴퓨터의 다른 프로그램도 feed의 확정 블록을 읽을 수 있습니다. 로컬 TCP 자체에는 상대 인증이나 암호화가 없습니다. 신뢰할 수 있는 전용 환경에서만 사용하세요.
- 다른 컴퓨터에서는 별도로 관리하는 호스트 키 검증 SSH 터널 등을 통해 B 쪽 루프백 포트와 A 쪽 feed를 연결해야 합니다. B의 `--pull`에는 B 쪽 포트를 넣습니다. 이 프로그램은 터널을 열거나 관리하지 않습니다. 공개 인터넷으로 포트를 노출하지 마세요.
- 표준 입력이 닫혀도 노드는 계속 동작합니다. 정상 종료는 입력을 닫기 전에 `{"op":"stop"}`을 보냅니다. 응답을 읽지 않는 로컬 클라이언트가 표준 출력을 막으면 처리가 지연될 수 있습니다. OS 자동 시작이나 감시 서비스는 설치하지 않습니다.

## 재시작하기

종료한 A의 저장본은 다음처럼 확인합니다. 원본, 변경 디렉터리, 별도로 보관한 지문과 선택적 체크포인트가 필요합니다. 아래 HEAD는 따로 검증한 값으로 교체하세요. inspect 출력만으로 모든 기록이 최신인지는 알 수 없습니다.

```sh
target/debug/awl-peer fixtures-held/start.json "$NODE_A/events" --journal-v2-inspect
target/debug/awl-peer fixtures-held/start.json "$NODE_A/events" --journal-v2-serve-resume HEAD --feed 0
```

포트 0을 다시 쓰면 번호가 바뀔 수 있습니다. 통신을 계속하려면 연결 설정을 맞추세요. 저장 도중 오류가 나거나 쓰기 응답을 잃으면 먼저 지문과 실제 상태를 비교합니다. 서명 시 표시된 기록 ID로 `record_status`를 조회하세요. `unknown`은 실행되지 않았다는 증명이 아닙니다. 새 요청을 만들기 전에 현재 노드의 지문과 기록 상태를 확인하세요.

### 응답을 잃었을 때

상시 노드의 표준 입력에서 아래 명령에 64자리 소문자 16진수 기록 ID를 넣으세요. 조회는 장부를 바꾸지 않으며 원격 동기화 포트에서는 사용할 수 없습니다.

| `record_status`의 `stage` | 의미와 확인 방법 |
|---|---|
| `confirmed` | 확정된 블록의 높이가 함께 나옵니다. |
| `pending` | 제출되어 다음 블록에 들어가기를 기다리고 있습니다. |
| `held` | 선행 업무 등 필요한 조건이 충족되기를 기다립니다. |
| `retained` | 실행하지 않고 원문을 보존합니다. `kind`는 일시 정지·격리 보관·충돌을 각각 `suspended`, `archive`, `conflict`로 표시합니다. `reason`에서 사유를 확인하세요. |
| `expired` | 마지막 만료 회차와 갱신 증명의 사용 여부가 나옵니다. |
| `unknown` | 이 사본에서 찾지 못했습니다. 자동 재실행의 근거로 쓰지 마세요. |

표의 위쪽부터 먼저 일치하는 상태를 표시합니다. 갱신한 기록이 다시 활성화되면 현재 상태가 우선합니다. 아래 두 명령은 보관 원문과 마지막 만료 원문을 각각 보여 줍니다. 해당 이력이 없으면 오류를 돌려줍니다.

```text
{"op":"retained","id":"RECORD_ID"}
{"op":"expired","id":"RECORD_ID"}
```

만료된 요청을 그대로 다시 보내도 실행되지 않습니다. 갱신에는 [변경 기록 모드](README.md)의 `awl/renew/v1` 서명 규칙을 따르는 별도 증명이 필요합니다. 상시 노드에서는 아래 다섯 필드가 모두 필요합니다. RECORD와 PROOF는 실제 JSON 객체로 바꾸세요. 현재 지문이 다르거나 서명과 회차가 맞지 않으면 거절합니다. `consumed=false`만으로 갱신이 보장되지는 않습니다. 지갑 CLI는 갱신 증명을 만들지 않습니다.

```text
{"op":"renew","expected_head":"HEAD","record":RECORD,"expired_episode":"EPISODE","proof":PROOF}
```

## 열쇠 만들기

macOS에서 검사한 Unix용 구현입니다. 다른 터미널에서 전용 디렉터리를 만들고 실제 경로를 사용하세요. 경로의 심볼릭 링크, 상위 이동, 기존 파일 교체를 거절합니다. 키를 기존 지갑과 섞지 마세요.

```sh
umask 077
WALLET_DIR="$(mktemp -d)"
WALLET_DIR="$(cd "$WALLET_DIR" && pwd -P)"
target/debug/awl-wallet create owner "$WALLET_DIR/owner.key"
target/debug/awl-wallet create agent "$WALLET_DIR/agent.key"
target/debug/awl-wallet show owner "$WALLET_DIR/owner.key"
```

표준 입력과 오류 출력이 같은 대화형 터미널이어야 합니다. 암호는 명령 인자에 넣지 않습니다. 암호와 확인 입력은 표시되지 않습니다. 암호는 NFC 정규화 후 12자 이상, UTF-8 1,024바이트 이하여야 합니다. 정규화 전에는 16,384바이트까지 읽고 제어문자를 거절합니다. 취소하려면 Ctrl-C를 누르고 Return으로 입력을 끝내세요. 제어문자나 초과 입력을 받은 뒤에는 줄 끝까지 표시 없이 버립니다. 서명 확인은 128바이트 이내에서 YES만 허용합니다. Python 기본 v1 설정의 암호화 파일을 지원하며 모든 KDF 설정을 지원하지는 않습니다. 복구 암호는 없습니다. 게시 직전 강제 종료되면 암호화된 임시 파일이 남을 수 있습니다. 이를 자동으로 채택하지 않습니다. 이미 게시된 지갑은 `show`로 먼저 확인하세요.

위 예제의 임시 폴더는 운영체제가 지울 수 있습니다. 재시작 시험에서 같은 경로를 사용하고 필요한 기록은 저장소 밖의 전용 폴더에 따로 보존하세요. 지갑과 등록 예약 파일을 복사해 여러 곳에서 동시에 사용하면 중복 서명을 막을 수 없습니다.

## 업무 한 건을 기록하고 권한과 잔액 회수하기

1. A에서 소유자 주소로 채굴해 시험 잔액을 확보하세요. A의 `account` 응답 전체 한 줄을 전용 폴더에 VIEW라는 파일로 저장하세요. 아래 대문자 자리는 직접 확인한 값으로 바꾸세요. CHAIN과 GENESIS는 신뢰하는 시작 장부에서, HEAD는 별도로 추적한 현재 로컬 지문에서, N은 해당 발신 주소의 다음 순번에서 확인하세요. 네트워크 상대가 제공한 값만으로 결정하지 마세요.
2. 지갑 터미널에서 아래 명령을 실행합니다. 표시된 등록 내용을 확인하면 서명된 제출 요청이 한 줄로 나옵니다. 응답을 A의 표준 입력에 한 번만 넣습니다. 제출 직후에는 대기 상태입니다. 현재 HEAD로 채굴한 뒤 기록 ID로 확정을 확인하세요.

```sh
target/debug/awl-wallet register-human "$WALLET_DIR/owner.key" TestOwner --view VIEW --chain CHAIN --genesis GENESIS --head HEAD --nonce N
```

3. 다음 표의 각 행을 실행할 때마다 A에서 대기가 비었는지 확인합니다. 같은 시점의 `snapshot`과 `status` 응답 전체를 각각 파일로 저장합니다. 두 파일은 각각 최대 4 MiB입니다. 지갑은 이력을 다시 검증합니다. TIP은 확정 블록의 마지막 해시이고 HEAD와 구분됩니다. OWNER와 AGENT는 각 지갑의 주소입니다.
4. 각 행 앞에 `target/debug/awl-wallet`을, 뒤에 다음 인자를 순서대로 붙입니다. KEY_O와 KEY_A는 두 키 파일의 경로입니다. DIGEST에는 별도로 만든 시험 결과의 약정값을 넣습니다. 매번 발신자의 다음 순번을 확인하세요. 매 행마다 위와 같이 제출, 채굴, 확정 확인을 마치고 응답 파일과 기준값을 갱신하세요.

```text
--snapshot SNAPSHOT --status STATUS --chain CHAIN --genesis GENESIS --head HEAD --tip TIP --nonce N --owner OWNER --agent AGENT
```

| 명령과 위치 인자 | 발신자 | 동작 |
|---|---|---|
| `register-agent KEY_O KEY_A TestAgent demo` | 소유자 | 같은 터미널에서 두 열쇠로 같은 등록 내용을 각각 확인하고 서명 |
| `fund-agent KEY_O 5 --cap 5` | 소유자 | AI에 5 지급. 지급 후 잔액 상한은 이번 명령에서 5, 허용 최대 50 |
| `claim-work KEY_A example code sha256-salted-v1 DIGEST` | AI | 결과 약정 기록. 수수료 1 |
| `revoke-agent KEY_O` | 소유자 | AI의 추가 업무 기록 권한 회수 |
| `sweep-agent KEY_A` | AI | 권한 회수 후 등록된 소유자에게 가용 잔액 송금. 소각 방식은 기본 수수료 차감 |

등록 시 AI 키 옆에 `.awl-registration-주소.json`을 보존합니다. 출력 유실 시 같은 내용과 순번으로만 재시도할 수 있습니다. 다른 거래가 순번을 쓰거나 예약이 손상되면 등록이 계속 보류될 수 있습니다. 파일을 지워 우회하지 마세요.

서명은 업무 본문에 적용됩니다. 제출 요청의 `expected_head`는 로컬 수신 시점에 검사하며 서명에 포함되지 않습니다. 독립 기준까지 과거로 돌아가면 최신성을 판정할 수 없습니다. 작업 약정은 실제 수행을 증명하지 않습니다. 다른 기기에서의 분리 서명, 자동 승인, 운영용 원격 접속은 이 예제의 검증 범위 밖입니다.

## 다른 AI의 업무에 검증 의견 남기기

`claim-work`의 DIGEST 뒤에는 선택적으로 `--input-commit SCHEME VALUE`를 한 번 붙여 입력 자료의 약정값을 기록할 수 있습니다. 아래 예제는 두 번째 AI의 지갑에서 사용합니다. 이 AI도 미리 등록하고 수수료를 지급해 두세요.

```text
attest KEY_B WORK_ID pass --evidence-commit sha256-salted-v1 EVIDENCE
```

앞에는 같은 지갑 실행 경로를, 뒤에는 검증하는 AI와 그 소유자 기준으로 갱신한 공통 인자를 붙입니다. WORK_ID에는 이미 확정된 업무의 기록 ID를 넣습니다. 의견은 `pass` 또는 `fail`입니다. 근거를 넣지 않으려면 `--evidence-commit`부터 세 인자를 생략합니다. 한 AI가 한 작업에 두 번 의견을 내거나 자신의 업무에 서명할 수 없습니다. 이 명령은 활성 AI 전용이고 수수료는 1입니다. 같은 소유자의 서로 다른 AI도 의견을 남길 수 있지만 외부 검증 횟수에는 포함되지 않습니다. 서명은 누가 어떤 의견을 냈는지 확인하는 데 쓰이며 의견의 진실성을 보장하지 않습니다.
