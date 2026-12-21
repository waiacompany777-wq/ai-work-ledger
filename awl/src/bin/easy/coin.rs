use anyhow::{Context, Result, ensure};
use awl::{ledger, wire};
use serde_json::{Value, json};
use std::fs::{self, Metadata, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_BYTES: u64 = 4 * 1024 * 1024;

#[cfg(target_os = "macos")]
const READ_FLAGS: i32 = 0x100 | 4; // O_NOFOLLOW | O_NONBLOCK
#[cfg(target_os = "linux")]
const READ_FLAGS: i32 = 0x20000 | 0x800;

fn lower_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn unchanged(a: &Metadata, b: &Metadata) -> bool {
    a.is_file()
        && b.is_file()
        && a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

fn read_history(path: &Path) -> Result<Value> {
    ensure!(
        path.is_absolute() && !path.components().any(|c| c == Component::ParentDir),
        "상위 경로가 없는 절대경로만 사용할 수 있습니다."
    );

    let initial = fs::symlink_metadata(path).context("원장 파일을 확인할 수 없습니다.")?;
    ensure!(
        initial.is_file() && initial.len() <= MAX_BYTES,
        "4 MiB 이하의 일반 파일만 읽을 수 있습니다."
    );

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(READ_FLAGS)
        .open(path)
        .context("원장 파일을 열 수 없습니다.")?;
    let before = file.metadata()?;
    ensure!(unchanged(&initial, &before), "원장 파일이 변경되었습니다.");

    let mut bytes = Vec::with_capacity(before.len() as usize);
    (&file).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;

    let after = file.metadata()?;
    let current = fs::symlink_metadata(path)?;
    ensure!(
        bytes.len() as u64 == before.len()
            && unchanged(&before, &after)
            && unchanged(&after, &current),
        "읽는 동안 원장 파일이 변경되었습니다."
    );

    let text = std::str::from_utf8(&bytes).context("원장 파일이 UTF-8이 아닙니다.")?;
    let doc = wire::parse(text.as_ref()).unwrap_or(Value::Null);
    ensure!(doc.is_object(), "원장 JSON 형식이 잘못되었습니다.");
    Ok(doc)
}

pub fn snapshot(req: &Value) -> Result<Value> {
    let request = req.as_object().context("잘못된 요청입니다.")?;
    ensure!(
        request.len() == 3 && req["op"].as_str() == Some("coin"),
        "잘못된 원장 조회 요청입니다."
    );
    let path = req["path"].as_str().context("원장 경로가 필요합니다.")?;
    let address = req["address"].as_str().context("주소가 필요합니다.")?;
    ensure!(
        lower_hex(address, 40),
        "주소는 소문자 16진수 40자리여야 합니다."
    );

    let mut history = read_history(Path::new(path))?;
    let doc = history.as_object_mut().context("잘못된 원장입니다.")?;
    if let Some(id) = doc.remove("work_id") {
        ensure!(
            id.as_str().is_some_and(|s| lower_hex(s, 64)),
            "잘못된 작업 ID입니다."
        );
    }
    let meta = doc.remove("ledger").context("원장 설정이 없습니다.")?;
    let Some(Value::Array(blocks)) = doc.remove("blocks") else {
        anyhow::bail!("블록 목록이 없습니다.");
    };
    ensure!(
        doc.is_empty() && !blocks.is_empty(),
        "잘못된 원장 구조입니다."
    );

    let fields = meta.as_object().context("잘못된 원장 설정입니다.")?;
    ensure!(
        fields.len() == 3 && fields.contains_key("genesis"),
        "잘못된 원장 설정입니다."
    );
    let chain = meta["chain_id"].as_str().context("체인 ID가 없습니다.")?;
    let settings = fields.get("settings").context("체인 설정이 없습니다.")?;
    ensure!(wire::settings(chain, settings), "잘못된 체인 설정입니다.");

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let state = ledger::replay(&meta, &blocks, now)
        .map_err(|_| anyhow::anyhow!("원장 검증에 실패했습니다."))?;

    let height = u64::try_from(blocks.len() - 1)?;
    let genesis = wire::block_hash(&blocks[0]);
    let tip = wire::block_hash(&blocks[blocks.len() - 1]);
    ensure!(
        state["height"].as_u64() == Some(height) && state["tip"].as_str() == Some(tip.as_str()),
        "검증 결과와 블록 목록이 일치하지 않습니다."
    );

    let balances = state["balances"]
        .as_object()
        .context("잔액 정보가 없습니다.")?;
    let balance = match balances.get(address) {
        Some(value) => value.as_u64().context("잘못된 잔액입니다.")?,
        None => 0,
    };

    let mut rewards = 0u64;
    for block in blocks.iter().skip(1) {
        let coinbase = block["transactions"]
            .get(0)
            .context("채굴 보상 기록이 없습니다.")?;
        ensure!(
            coinbase["sender"].as_str() == Some("COINBASE"),
            "잘못된 채굴 보상 기록입니다."
        );
        let recipient = coinbase["recipient"]
            .as_str()
            .context("보상 주소가 없습니다.")?;
        let amount = coinbase["amount"]
            .as_u64()
            .context("잘못된 보상 금액입니다.")?;
        if recipient == address {
            rewards = rewards
                .checked_add(amount)
                .context("누적 보상 범위를 초과했습니다.")?;
        }
    }

    Ok(json!({
        "address": address,
        "height": height.to_string(),
        "tip": tip,
        "balance": balance.to_string(),
        "rewards": rewards.to_string(),
        "genesis": genesis
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "awl-coin-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn request(&self) -> Value {
            json!({
                "op": "coin",
                "path": self.0.join("history.json"),
                "address": "0123456789abcdef0123456789abcdef01234567"
            })
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn missing_file_is_not_created() {
        let fixture = Fixture::new();
        assert!(snapshot(&fixture.request()).is_err());
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 0);
    }

    #[test]
    fn rejects_symlink() {
        let fixture = Fixture::new();
        let target = fixture.0.join("target.json");
        let link = fixture.0.join("history.json");
        fs::write(&target, b"{}").unwrap();
        symlink(&target, &link).unwrap();
        assert!(read_history(&target).is_ok());
        assert!(read_history(&link).is_err());
        assert!(snapshot(&fixture.request()).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"{}");
    }

    #[test]
    fn rejects_oversized_file() {
        let fixture = Fixture::new();
        let path = fixture.0.join("history.json");
        let mut bytes = vec![b' '; MAX_BYTES as usize];
        bytes[..2].copy_from_slice(b"{}");
        fs::write(&path, &bytes).unwrap();
        assert!(read_history(&path).is_ok());
        bytes.push(b' ');
        fs::write(&path, &bytes).unwrap();
        assert!(read_history(&path).is_err());
        assert!(snapshot(&fixture.request()).is_err());
    }

    #[test]
    fn rejects_duplicate_keys() {
        let fixture = Fixture::new();
        let path = fixture.0.join("history.json");
        for text in [
            r#"{"ledger":{},"ledger":{},"blocks":[]}"#,
            r#"{"ledger":{"genesis":1,"genesis":2},"blocks":[]}"#,
        ] {
            fs::write(&path, text).unwrap();
            assert!(read_history(&path).is_err());
        }
    }

    #[test]
    fn does_not_modify_file_or_create_sidecars() {
        let fixture = Fixture::new();
        let path = fixture.0.join("history.json");
        let original = br#"{"ledger":{},"blocks":[]}"#;
        fs::write(&path, original).unwrap();
        let before = fs::metadata(&path).unwrap();

        assert!(read_history(&path).is_ok());
        assert!(snapshot(&fixture.request()).is_err());

        assert!(unchanged(&before, &fs::metadata(&path).unwrap()));
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
    }
    #[test]
    fn real_history_balance_and_tampered_amount() {
        let fixture = Fixture::new();
        let path = fixture.0.join("history.json");
        let original = include_bytes!("../../../../fixtures/history.json");
        let mut history: Value = serde_json::from_slice(original).unwrap();
        let address = history["blocks"][1]["transactions"][0]["recipient"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut request = fixture.request();
        request["address"] = json!(address);

        let amount = |value: &Value| -> u64 {
            value
                .as_u64()
                .unwrap_or_else(|| value.as_str().unwrap().parse::<u64>().unwrap())
        };
        let coinbase_sum: u64 = history["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .skip(1)
            .map(|block| &block["transactions"][0])
            .filter(|tx| tx["recipient"].as_str() == Some(address.as_str()))
            .map(|tx| amount(&tx["amount"]))
            .sum();
        assert_eq!(coinbase_sum, 4483);

        fs::write(&path, original).unwrap();
        let confirmed = snapshot(&request).unwrap();
        assert_eq!(confirmed["rewards"], coinbase_sum.to_string());
        assert_eq!(confirmed["height"], "8");
        assert_eq!(confirmed["balance"], "4272");

        let field = &mut history["blocks"][1]["transactions"][0]["amount"];
        let changed = amount(field).checked_add(1).unwrap();
        *field = if field.is_string() {
            json!(changed.to_string())
        } else {
            json!(changed)
        };
        fs::write(&path, serde_json::to_vec(&history).unwrap()).unwrap();
        assert!(read_history(&path).is_ok());
        assert!(snapshot(&request).is_err());

        fs::write(&path, original).unwrap();
        assert_eq!(snapshot(&request).unwrap(), confirmed);
    }
}
