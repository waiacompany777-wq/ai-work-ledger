use crate::{ledger, receipt, wire};
use anyhow::{Result, anyhow, bail, ensure};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

const FORMAT: &str = "ai-work-ledger-receipt";
const ATTEST_LIMIT: usize = 32;
const FORM_ERROR: &str = "[형식] 영수증 형식이 아닙니다.";
const BLOCK_ERROR: &str = "[4] 블록 확인 실패 — 블록 해시/연결/순서/포함";
const GENESIS_ERROR: &str = "[장부] 첫 블록이 설정과 맞지 않습니다.";
const SELECT_ERROR: &str = "작업 ID 또는 커밋 하나를 고르세요.";
const WORK_ID_ERROR: &str = "작업 ID 형식이 잘못됐습니다.";
const COMMIT_ERROR: &str = "커밋 형식이 잘못됐습니다.";
const MISSING_ERROR: &str = "그 작업 신고가 블록에 없습니다(대기 중이면 mine 뒤 다시).";
const AMBIGUOUS_ERROR: &str = "그 커밋의 작업 신고가 여럿입니다. --work-id 로 고르세요.";
const ATTEST_ERROR: &str = "검증은 32건까지만 영수증에 넣을 수 있습니다.";

enum Selector<'a> {
    WorkId(&'a str),
    Commit(&'a str),
}

impl<'a> Selector<'a> {
    fn new(work_id: Option<&'a str>, commit: Option<&'a str>) -> Result<Self> {
        match (work_id, commit) {
            (Some(id), None) => {
                ensure!(
                    id.len() == 64 && wire::is_hex(&Value::String(id.to_owned()), 64),
                    WORK_ID_ERROR
                );
                Ok(Self::WorkId(id))
            }
            (None, Some(value)) => {
                let valid = if value.contains('@') {
                    wire::commitment("git-sha1-v1", value)
                        || wire::commitment("git-sha256-v1", value)
                } else {
                    matches!(value.len(), 40 | 64)
                        && wire::is_hex(&Value::String(value.to_owned()), value.len())
                };
                ensure!(valid, COMMIT_ERROR);
                Ok(Self::Commit(value))
            }
            _ => bail!(SELECT_ERROR),
        }
    }

    fn matches(&self, record: &Value) -> bool {
        let body = &record["body"];
        if body["type"] != "WORK_CLAIM" {
            return false;
        }

        match self {
            Self::WorkId(id) => wire::id(record) == *id,
            Self::Commit(commit) => {
                let payload = &body["payload"];
                if !matches!(
                    payload["commitment_scheme"].as_str(),
                    Some("git-sha1-v1" | "git-sha256-v1")
                ) {
                    return false;
                }

                let Some(output) = payload["output_commit"].as_str() else {
                    return false;
                };

                output == *commit
                    || (!commit.contains('@')
                        && output
                            .rsplit_once('@')
                            .is_some_and(|(_, digest)| digest == *commit))
            }
        }
    }
}

// 전체 재생을 통과한 블록에만 사용한다.
// 블록 순서와 블록 안의 거래 순서를 그대로 유지한다.
fn records(blocks: &[Value]) -> impl Iterator<Item = (usize, &Value)> {
    blocks.iter().enumerate().flat_map(|(position, block)| {
        block["transactions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|record| record.get("body").is_some())
            .map(move |record| (position, record))
    })
}

fn sender(record: &Value) -> Result<&str> {
    record["body"]["sender"]
        .as_str()
        .ok_or_else(|| anyhow!(FORM_ERROR))
}

/// 전달받은 순서의 전체 이력을 재생한 뒤 확정 기록에서 판 1 영수증을 만든다.
///
/// 입력 이력 밖의 등재 여부나 최신 사슬 여부는 판단하지 않는다.
/// records_only인 경우에도 같은 전체 재생과 영수증 검사를 수행한다.
pub fn build(
    ledger_doc: &Value,
    blocks: &[Value],
    work_id: Option<&str>,
    commit: Option<&str>,
    records_only: bool,
) -> Result<Value> {
    let selector = Selector::new(work_id, commit)?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| anyhow!("[장부] 현재 시각을 확인할 수 없습니다."))?
        .as_secs();

    // 정렬하거나 일부 블록만 추려 재생하면 누락과 순서 오류가 가려진다.
    // 선택한 기록과 무관한 블록까지 모두 검증한 뒤 추출을 시작한다.
    ledger::replay(ledger_doc, blocks, now)
        .map_err(|_| anyhow!("[장부] 전체 블록 재생에 실패했습니다."))?;

    let genesis = blocks.first().ok_or_else(|| anyhow!(GENESIS_ERROR))?;
    let genesis_pin = ledger_doc["genesis"]
        .as_str()
        .ok_or_else(|| anyhow!(GENESIS_ERROR))?;

    ensure!(
        genesis["index"].as_u64() == Some(0) && genesis["hash"].as_str() == Some(genesis_pin),
        GENESIS_ERROR
    );

    let chain_id = ledger_doc["chain_id"]
        .as_str()
        .ok_or_else(|| anyhow!(FORM_ERROR))?;
    let settings = ledger_doc
        .get("settings")
        .filter(|value| value.is_object())
        .ok_or_else(|| anyhow!(FORM_ERROR))?;

    let mut claims = records(blocks).filter(|(_, record)| selector.matches(record));
    let (_, claim) = claims.next().ok_or_else(|| anyhow!(MISSING_ERROR))?;
    ensure!(claims.next().is_none(), AMBIGUOUS_ERROR);

    let identity = wire::id(claim);
    let mut selected = vec![claim];
    let mut addresses = BTreeSet::new();
    addresses.insert(sender(claim)?);

    for (_, record) in records(blocks) {
        let body = &record["body"];
        if body["type"] == "ATTEST"
            && body["payload"]["work_id"].as_str() == Some(identity.as_str())
        {
            // selected에는 아직 신고 한 건과 검증 기록만 들어 있다.
            ensure!(selected.len() <= ATTEST_LIMIT, ATTEST_ERROR);
            addresses.insert(sender(record)?);
            selected.push(record);
        }
    }

    for (_, record) in records(blocks) {
        let body = &record["body"];
        let address = match body["type"].as_str() {
            Some("AI_REGISTER") => body["payload"]["agent_address"]
                .as_str()
                .ok_or_else(|| anyhow!(FORM_ERROR))?,
            Some("HUMAN_REGISTER") => sender(record)?,
            _ => continue,
        };

        if addresses.contains(address) {
            ensure!(selected.len() < 66, FORM_ERROR);
            selected.push(record);
        }
    }

    // Python find_records와 같이 본문 ID로 포함 위치를 찾는다.
    // 기록만 내보낼 때도 중복된 포함 위치를 허용하지 않는다.
    let wanted: BTreeSet<String> = selected.iter().map(|record| wire::id(record)).collect();
    let mut found = BTreeSet::new();
    let mut positions = BTreeSet::new();

    for (position, record) in records(blocks) {
        let id = wire::id(record);
        if wanted.contains(&id) {
            ensure!(found.insert(id), BLOCK_ERROR);
            positions.insert(position);
        }
    }

    ensure!(found == wanted, BLOCK_ERROR);

    let mut included = Vec::new();
    if !records_only {
        for position in positions {
            let block = blocks.get(position).ok_or_else(|| anyhow!(BLOCK_ERROR))?;
            included.push(block);
        }
    }

    // 기록은 신고, 검증, 등록 순서로 묶고 각 묶음 안에서는 원래 순서를 유지한다.
    // json!이 소유한 사본을 만들어 입력 장부와 블록을 변경하지 않는다.
    let doc = json!({
        "format": FORMAT,
        "version": 1,
        "ledger": {
            "chain_id": chain_id,
            "settings": settings,
            "genesis_block": genesis,
        },
        "work_id": identity,
        "records": selected,
        "blocks": included,
    });

    // 서명용 정준 바이트와 판 1 영수증의 들여쓰기·마지막 LF 규격은 다르다.
    // 반환 전에 실제 영수증 인코더의 크기 제한까지 적용한다.
    receipt::encode(&doc)?;

    // commit은 신고 선택에만 사용한다. 선택을 결과물 검증으로 간주하지 않는다.
    let (code, lines) = receipt::verify(&doc, None, Some(genesis_pin), None);
    if code != 0 {
        bail!(
            "{}",
            lines.first().map(String::as_str).unwrap_or(FORM_ERROR)
        );
    }

    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn history() -> Result<Value> {
        wire::parse(include_bytes!("../../fixtures/history.json"))
    }

    fn fixture_parts(history: &Value) -> Result<(&Value, &[Value], &str)> {
        let meta = history
            .get("ledger")
            .ok_or_else(|| anyhow!("fixture ledger missing"))?;
        let blocks = history["blocks"]
            .as_array()
            .ok_or_else(|| anyhow!("fixture blocks missing"))?;
        let work_id = history["work_id"]
            .as_str()
            .ok_or_else(|| anyhow!("fixture work_id missing"))?;
        Ok((meta, blocks.as_slice(), work_id))
    }

    // 시험용 기준값은 내보내기 함수와 별도로 원본 거래에서 구성한다.
    // 기록 ID는 wire::id 대신 본문의 정준 바이트를 직접 해시한다.
    fn expected_receipt(
        meta: &Value,
        blocks: &[Value],
        work_id: &str,
        records_only: bool,
    ) -> Result<Value> {
        let genesis = blocks
            .first()
            .ok_or_else(|| anyhow!("fixture genesis missing"))?;
        let mut all = Vec::new();

        for block in blocks {
            let transactions = block["transactions"]
                .as_array()
                .ok_or_else(|| anyhow!("fixture transactions missing"))?;
            for transaction in transactions {
                if transaction.get("body").is_some() {
                    all.push(transaction);
                }
            }
        }

        let claim = all
            .iter()
            .copied()
            .find(|record| {
                record["body"]["type"] == "WORK_CLAIM"
                    && wire::sha(&wire::canonical(&record["body"])) == work_id
            })
            .ok_or_else(|| anyhow!("fixture claim missing"))?;

        let attests: Vec<&Value> = all
            .iter()
            .copied()
            .filter(|record| {
                record["body"]["type"] == "ATTEST"
                    && record["body"]["payload"]["work_id"] == work_id
            })
            .collect();

        let mut actors = vec![&claim["body"]["sender"]];
        actors.extend(attests.iter().map(|record| &record["body"]["sender"]));

        let mut expected_records = vec![claim];
        expected_records.extend(attests.iter().copied());

        for record in all {
            let body = &record["body"];
            let relevant = match body["type"].as_str() {
                Some("AI_REGISTER") => actors.contains(&&body["payload"]["agent_address"]),
                Some("HUMAN_REGISTER") => actors.contains(&&body["sender"]),
                _ => false,
            };
            if relevant {
                expected_records.push(record);
            }
        }

        let mut expected_blocks = Vec::new();
        if !records_only {
            for block in blocks {
                let transactions = block["transactions"]
                    .as_array()
                    .ok_or_else(|| anyhow!("fixture transactions missing"))?;
                if transactions
                    .iter()
                    .any(|record| expected_records.contains(&record))
                {
                    expected_blocks.push(block);
                }
            }
        }

        Ok(json!({
            "format": "ai-work-ledger-receipt",
            "version": 1,
            "ledger": {
                "chain_id": meta["chain_id"],
                "settings": meta["settings"],
                "genesis_block": genesis,
            },
            "work_id": work_id,
            "records": expected_records,
            "blocks": expected_blocks,
        }))
    }

    #[test]
    fn rejects_invalid_selector_before_replay() {
        let id = "a".repeat(64);
        let digest = "b".repeat(40);

        let cases = [
            (None, None, SELECT_ERROR),
            (Some(id.as_str()), Some(digest.as_str()), SELECT_ERROR),
            (Some(""), None, WORK_ID_ERROR),
            (Some("not-an-id"), None, WORK_ID_ERROR),
            (Some(digest.as_str()), None, WORK_ID_ERROR),
            (None, Some(""), COMMIT_ERROR),
            (None, Some("invalid"), COMMIT_ERROR),
            (None, Some("repo@bad"), COMMIT_ERROR),
            (None, Some("repo@@bad"), COMMIT_ERROR),
        ];

        for (work_id, commit, expected) in cases {
            let error = build(&Value::Null, &[], work_id, commit, false)
                .expect_err("invalid selector accepted");
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn commit_selection_requires_git_scheme_and_exact_digest() -> Result<()> {
        let digest = "a".repeat(40);
        let labeled = format!("repo@{digest}");
        let other = format!("other@{digest}");

        let claim = json!({
            "body": {
                "type": "WORK_CLAIM",
                "payload": {
                    "commitment_scheme": "git-sha1-v1",
                    "output_commit": labeled,
                },
            },
        });

        assert!(Selector::new(None, Some(&digest))?.matches(&claim));
        assert!(Selector::Commit(&labeled).matches(&claim));
        assert!(!Selector::Commit(&other).matches(&claim));

        let mut salted = claim.clone();
        salted["body"]["payload"]["commitment_scheme"] = json!("sha256-salted-v1");
        assert!(!Selector::Commit(&digest).matches(&salted));

        let mut wrong_type = claim.clone();
        wrong_type["body"]["type"] = json!("ATTEST");
        assert!(!Selector::Commit(&digest).matches(&wrong_type));

        let mut wrong_digest = claim.clone();
        wrong_digest["body"]["payload"]["output_commit"] = json!(format!("repo@0{digest}"));
        assert!(!Selector::Commit(&digest).matches(&wrong_digest));

        let sha256 = "b".repeat(64);
        let sha256_claim = json!({
            "body": {
                "type": "WORK_CLAIM",
                "payload": {
                    "commitment_scheme": "git-sha256-v1",
                    "output_commit": format!("repo@{sha256}"),
                },
            },
        });
        assert!(Selector::new(None, Some(&sha256))?.matches(&sha256_claim));

        Ok(())
    }

    #[test]
    fn fixture_records_only_matches_expected_bytes() -> Result<()> {
        let fixture = history()?;
        let original = fixture.clone();
        let (meta, blocks, id) = fixture_parts(&fixture)?;
        let expected = expected_receipt(meta, blocks, id, true)?;
        let actual = build(meta, blocks, Some(id), None, true)?;

        assert_eq!(actual, expected);
        assert_eq!(actual["blocks"], json!([]));

        let mut expected_bytes = serde_json::to_vec_pretty(&expected)?;
        expected_bytes.push(b'\n');
        assert_eq!(receipt::encode(&actual)?, expected_bytes);

        let pin = meta["genesis"]
            .as_str()
            .ok_or_else(|| anyhow!("fixture genesis pin missing"))?;
        assert_eq!(receipt::verify(&actual, None, Some(pin), None).0, 0);
        assert_eq!(fixture, original);

        Ok(())
    }

    #[test]
    fn fixture_full_receipt_matches_bytes_or_rejects_private_companions() -> Result<()> {
        let fixture = history()?;
        let (meta, blocks, id) = fixture_parts(&fixture)?;
        let expected = expected_receipt(meta, blocks, id, false)?;
        let selected = expected["records"]
            .as_array()
            .ok_or_else(|| anyhow!("expected records missing"))?;
        let included = expected["blocks"]
            .as_array()
            .ok_or_else(|| anyhow!("expected blocks missing"))?;

        let mut private_companion = false;
        for block in included {
            let transactions = block["transactions"]
                .as_array()
                .ok_or_else(|| anyhow!("fixture transactions missing"))?;
            for transaction in transactions {
                if matches!(
                    transaction["body"]["type"].as_str(),
                    Some("HUMAN_REGISTER" | "AI_REVOKE")
                ) && !selected.contains(transaction)
                {
                    private_companion = true;
                }
            }
        }

        let result = build(meta, blocks, Some(id), None, false);
        if private_companion {
            let error = result.expect_err("unrelated private record exported");
            assert_eq!(
                error.to_string(),
                "같은 블록에 영수증에 넣지 않는 기록(사람 등록·폐기)이 있어 블록째 넣을 수 없습니다. --records-only 로 만드세요."
            );
        } else {
            let actual = result?;
            let mut expected_bytes = serde_json::to_vec_pretty(&expected)?;
            expected_bytes.push(b'\n');

            assert_eq!(actual, expected);
            assert_eq!(receipt::encode(&actual)?, expected_bytes);
            assert!(!included.is_empty());
        }

        Ok(())
    }

    #[test]
    fn fixture_rejects_unknown_work_id() -> Result<()> {
        let fixture = history()?;
        let (meta, blocks, _) = fixture_parts(&fixture)?;
        let present: BTreeSet<String> = records(blocks)
            .filter(|(_, record)| record["body"]["type"] == "WORK_CLAIM")
            .map(|(_, record)| wire::id(record))
            .collect();

        let missing = (0..=present.len())
            .map(|number| format!("{number:064x}"))
            .find(|candidate| !present.contains(candidate))
            .ok_or_else(|| anyhow!("missing ID candidate unavailable"))?;

        for records_only in [false, true] {
            let error = build(meta, blocks, Some(&missing), None, records_only)
                .expect_err("unknown work ID accepted");
            assert_eq!(error.to_string(), MISSING_ERROR);
        }

        Ok(())
    }

    #[test]
    fn fixture_commit_selection_obeys_ambiguity() -> Result<()> {
        let fixture = history()?;
        let (meta, blocks, _) = fixture_parts(&fixture)?;

        for (_, claim) in records(blocks) {
            let body = &claim["body"];
            let payload = &body["payload"];
            if body["type"] != "WORK_CLAIM"
                || !matches!(
                    payload["commitment_scheme"].as_str(),
                    Some("git-sha1-v1" | "git-sha256-v1")
                )
            {
                continue;
            }

            let labeled = payload["output_commit"]
                .as_str()
                .ok_or_else(|| anyhow!("fixture commit missing"))?;
            let (_, digest) = labeled
                .split_once('@')
                .ok_or_else(|| anyhow!("fixture commit label missing"))?;

            for query in [labeled, digest] {
                let count = records(blocks)
                    .filter(|(_, record)| {
                        let candidate = &record["body"];
                        let p = &candidate["payload"];
                        candidate["type"] == "WORK_CLAIM"
                            && matches!(
                                p["commitment_scheme"].as_str(),
                                Some("git-sha1-v1" | "git-sha256-v1")
                            )
                            && p["output_commit"].as_str().is_some_and(|value| {
                                value == query
                                    || (!query.contains('@')
                                        && value.ends_with(&format!("@{query}")))
                            })
                    })
                    .count();

                let result = build(meta, blocks, None, Some(query), true);
                if count > 1 {
                    assert_eq!(
                        result.expect_err("ambiguous commit accepted").to_string(),
                        AMBIGUOUS_ERROR
                    );
                } else {
                    let identity = wire::id(claim);
                    let by_id = build(meta, blocks, Some(&identity), None, true)?;
                    assert_eq!(receipt::encode(&result?)?, receipt::encode(&by_id)?);
                }
            }
        }

        Ok(())
    }

    #[test]
    fn fixture_requires_complete_ordered_replay_in_both_modes() -> Result<()> {
        let fixture = history()?;
        let (meta, blocks, id) = fixture_parts(&fixture)?;
        ensure!(blocks.len() >= 3, "fixture requires at least three blocks");

        let mut reordered = blocks.to_vec();
        reordered.swap(1, 2);

        let mut gap = blocks.to_vec();
        gap.remove(1);

        let mut duplicate = blocks.to_vec();
        duplicate.insert(1, blocks[1].clone());

        let mut corrupted = blocks.to_vec();
        let last = corrupted
            .last_mut()
            .ok_or_else(|| anyhow!("fixture tip missing"))?;
        let hash = last
            .get_mut("hash")
            .ok_or_else(|| anyhow!("fixture tip hash missing"))?;
        *hash = Value::Null;

        let mut wrong_meta = meta.clone();
        let pin = wrong_meta
            .get_mut("genesis")
            .ok_or_else(|| anyhow!("fixture genesis pin missing"))?;
        *pin = Value::Null;

        for records_only in [false, true] {
            for invalid in [
                reordered.as_slice(),
                gap.as_slice(),
                duplicate.as_slice(),
                corrupted.as_slice(),
                &blocks[1..],
                &[],
            ] {
                let error = build(meta, invalid, Some(id), None, records_only)
                    .expect_err("invalid history accepted");
                assert_eq!(error.to_string(), "[장부] 전체 블록 재생에 실패했습니다.");
            }

            assert!(build(&wrong_meta, blocks, Some(id), None, records_only).is_err());
        }

        Ok(())
    }
}
