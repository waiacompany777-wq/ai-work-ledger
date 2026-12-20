use crate::wire;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;

const FORMAT: &str = "ai-work-ledger-receipt";
const BYTE_LIMIT: usize = 4_000_000;
const ATTEST_LIMIT: usize = 32;
const RECORD_LIMIT: usize = 66;
const MAX_DEPTH: usize = 128;
const CHUNK_SIZE: usize = 65_536;

const DOC_KEYS: &[&str] = &[
    "format", "version", "ledger", "work_id", "records", "blocks",
];

const LEDGER_KEYS: &[&str] = &["chain_id", "settings", "genesis_block"];

const SETTINGS_KEYS: &[&str] = &[
    "fee_mode",
    "base_fee",
    "max_tx_per_block",
    "difficulty",
    "tail_reward",
    "target_seconds",
    "adjust_interval",
    "max_adjust_factor",
    "rules_version",
    "rule_changes",
];

const FORM_ERROR: &str = "[형식] 영수증 형식이 아닙니다.";
const ROLE_ERROR: &str = "[1] 영수증이 불완전하거나 관계없는 기록이 있습니다.";
const BLOCK_ERROR: &str = "[4] 블록 확인 실패 — 블록 해시/연결/순서/포함";
const COMPANION_ERROR: &str = "같은 블록에 영수증에 넣지 않는 기록(사람 등록·폐기)이 있어 블록째 넣을 수 없습니다. --records-only 로 만드세요.";
const SIZE_ERROR: &str = "영수증은 4,000,000바이트 이하여야 합니다. --records-only 로 만드세요.";
const SETTINGS_ERROR: &str = "[장부] 설정이 잘못됐습니다.";
const GENESIS_ERROR: &str = "[장부] 첫 블록이 설정과 맞지 않습니다.";
const VERSION_ERROR: &str = "[1] 기록 판 번호는 정수 2여야 합니다.";
const RECORD_ERROR: &str = "[1] 기록 형식 또는 장부 신원(genesis)이 다릅니다.";
const FILE_ERROR: &str = "[형식] 파일을 읽을 수 없습니다.";
const COMMIT_USAGE: &str = "[사용법] 신고 방식에 맞는 커밋 번호를 주세요.";
const GIT_USAGE: &str = "[사용법] git 커밋 신고는 --commit 으로 확인합니다.";
const PAIR_USAGE: &str = "[사용법] 결과물과 소금 파일을 짝으로 주거나 커밋을 주세요.";
const SALT_USAGE: &str = "[사용법] 소금 첫 줄은 16바이트 이상 16진수여야 합니다.";
const RESULT_MISMATCH: &str = "[2] 결과물이 다릅니다.";
const RESULT_SKIPPED: &str = "[2] 결과물 지문 — 입력 없음, 확인 안 함";

const LIMITATIONS: &[&str] = &[
    " - 이 기록들이 실제로 그 장부에 들어갔는지 · 지금 가장 긴 사슬에 있는지",
    " - 첨부한 등록이 장부가 받아 준 등록인지",
    " - 빠진 검증은 알 수 없음 — 보낸 사람이 검증 기록을 뺄 수 있습니다.",
    " - 신고 주인이 실제로 다른 사람인지 · 이름이 그 사람·그 AI 인지(이름은 자기 신고라 같은 이름을 누구나 등록할 수 있습니다 — 따로 받은 주소와 비교하세요) · 결과물이 좋은지",
];

#[derive(Debug, PartialEq, Eq)]
enum Failure {
    Invalid(&'static str),
    Signature(usize),
    Usage(&'static str),
}

type Checked<T> = Result<T, Failure>;

impl Failure {
    fn output(self) -> (i32, Vec<String>) {
        match self {
            Self::Invalid(message) => (1, vec![message.to_owned()]),
            Self::Signature(number) => (1, vec![format!("[1] 서명 실패 — 기록 {number}번째")]),
            Self::Usage(message) => (2, vec![message.to_owned()]),
        }
    }
}

fn output(result: Checked<Vec<String>>) -> (i32, Vec<String>) {
    match result {
        Ok(lines) => (0, lines),
        Err(error) => error.output(),
    }
}

fn exact_keys(value: &Value, keys: &[&str]) -> bool {
    value.as_object().is_some_and(|object| {
        object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
    })
}

// verify() also accepts Values constructed directly by a caller, outside wire::parse.
fn bounded_depth(value: &Value, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match value {
        Value::Array(items) => items.iter().all(|item| bounded_depth(item, depth + 1)),
        Value::Object(items) => items.values().all(|item| bounded_depth(item, depth + 1)),
        _ => true,
    }
}

struct ReceiptWriter {
    bytes: Vec<u8>,
}

impl Write for ReceiptWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let length = self
            .bytes
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| io::Error::other(SIZE_ERROR))?;
        if length > BYTE_LIMIT {
            return Err(io::Error::other(SIZE_ERROR));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encoded(doc: &Value) -> Checked<Vec<u8>> {
    if !bounded_depth(doc, 0) {
        return Err(Failure::Invalid(FORM_ERROR));
    }

    // serde_json's default object map sorts UTF-8 keys. PrettyFormatter uses
    // two spaces, LF, and unescaped non-ASCII text, as in Python receipt v1.
    let mut writer = ReceiptWriter { bytes: Vec::new() };
    serde_json::to_writer_pretty(&mut writer, doc).map_err(|error| {
        Failure::Invalid(if error.is_io() {
            SIZE_ERROR
        } else {
            FORM_ERROR
        })
    })?;
    writer
        .write_all(b"\n")
        .map_err(|_| Failure::Invalid(SIZE_ERROR))?;
    Ok(writer.bytes)
}

pub fn encode(doc: &Value) -> anyhow::Result<Vec<u8>> {
    encoded(doc).map_err(|error| match error {
        Failure::Invalid(message) => anyhow::Error::msg(message),
        _ => anyhow::Error::msg(FORM_ERROR),
    })
}

fn display_str(value: &str) -> String {
    crate::display::sanitize_text(&Value::String(value.to_owned()), 32)
}
fn display_text(value: &Value) -> String {
    crate::display::sanitize_text(value, 32)
}

struct Participant<'a> {
    record: &'a Value,
    registration: &'a Value,
    address: &'a str,
    owner: &'a str,
}

struct Roles<'a> {
    agent: Participant<'a>,
    reviewers: Vec<Participant<'a>>,
}

fn participant<'a>(
    record: &'a Value,
    registrations: &mut BTreeMap<&'a str, &'a Value>,
) -> Checked<Participant<'a>> {
    let address = record["body"]["sender"]
        .as_str()
        .ok_or(Failure::Invalid(ROLE_ERROR))?;
    let registration = registrations
        .remove(address)
        .ok_or(Failure::Invalid(ROLE_ERROR))?;
    let owner = registration["body"]["sender"]
        .as_str()
        .ok_or(Failure::Invalid(ROLE_ERROR))?;

    Ok(Participant {
        record,
        registration,
        address,
        owner,
    })
}

fn roles<'a>(records: &'a [Value], work_id: &str) -> Checked<Roles<'a>> {
    let mut claim = None;
    let mut attests = Vec::new();
    let mut registrations = BTreeMap::new();

    for record in records {
        let body = &record["body"];
        match body["type"].as_str() {
            Some("WORK_CLAIM") => {
                if claim.replace(record).is_some() {
                    return Err(Failure::Invalid(ROLE_ERROR));
                }
            }
            Some("ATTEST") => {
                if attests.len() >= ATTEST_LIMIT
                    || body["payload"]["work_id"].as_str() != Some(work_id)
                {
                    return Err(Failure::Invalid(ROLE_ERROR));
                }
                attests.push(record);
            }
            Some(kind @ ("AI_REGISTER" | "HUMAN_REGISTER")) => {
                let address = if kind == "AI_REGISTER" {
                    body["payload"]["agent_address"].as_str()
                } else {
                    body["sender"].as_str()
                }
                .ok_or(Failure::Invalid(ROLE_ERROR))?;

                if registrations.insert(address, record).is_some() {
                    return Err(Failure::Invalid(ROLE_ERROR));
                }
            }
            _ => return Err(Failure::Invalid(ROLE_ERROR)),
        }
    }

    let claim = claim.ok_or(Failure::Invalid(ROLE_ERROR))?;
    if wire::id(claim) != work_id {
        return Err(Failure::Invalid(ROLE_ERROR));
    }

    // Each participant consumes exactly one registration. Reusing an address
    // rejects self-attestation and duplicate reviewers without trusting order.
    let agent = participant(claim, &mut registrations)?;
    if agent.registration["body"]["type"].as_str() != Some("AI_REGISTER") {
        return Err(Failure::Invalid(ROLE_ERROR));
    }

    let mut reviewers = Vec::with_capacity(attests.len());
    for attest in attests {
        reviewers.push(participant(attest, &mut registrations)?);
    }

    if !registrations.is_empty() {
        return Err(Failure::Invalid(ROLE_ERROR));
    }

    Ok(Roles { agent, reviewers })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockStatus {
    Absent,
    Bounded,
    Unbounded,
}

fn transactions(block: &Value) -> Checked<&[Value]> {
    block["transactions"]
        .as_array()
        .map(Vec::as_slice)
        .ok_or(Failure::Invalid(BLOCK_ERROR))
}

fn check_companions(blocks: &[Value], selected: &BTreeMap<String, &Value>) -> Checked<()> {
    for block in blocks {
        for item in transactions(block)? {
            let object = item.as_object().ok_or(Failure::Invalid(BLOCK_ERROR))?;
            let Some(body) = object.get("body") else {
                continue;
            };
            if !body.is_object() {
                return Err(Failure::Invalid(BLOCK_ERROR));
            }
            if matches!(body["type"].as_str(), Some("HUMAN_REGISTER" | "AI_REVOKE"))
                && !selected.contains_key(&wire::id(item))
            {
                return Err(Failure::Invalid(COMPANION_ERROR));
            }
        }
    }
    Ok(())
}

fn check_order(roles: &Roles<'_>, locations: &BTreeMap<String, u64>) -> Checked<()> {
    let height = |record: &Value| {
        locations
            .get(&wire::id(record))
            .copied()
            .ok_or(Failure::Invalid(BLOCK_ERROR))
    };

    let claim_height = height(roles.agent.record)?;
    if height(roles.agent.registration)? >= claim_height {
        return Err(Failure::Invalid(BLOCK_ERROR));
    }

    for reviewer in &roles.reviewers {
        let attest_height = height(reviewer.record)?;
        if attest_height <= claim_height || height(reviewer.registration)? >= attest_height {
            return Err(Failure::Invalid(BLOCK_ERROR));
        }
    }

    Ok(())
}

// The block predicate remains wire::loose_block. This calculation is only
// for the receipt's warning when the loosest target saturates at MAX_TARGET.
// Stop at saturation so an untrusted height cannot drive an unbounded loop.
fn unbounded_target(settings: &Value, height: u64) -> Checked<bool> {
    if height == 0 {
        return Err(Failure::Invalid(BLOCK_ERROR));
    }

    let target = wire::loosest_target(height, settings).ok_or(Failure::Invalid(SETTINGS_ERROR))?;
    Ok(target == wire::initial_target(0))
}

fn check_blocks(
    blocks: &[Value],
    records: &[Value],
    settings: &Value,
    genesis: &str,
    roles: &Roles<'_>,
) -> Checked<BlockStatus> {
    if blocks.is_empty() {
        return Ok(BlockStatus::Absent);
    }

    let mut selected = BTreeMap::new();
    for record in records {
        if selected.insert(wire::id(record), record).is_some() {
            return Err(Failure::Invalid(BLOCK_ERROR));
        }
    }

    // Python checks the privacy restriction before inclusion and block hashes.
    check_companions(blocks, &selected)?;

    let mut locations = BTreeMap::new();
    let mut previous: Option<(u64, &str)> = None;
    let mut unbounded = false;

    for block in blocks {
        if !wire::loose_block(block, settings) {
            return Err(Failure::Invalid(BLOCK_ERROR));
        }

        let index = block["index"]
            .as_u64()
            .filter(|value| *value >= 1)
            .ok_or(Failure::Invalid(BLOCK_ERROR))?;
        let hash = block["hash"]
            .as_str()
            .ok_or(Failure::Invalid(BLOCK_ERROR))?;
        let prev_hash = block["prev_hash"]
            .as_str()
            .ok_or(Failure::Invalid(BLOCK_ERROR))?;

        if index == 1 && prev_hash != genesis {
            return Err(Failure::Invalid(BLOCK_ERROR));
        }
        if let Some((previous_index, previous_hash)) = previous {
            if index <= previous_index
                || (previous_index.checked_add(1) == Some(index) && prev_hash != previous_hash)
            {
                return Err(Failure::Invalid(BLOCK_ERROR));
            }
        }

        let mut included = false;
        for record in transactions(block)? {
            let Some(body) = record.get("body") else {
                continue;
            };
            if !body.is_object() {
                return Err(Failure::Invalid(BLOCK_ERROR));
            }

            let identity = wire::id(record);
            if let Some(expected) = selected.get(&identity) {
                // The identity commits to the body. The attached signature
                // and all other record fields must also match exactly.
                if record != *expected || locations.insert(identity, index).is_some() {
                    return Err(Failure::Invalid(BLOCK_ERROR));
                }
                included = true;
            }
        }

        if !included {
            return Err(Failure::Invalid(BLOCK_ERROR));
        }

        if !unbounded {
            unbounded = unbounded_target(settings, index)?;
        }
        previous = Some((index, hash));
    }

    if locations.len() != selected.len() {
        return Err(Failure::Invalid(BLOCK_ERROR));
    }
    check_order(roles, &locations)?;

    Ok(if unbounded {
        BlockStatus::Unbounded
    } else {
        BlockStatus::Bounded
    })
}

struct Verified<'a> {
    chain: &'a str,
    genesis: &'a str,
    work_id: &'a str,
    record_count: usize,
    roles: Roles<'a>,
    blocks: BlockStatus,
}

fn validate(doc: &Value) -> Checked<Verified<'_>> {
    // The size restriction also applies to the pretty-printed document,
    // even when the input file was compact JSON under the byte limit.
    drop(encoded(doc)?);

    let ledger = &doc["ledger"];
    if !exact_keys(doc, DOC_KEYS)
        || doc["format"].as_str() != Some(FORMAT)
        || doc["version"].as_u64() != Some(1)
        || !exact_keys(ledger, LEDGER_KEYS)
        || !wire::is_hex(&doc["work_id"], 64)
    {
        return Err(Failure::Invalid(FORM_ERROR));
    }

    let records = doc["records"]
        .as_array()
        .filter(|items| (2..=RECORD_LIMIT).contains(&items.len()))
        .ok_or(Failure::Invalid(FORM_ERROR))?;
    let blocks = doc["blocks"]
        .as_array()
        .filter(|items| items.len() <= RECORD_LIMIT)
        .ok_or(Failure::Invalid(FORM_ERROR))?;
    let work_id = doc["work_id"]
        .as_str()
        .ok_or(Failure::Invalid(FORM_ERROR))?;

    let chain = ledger["chain_id"]
        .as_str()
        .ok_or(Failure::Invalid(SETTINGS_ERROR))?;
    let settings = &ledger["settings"];

    if !exact_keys(settings, SETTINGS_KEYS)
        || !matches!(settings["difficulty"].as_u64(), Some(0..=64))
        || !matches!(settings["max_tx_per_block"].as_u64(), Some(1..=128))
        || settings["rules_version"].as_u64() != Some(2)
        || !settings["rule_changes"]
            .as_array()
            .is_some_and(Vec::is_empty)
        || !wire::settings(chain, settings)
    {
        return Err(Failure::Invalid(SETTINGS_ERROR));
    }

    let genesis_block = &ledger["genesis_block"];
    if !wire::genesis(chain, settings, genesis_block) {
        return Err(Failure::Invalid(GENESIS_ERROR));
    }
    let genesis = genesis_block["hash"]
        .as_str()
        .ok_or(Failure::Invalid(GENESIS_ERROR))?;

    // A later malformed record takes precedence over an earlier bad
    // signature, matching the two distinct passes in receipt.py.
    for record in records {
        if record.is_object()
            && record["body"].is_object()
            && record["body"]["version"].as_u64() != Some(2)
        {
            return Err(Failure::Invalid(VERSION_ERROR));
        }
        if !wire::record_form(record, chain, genesis) {
            return Err(Failure::Invalid(RECORD_ERROR));
        }
    }

    for (index, record) in records.iter().enumerate() {
        if !wire::signatures(record) {
            return Err(Failure::Signature(index + 1));
        }
    }

    let roles = roles(records, work_id)?;
    let block_status = check_blocks(blocks, records, settings, genesis, &roles)?;

    Ok(Verified {
        chain,
        genesis,
        work_id,
        record_count: records.len(),
        roles,
        blocks: block_status,
    })
}

fn result_check(payload: &Value, commit: Option<&str>, digest: Option<&str>) -> Checked<String> {
    if commit.is_some() && digest.is_some() {
        return Err(Failure::Usage(
            "[사용법] 파일과 커밋은 함께 확인할 수 없습니다.",
        ));
    }
    if commit.is_none() && digest.is_none() {
        return Ok(RESULT_SKIPPED.to_owned());
    }

    let scheme = payload["commitment_scheme"]
        .as_str()
        .ok_or(Failure::Invalid(RECORD_ERROR))?;
    let expected = payload["output_commit"]
        .as_str()
        .ok_or(Failure::Invalid(RECORD_ERROR))?;

    if let Some(input) = commit {
        let (label, number) = match input.split_once('@') {
            Some((label, number)) => {
                if number.contains('@') || !wire::commitment(scheme, input) {
                    return Err(Failure::Usage(COMMIT_USAGE));
                }
                (Some(label), number)
            }
            None => (None, input),
        };

        let length = match scheme {
            "git-sha1-v1" => 40,
            "git-sha256-v1" => 64,
            _ => return Err(Failure::Usage(COMMIT_USAGE)),
        };

        if number.len() != length || !wire::is_hex(&Value::String(number.to_owned()), length) {
            return Err(Failure::Usage(COMMIT_USAGE));
        }

        let (expected_label, expected_number) = expected
            .split_once('@')
            .ok_or(Failure::Invalid(RECORD_ERROR))?;
        if expected_number.contains('@') {
            return Err(Failure::Invalid(RECORD_ERROR));
        }

        if label.is_some_and(|label| label != expected_label) {
            return Err(Failure::Invalid(
                "[2] 결과물이 다릅니다 — 저장소 이름표가 다릅니다",
            ));
        }
        if number != expected_number {
            return Err(Failure::Invalid(RESULT_MISMATCH));
        }

        return Ok(format!(
            "[2] 결과물 같음 (저장소 이름표 {} 는 신고값이라 확인 안 함)",
            display_str(expected_label)
        ));
    }

    if scheme != "sha256-salted-v1" {
        return Err(Failure::Usage(GIT_USAGE));
    }
    if digest != Some(expected) {
        return Err(Failure::Invalid(RESULT_MISMATCH));
    }

    Ok("[2] 결과물 같음 — 파일과 소금으로 계산한 지문이 같습니다.".to_owned())
}

fn report(
    verified: &Verified<'_>,
    commit: Option<&str>,
    genesis: Option<&str>,
    digest: Option<&str>,
) -> Checked<Vec<String>> {
    let agent = &verified.roles.agent;
    let reviewers = &verified.roles.reviewers;
    let payload = &agent.record["body"]["payload"];
    let result_line = result_check(payload, commit, digest)?;

    if genesis.is_some_and(|known| known != verified.genesis) {
        return Err(Failure::Invalid("[5] 장부 신원이 다릅니다."));
    }

    let mut external = 0usize;
    let mut passed = 0usize;
    let mut human = 0usize;
    let mut external_owners = BTreeSet::new();

    for reviewer in reviewers {
        if reviewer.owner != agent.owner {
            external += 1;
            external_owners.insert(reviewer.owner);
            if reviewer.record["body"]["payload"]["verdict"].as_str() == Some("pass") {
                passed += 1;
            }
        }
        if reviewer.registration["body"]["type"].as_str() == Some("HUMAN_REGISTER") {
            human += 1;
        }
    }

    let same = reviewers.len() - external;
    let failed = external - passed;
    let registration = &agent.registration["body"]["payload"];
    let name = display_text(&registration["name"]);
    let model = display_text(&registration["model_label"]);
    let task = display_text(&payload["task_ref"]);

    let mut lines = vec![
        format!(
            "영수증 판 1 · 장부 {} · 첫 블록 {}",
            display_str(verified.chain),
            verified.genesis
        ),
        format!(
            "[1] 서명 통과 — 기록 {}건 · 작업 ID {} · 작업 AI 주소 {} 이름(자기 신고) {} 모델 신고 {} · 작업 {} · 검사자 {}명",
            verified.record_count,
            verified.work_id,
            agent.address,
            name,
            model,
            task,
            reviewers.len()
        ),
    ];

    if reviewers.is_empty() {
        lines.push("[1] 검사자 없음".to_owned());
    } else {
        for (index, reviewer) in reviewers.iter().enumerate() {
            lines.push(format!(
                "[1] 검사자 {}/{} 주소 {} 이름(자기 신고) {}",
                index + 1,
                reviewers.len(),
                reviewer.address,
                display_text(&reviewer.registration["body"]["payload"]["name"])
            ));
        }
    }

    lines.push(result_line);

    let external_description = if external == 0 {
        "외부 검증 없음".to_owned()
    } else {
        format!("외부 검증 있음 {external}")
    };

    lines.push(format!(
        "[3] 검사 {external_description} — 첨부한 등록 기록의 신고 주인 주소 비교 · pass {passed} · fail {failed} · 서로 다른 신고 주인 {} · 같은 주인 검증 {same} · 사람 검사자 {human}건. 그 등록이 장부에서 받아들여졌는지는 영수증으로 확인할 수 없습니다",
        external_owners.len()
    ));

    match verified.blocks {
        BlockStatus::Absent => lines.push("[4] 블록 없음 — 확인 안 함".to_owned()),
        BlockStatus::Bounded | BlockStatus::Unbounded => {
            let mut line = String::from(
                "[4] 블록 — 이 블록 자체의 해시가 내용과 맞고 그 높이 규칙상 목표 상한 이하입니다. ",
            );
            if verified.blocks == BlockStatus::Unbounded {
                line.push_str("이 높이에선 규칙상 작업 증명 상한이 없습니다. ");
            }
            line.push_str("장부에 실제로 들어갔다는 증명은 아닙니다.");
            lines.push(line);
        }
    }

    lines.push(
        if genesis.is_some() {
            "[5] 장부 — 입력한 첫 블록 해시와 같습니다."
        } else {
            "[5] 장부 신원 미확인 — --genesis 로 첫 블록 해시를 주면 확인합니다"
        }
        .to_owned(),
    );

    lines.push("영수증만으로 알 수 없는 것:".to_owned());
    lines.extend(LIMITATIONS.iter().map(|line| (*line).to_owned()));

    Ok(lines)
}

pub fn verify(
    doc: &Value,
    commit: Option<&str>,
    genesis: Option<&str>,
    digest: Option<&str>,
) -> (i32, Vec<String>) {
    output(validate(doc).and_then(|verified| report(&verified, commit, genesis, digest)))
}

// wire::parse rejects floats. Python's reader can nevertheless reach a
// specific record-version diagnostic for 2.0. Recover diagnostics only:
// this path can never return a document accepted for verification.
//
// First establish JSON syntax independently. Replace complete floating-point
// number tokens outside strings with null, then use the strict wire parser
// again so duplicate keys, nesting, and integer restrictions remain enforced.
fn float_diagnostic(raw: &[u8]) -> Failure {
    if !raw.iter().any(|byte| matches!(byte, b'.' | b'e' | b'E'))
        || serde_json::from_slice::<Value>(raw).is_err()
    {
        return Failure::Invalid(FORM_ERROR);
    }

    let mut projected = Vec::with_capacity(raw.len());
    let mut in_string = false;
    let mut escaped = false;
    let mut replaced = false;
    let mut index = 0usize;

    while let Some(&byte) = raw.get(index) {
        if in_string {
            projected.push(byte);
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            index += 1;
            continue;
        }

        if byte == b'"' {
            in_string = true;
            projected.push(byte);
            index += 1;
            continue;
        }

        if byte == b'-' || byte.is_ascii_digit() {
            let start = index;
            let mut floating = false;
            while let Some(&part) = raw.get(index) {
                match part {
                    b'.' | b'e' | b'E' => floating = true,
                    b'0'..=b'9' | b'-' | b'+' => {}
                    _ => break,
                }
                index += 1;
            }
            if floating {
                projected.extend_from_slice(b"null");
                replaced = true;
            } else {
                projected.extend_from_slice(&raw[start..index]);
            }
        } else {
            projected.push(byte);
            index += 1;
        }

        if projected.len() > BYTE_LIMIT {
            return Failure::Invalid(FORM_ERROR);
        }
    }

    if !replaced {
        return Failure::Invalid(FORM_ERROR);
    }

    let Ok(doc) = wire::parse(&projected) else {
        return Failure::Invalid(FORM_ERROR);
    };

    match validate(&doc) {
        Err(Failure::Invalid(message))
            if matches!(
                message,
                VERSION_ERROR | RECORD_ERROR | SETTINGS_ERROR | GENESIS_ERROR | BLOCK_ERROR
            ) =>
        {
            Failure::Invalid(message)
        }
        _ => Failure::Invalid(FORM_ERROR),
    }
}

fn read_receipt(path: &Path) -> Checked<Value> {
    let metadata = path.metadata().map_err(|_| Failure::Invalid(FORM_ERROR))?;
    if metadata.len() > BYTE_LIMIT as u64 {
        return Err(Failure::Invalid(SIZE_ERROR));
    }

    let file = File::open(path).map_err(|_| Failure::Invalid(FORM_ERROR))?;
    let mut raw = Vec::new();
    file.take(BYTE_LIMIT as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Failure::Invalid(FORM_ERROR))?;

    if raw.len() > BYTE_LIMIT {
        return Err(Failure::Invalid(SIZE_ERROR));
    }

    wire::parse(&raw).map_err(|_| float_diagnostic(&raw))
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn salt_hasher(mut reader: impl BufRead) -> Checked<Sha256> {
    let mut hasher = Sha256::new();
    let mut high = None;
    let mut decoded_count = 0usize;
    let mut started = false;
    let mut trailing_space = false;
    let mut decoded = [0u8; CHUNK_SIZE];
    let mut used = 0usize;

    // Equivalent to readline().strip() followed by strict hex decoding.
    // Streaming avoids retaining an arbitrarily long first line in memory.
    loop {
        let input = match reader.fill_buf() {
            Ok(input) => input,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Failure::Invalid(FILE_ERROR)),
        };
        if input.is_empty() {
            break;
        }

        let mut consumed = 0usize;
        let mut finished = false;
        for &byte in input {
            consumed += 1;
            if byte == b'\n' {
                finished = true;
                break;
            }
            if matches!(byte, b' ' | b'\t' | b'\r' | 0x0B | 0x0C) {
                if started {
                    trailing_space = true;
                }
                continue;
            }
            if trailing_space {
                return Err(Failure::Usage(SALT_USAGE));
            }

            let nibble = hex_nibble(byte).ok_or(Failure::Usage(SALT_USAGE))?;
            started = true;
            if let Some(upper) = high.take() {
                decoded[used] = (upper << 4) | nibble;
                used += 1;
                decoded_count = decoded_count.saturating_add(1).min(16);
                if used == decoded.len() {
                    hasher.update(decoded);
                    used = 0;
                }
            } else {
                high = Some(nibble);
            }
        }

        reader.consume(consumed);
        if finished {
            break;
        }
    }

    if decoded_count < 16 || high.is_some() {
        return Err(Failure::Usage(SALT_USAGE));
    }
    hasher.update(&decoded[..used]);
    Ok(hasher)
}

fn content_digest(mut hasher: Sha256, mut reader: impl Read) -> Checked<String> {
    let mut buffer = [0u8; CHUNK_SIZE];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => hasher.update(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Failure::Invalid(FILE_ERROR)),
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

fn verify_file_inner(
    path: &Path,
    commit: Option<&str>,
    genesis: Option<&str>,
    file: Option<&Path>,
    salt_file: Option<&Path>,
) -> Checked<Vec<String>> {
    let doc = read_receipt(path)?;

    // Finish receipt validation before opening either result-related file.
    // Keep references into this one immutable parsed document throughout.
    let verified = validate(&doc)?;

    let digest = match (file, salt_file) {
        (None, None) => None,
        (Some(file), Some(salt_file)) if commit.is_none() => {
            let scheme = verified.roles.agent.record["body"]["payload"]["commitment_scheme"]
                .as_str()
                .ok_or(Failure::Invalid(RECORD_ERROR))?;
            if scheme != "sha256-salted-v1" {
                return Err(Failure::Usage(GIT_USAGE));
            }

            let salt = File::open(salt_file).map_err(|_| Failure::Invalid(FILE_ERROR))?;
            let hasher = salt_hasher(BufReader::with_capacity(CHUNK_SIZE, salt))?;
            let content = File::open(file).map_err(|_| Failure::Invalid(FILE_ERROR))?;
            Some(content_digest(hasher, content)?)
        }
        _ => return Err(Failure::Usage(PAIR_USAGE)),
    };

    report(&verified, commit, genesis, digest.as_deref())
}

pub fn verify_file(
    path: &Path,
    commit: Option<&str>,
    genesis: Option<&str>,
    file: Option<&Path>,
    salt_file: Option<&Path>,
) -> (i32, Vec<String>) {
    output(verify_file_inner(path, commit, genesis, file, salt_file))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    fn claim() -> Value {
        json!({
            "body": {
                "version": 2,
                "type": "WORK_CLAIM",
                "sender": "agent",
                "payload": {
                    "task_ref": "작업",
                    "commitment_scheme": "sha256-salted-v1",
                    "output_commit": "a".repeat(64)
                }
            }
        })
    }

    fn ai_registration(address: &str, owner: &str) -> Value {
        json!({
            "body": {
                "version": 2,
                "type": "AI_REGISTER",
                "sender": owner,
                "payload": {
                    "agent_address": address,
                    "name": address,
                    "model_label": "model"
                }
            }
        })
    }

    fn human_registration(address: &str) -> Value {
        json!({
            "body": {
                "version": 2,
                "type": "HUMAN_REGISTER",
                "sender": address,
                "payload": {"name": address}
            }
        })
    }

    fn attest(address: &str, work_id: &str, verdict: &str) -> Value {
        json!({
            "body": {
                "version": 2,
                "type": "ATTEST",
                "sender": address,
                "payload": {
                    "work_id": work_id,
                    "verdict": verdict
                }
            }
        })
    }

    #[test]
    fn encode_matches_python_pretty_utf8_and_single_lf() {
        let doc = json!({
            "z": [],
            "a": ["한글", true, null, {"b": "\n", "a": 1}]
        });
        let expected = concat!(
            "{\n",
            "  \"a\": [\n",
            "    \"한글\",\n",
            "    true,\n",
            "    null,\n",
            "    {\n",
            "      \"a\": 1,\n",
            "      \"b\": \"\\n\"\n",
            "    }\n",
            "  ],\n",
            "  \"z\": []\n",
            "}\n"
        );
        assert_eq!(encode(&doc).expect("encode"), expected.as_bytes());
    }

    #[test]
    fn encoding_limit_includes_quotes_and_final_lf() {
        let at_limit = Value::String("a".repeat(BYTE_LIMIT - 3));
        assert_eq!(encode(&at_limit).expect("at limit").len(), BYTE_LIMIT);

        let too_large = Value::String("a".repeat(BYTE_LIMIT - 2));
        assert_eq!(
            encode(&too_large).expect_err("over limit").to_string(),
            SIZE_ERROR
        );
        assert_eq!(
            verify(&too_large, None, None, None),
            (1, vec![SIZE_ERROR.to_owned()])
        );
    }

    #[test]
    fn malformed_documents_fail_without_echoing_input() {
        for doc in [
            Value::Null,
            json!([]),
            json!({"format": "private-input"}),
            json!({
                "format": FORMAT,
                "version": true,
                "ledger": {},
                "records": [],
                "blocks": [],
                "work_id": "a".repeat(64)
            }),
        ] {
            assert_eq!(
                verify(&doc, Some("private-input"), Some("unknown"), None),
                (1, vec![FORM_ERROR.to_owned()])
            );
        }
    }

    #[test]
    fn excessive_direct_value_depth_fails_before_serialization() {
        let mut doc = Value::Null;
        for _ in 0..=MAX_DEPTH {
            doc = Value::Array(vec![doc]);
        }
        assert_eq!(
            encode(&doc).expect_err("depth limit").to_string(),
            FORM_ERROR
        );
    }

    #[test]
    fn exact_key_sets_reject_extra_and_missing_fields() {
        assert!(exact_keys(&json!({"a": 1, "b": 2}), &["a", "b"]));
        assert!(!exact_keys(&json!({"a": 1, "c": 2}), &["a", "b"]));
        assert!(!exact_keys(&json!({"a": 1, "b": 2, "c": 3}), &["a", "b"]));
        assert!(!exact_keys(&Value::Null, &[]));
    }

    #[test]
    fn display_sanitizes_before_clipping_and_isolation() {
        assert_eq!(display_text(&Value::Null), "<형식 오류>");
        assert_eq!(display_str("a\nb\tc\u{202E}d"), "a�b�c�d");
        assert_eq!(display_str("a\u{00A0}b"), "a�b");
        assert_eq!(display_str("한".repeat(16).as_str()), "한".repeat(16));
        assert_eq!(
            display_str("한".repeat(17).as_str()),
            format!("{}…", "한".repeat(15))
        );
        assert_eq!(
            display_str(&format!("{}x", "a".repeat(32))),
            format!("{}…", "a".repeat(31))
        );
        assert_eq!(
            display_str(&format!("{}x", "e\u{301}".repeat(32))),
            format!("{}…", "e\u{301}".repeat(31))
        );
        assert_eq!(display_str("שלום"), "\u{2068}שלום\u{2069}");
        assert_eq!(display_str("مرحبا"), "\u{2068}مرحبا\u{2069}");
        assert_eq!(display_str("١٢"), "\u{2068}١٢\u{2069}");
        assert_eq!(
            display_str(&format!("{}א", "a".repeat(32))),
            format!("{}…", "a".repeat(31))
        );
    }

    #[test]
    fn roles_ignore_registration_position_and_retain_attest_order() {
        let claim = claim();
        let work_id = wire::id(&claim);
        let records = vec![
            human_registration("human"),
            attest("second", &work_id, "fail"),
            ai_registration("agent", "owner"),
            claim,
            attest("human", &work_id, "pass"),
            ai_registration("second", "owner"),
        ];

        let result = roles(&records, &work_id).expect("roles");
        assert_eq!(result.agent.address, "agent");
        assert_eq!(result.agent.owner, "owner");
        assert_eq!(result.reviewers.len(), 2);
        assert_eq!(result.reviewers[0].address, "second");
        assert_eq!(result.reviewers[1].address, "human");
        assert_eq!(result.reviewers[1].owner, "human");
    }

    #[test]
    fn roles_reject_unrelated_duplicate_and_self_records() {
        let claim = claim();
        let work_id = wire::id(&claim);
        let register = ai_registration("agent", "owner");

        let cases = vec![
            vec![claim.clone(), human_registration("agent")],
            vec![claim.clone(), register.clone(), register.clone()],
            vec![
                claim.clone(),
                register.clone(),
                human_registration("unrelated"),
            ],
            vec![
                claim.clone(),
                register.clone(),
                attest("agent", &work_id, "pass"),
            ],
            vec![
                claim.clone(),
                register.clone(),
                attest("other", &work_id, "pass"),
                attest("other", &work_id, "fail"),
                human_registration("other"),
            ],
            vec![
                claim.clone(),
                register.clone(),
                attest("other", "wrong-work-id", "pass"),
                human_registration("other"),
            ],
            vec![claim.clone(), register.clone(), claim.clone()],
            vec![
                claim.clone(),
                register.clone(),
                json!({"body": {"type": "AI_REVOKE"}}),
            ],
        ];

        for records in cases {
            assert!(matches!(
                roles(&records, &work_id),
                Err(Failure::Invalid(ROLE_ERROR))
            ));
        }
        assert!(matches!(
            roles(&[claim, register], "wrong-work-id"),
            Err(Failure::Invalid(ROLE_ERROR))
        ));
    }

    #[test]
    fn attest_limit_is_inclusive() {
        let claim = claim();
        let work_id = wire::id(&claim);
        let mut records = vec![claim, ai_registration("agent", "owner")];

        for index in 0..ATTEST_LIMIT {
            let address = format!("human-{index}");
            records.push(attest(&address, &work_id, "pass"));
            records.push(human_registration(&address));
        }

        assert_eq!(records.len(), RECORD_LIMIT);
        assert_eq!(
            roles(&records, &work_id)
                .expect("32 attests")
                .reviewers
                .len(),
            ATTEST_LIMIT
        );

        records.push(attest("extra", &work_id, "pass"));
        records.push(human_registration("extra"));
        assert!(matches!(
            roles(&records, &work_id),
            Err(Failure::Invalid(ROLE_ERROR))
        ));
    }

    #[test]
    fn registration_and_claim_must_precede_dependent_records() {
        let claim = claim();
        let work_id = wire::id(&claim);
        let records = vec![
            claim,
            ai_registration("agent", "owner"),
            attest("reviewer", &work_id, "pass"),
            human_registration("reviewer"),
        ];
        let roles = roles(&records, &work_id).expect("roles");
        let mut locations = BTreeMap::from([
            (wire::id(&records[0]), 4),
            (wire::id(&records[1]), 1),
            (wire::id(&records[2]), 9),
            (wire::id(&records[3]), 7),
        ]);

        assert_eq!(check_order(&roles, &locations), Ok(()));

        locations.insert(wire::id(&records[1]), 4);
        assert_eq!(
            check_order(&roles, &locations),
            Err(Failure::Invalid(BLOCK_ERROR))
        );
        locations.insert(wire::id(&records[1]), 1);
        locations.insert(wire::id(&records[2]), 4);
        assert_eq!(
            check_order(&roles, &locations),
            Err(Failure::Invalid(BLOCK_ERROR))
        );
        locations.insert(wire::id(&records[2]), 9);
        locations.insert(wire::id(&records[3]), 9);
        assert_eq!(
            check_order(&roles, &locations),
            Err(Failure::Invalid(BLOCK_ERROR))
        );
        locations.remove(&wire::id(&records[3]));
        assert_eq!(
            check_order(&roles, &locations),
            Err(Failure::Invalid(BLOCK_ERROR))
        );
    }

    #[test]
    fn companion_privacy_check_precedes_block_validation() {
        let human = human_registration("human");
        let selected = BTreeMap::from([(wire::id(&human), &human)]);
        let allowed = json!({"transactions": [human.clone()]});
        assert_eq!(check_companions(&[allowed], &selected), Ok(()));

        for companion in [
            human_registration("unrelated"),
            json!({"body": {"type": "AI_REVOKE", "sender": "owner"}}),
        ] {
            let block = json!({"transactions": [companion]});
            assert_eq!(
                check_companions(&[block], &selected),
                Err(Failure::Invalid(COMPANION_ERROR))
            );
        }

        let malformed = json!({"transactions": [{"body": null}]});
        assert_eq!(
            check_companions(&[malformed], &selected),
            Err(Failure::Invalid(BLOCK_ERROR))
        );
    }

    #[test]
    fn result_check_distinguishes_usage_and_mismatch() {
        let digest = "a".repeat(64);
        let payload = json!({
            "commitment_scheme": "sha256-salted-v1",
            "output_commit": digest
        });

        assert_eq!(
            result_check(&payload, None, None),
            Ok(RESULT_SKIPPED.to_owned())
        );
        assert_eq!(
            result_check(&payload, None, Some(&digest)),
            Ok("[2] 결과물 같음 — 파일과 소금으로 계산한 지문이 같습니다.".to_owned())
        );
        assert_eq!(
            result_check(&payload, None, Some("wrong")),
            Err(Failure::Invalid(RESULT_MISMATCH))
        );
        assert_eq!(
            result_check(&payload, Some("wrong"), None),
            Err(Failure::Usage(COMMIT_USAGE))
        );
        assert_eq!(
            result_check(&payload, Some("wrong"), Some(&digest)),
            Err(Failure::Usage(
                "[사용법] 파일과 커밋은 함께 확인할 수 없습니다."
            ))
        );
    }

    #[test]
    fn git_result_checks_bare_hash_length_and_label() {
        for (scheme, length) in [("git-sha1-v1", 40), ("git-sha256-v1", 64)] {
            let hash = "a".repeat(length);
            let payload = json!({
                "commitment_scheme": scheme,
                "output_commit": format!("repo@{hash}")
            });

            assert_eq!(
                result_check(&payload, Some(&hash), None),
                Ok("[2] 결과물 같음 (저장소 이름표 repo 는 신고값이라 확인 안 함)".to_owned())
            );
            assert_eq!(
                result_check(&payload, Some(&"b".repeat(length)), None),
                Err(Failure::Invalid(RESULT_MISMATCH))
            );
            assert_eq!(
                result_check(&payload, Some(&"a".repeat(length - 1)), None),
                Err(Failure::Usage(COMMIT_USAGE))
            );
            assert_eq!(
                result_check(&payload, Some(&format!("repo@@{hash}")), None),
                Err(Failure::Usage(COMMIT_USAGE))
            );
            assert_eq!(
                result_check(&payload, None, Some(&hash)),
                Err(Failure::Usage(GIT_USAGE))
            );
        }
    }

    #[test]
    fn salt_first_line_is_stripped_and_hashed_as_bytes() {
        let raw = b" \t000102030405060708090A0B0C0D0E0F \r\nignored";
        let salt = BufReader::with_capacity(3, Cursor::new(raw));
        let hasher = salt_hasher(salt).expect("salt");
        let content = vec![b'x'; CHUNK_SIZE + 17];
        let actual = content_digest(hasher, Cursor::new(&content)).expect("digest");

        let mut expected: Vec<u8> = (0u8..16).collect();
        expected.extend_from_slice(&content);
        assert_eq!(actual, wire::sha(&expected));
    }

    #[test]
    fn salt_rejects_short_odd_nonhex_and_internal_space() {
        for raw in [
            "",
            "\n0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcd",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdef0123456789abcdeg",
            "0123456789abcdef 0123456789abcdef",
            "0123456789abcdef0123456789abcdef \t1",
        ] {
            assert!(matches!(
                salt_hasher(BufReader::with_capacity(1, Cursor::new(raw.as_bytes()))),
                Err(Failure::Usage(SALT_USAGE))
            ));
        }
    }

    #[test]
    fn salt_can_cross_multiple_decode_buffers() {
        let salt = vec![0xAB; CHUNK_SIZE + 1];
        let raw = hex::encode_upper(&salt);
        let hasher = salt_hasher(Cursor::new(raw.as_bytes())).expect("salt");
        let digest = content_digest(hasher, io::empty()).expect("digest");
        assert_eq!(digest, wire::sha(&salt));
    }

    #[test]
    fn report_counts_external_owners_separately_from_reviewers() {
        let claim = claim();
        let work_id = wire::id(&claim);
        let records = vec![
            claim,
            ai_registration("agent", "owner"),
            attest("same", &work_id, "pass"),
            ai_registration("same", "owner"),
            attest("review-a", &work_id, "pass"),
            ai_registration("review-a", "external"),
            attest("review-b", &work_id, "fail"),
            ai_registration("review-b", "external"),
            attest("human", &work_id, "pass"),
            human_registration("human"),
        ];

        let verified = Verified {
            chain: "chain",
            genesis: "known",
            work_id: &work_id,
            record_count: records.len(),
            roles: roles(&records, &work_id).expect("roles"),
            blocks: BlockStatus::Absent,
        };

        let lines = report(&verified, None, Some("known"), None).expect("report");
        assert_eq!(lines[0], "영수증 판 1 · 장부 chain · 첫 블록 known");
        assert_eq!(lines[2], "[1] 검사자 1/4 주소 same 이름(자기 신고) same");
        assert_eq!(lines[5], "[1] 검사자 4/4 주소 human 이름(자기 신고) human");
        assert_eq!(lines[6], RESULT_SKIPPED);
        assert_eq!(
            lines[7],
            "[3] 검사 외부 검증 있음 3 — 첨부한 등록 기록의 신고 주인 주소 비교 · pass 2 · fail 1 · 서로 다른 신고 주인 2 · 같은 주인 검증 1 · 사람 검사자 1건. 그 등록이 장부에서 받아들여졌는지는 영수증으로 확인할 수 없습니다"
        );
        assert_eq!(lines[8], "[4] 블록 없음 — 확인 안 함");
        assert_eq!(lines[9], "[5] 장부 — 입력한 첫 블록 해시와 같습니다.");
        assert_eq!(lines[10], "영수증만으로 알 수 없는 것:");
        assert_eq!(&lines[11..], LIMITATIONS);
    }

    #[test]
    fn result_failure_precedes_known_genesis_mismatch() {
        let claim = claim();
        let work_id = wire::id(&claim);
        let records = vec![claim, ai_registration("agent", "owner")];
        let verified = Verified {
            chain: "chain",
            genesis: "known",
            work_id: &work_id,
            record_count: records.len(),
            roles: roles(&records, &work_id).expect("roles"),
            blocks: BlockStatus::Absent,
        };

        assert_eq!(
            report(&verified, None, Some("wrong"), Some("wrong")),
            Err(Failure::Invalid(RESULT_MISMATCH))
        );
        assert_eq!(
            report(&verified, None, Some("wrong"), None),
            Err(Failure::Invalid("[5] 장부 신원이 다릅니다."))
        );

        let lines = report(&verified, None, None, None).expect("report");
        assert_eq!(lines[2], "[1] 검사자 없음");
        assert_eq!(lines[3], RESULT_SKIPPED);
        assert_eq!(
            lines[4],
            "[3] 검사 외부 검증 없음 — 첨부한 등록 기록의 신고 주인 주소 비교 · pass 0 · fail 0 · 서로 다른 신고 주인 0 · 같은 주인 검증 0 · 사람 검사자 0건. 그 등록이 장부에서 받아들여졌는지는 영수증으로 확인할 수 없습니다"
        );
        assert_eq!(
            lines[6],
            "[5] 장부 신원 미확인 — --genesis 로 첫 블록 해시를 주면 확인합니다"
        );
    }

    #[test]
    fn diagnostic_fallback_never_accepts_duplicates_or_invalid_json() {
        for raw in [
            br#"{"version":2.0,"version":2}"#.as_slice(),
            br#"{"outer":{"version":2.0,"version":2}}"#.as_slice(),
            br#"{"version":2.0,}"#.as_slice(),
            br#"{"version":NaN}"#.as_slice(),
            br#"{"text":"2.0"}"#.as_slice(),
        ] {
            assert_eq!(float_diagnostic(raw), Failure::Invalid(FORM_ERROR));
        }
    }

    #[test]
    fn signature_error_uses_one_based_record_number() {
        assert_eq!(
            Failure::Signature(3).output(),
            (1, vec!["[1] 서명 실패 — 기록 3번째".to_owned()])
        );
    }

    #[test]
    fn saturated_target_warning_handles_large_heights_without_large_loop() {
        let settings = json!({
            "difficulty": 0,
            "adjust_interval": 10,
            "max_adjust_factor": 4
        });
        assert_eq!(unbounded_target(&settings, 1), Ok(true));
        assert_eq!(unbounded_target(&settings, u64::MAX), Ok(true));

        let restricted = json!({
            "difficulty": 1,
            "adjust_interval": 10,
            "max_adjust_factor": 4
        });
        assert_eq!(unbounded_target(&restricted, 1), Ok(false));
        assert_eq!(unbounded_target(&restricted, u64::MAX), Ok(true));
    }

    #[test]
    fn saturated_target_warning_matches_adjustment_boundaries() {
        let settings = json!({
            "difficulty": 1,
            "max_adjust_factor": 32,
            "adjust_interval": 7
        });
        assert_eq!(
            unbounded_target(&settings, 0),
            Err(Failure::Invalid(BLOCK_ERROR))
        );
        assert_eq!(unbounded_target(&settings, 8), Ok(false));
        assert_eq!(unbounded_target(&settings, 9), Ok(true));

        let settings = json!({
            "difficulty": 64,
            "max_adjust_factor": 2,
            "adjust_interval": 1
        });
        assert_eq!(unbounded_target(&settings, 258), Ok(false));
        assert_eq!(unbounded_target(&settings, 259), Ok(true));
    }
}
