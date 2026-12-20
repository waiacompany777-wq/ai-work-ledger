use awl::wire::sha;
use std::fmt::Write;
use std::time::{Duration, Instant};

const TIMESTAMP: &str = "1720000000.125";
const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_ATTEMPTS: u32 = 16_777_216;
const DIFFICULTY: i32 = 2;
const RECORDS: [&str; 3] = ["영희→철수 5개", "철수→은지 2개", "은지→영희 1개"];
const CHANGED: &str = "영희→철수 500개";

type Validation = Result<(), (usize, String)>;

fn check_difficulty(difficulty: i32) -> Result<(), &'static str> {
    if !(0..=64).contains(&difficulty) {
        return Err("난이도는 0부터 64까지의 정수여야 합니다.");
    }
    Ok(())
}

// Python json.dumps의 기본 ensure_ascii=True와 같은 문자열 인코딩.
fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for unit in text.encode_utf16() {
        match unit {
            0x22 => out.push_str("\\\""),
            0x5c => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x09 => out.push_str("\\t"),
            0x20..=0x7e => out.push(unit as u8 as char),
            _ => write!(out, "\\u{unit:04x}").unwrap(),
        }
    }
    out.push('"');
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Block {
    index: usize,
    data: String,
    prev_hash: String,
    nonce: u32,
    hash: String,
}

impl Block {
    fn new(index: usize, data: &str, prev_hash: &str) -> Self {
        let mut block = Self {
            index,
            data: data.to_owned(),
            prev_hash: prev_hash.to_owned(),
            nonce: 0,
            hash: String::new(),
        };
        block.hash = block.calculate_hash();
        block
    }

    // 자기 해시를 제외한 다섯 항목을 Python의 sort_keys=True 순서로 적는다.
    fn record(&self, nonce: u32) -> String {
        format!(
            r#"{{"data": {}, "index": {}, "nonce": {}, "prev_hash": "{}", "timestamp": {}}}"#,
            quote(&self.data),
            self.index,
            nonce,
            self.prev_hash,
            TIMESTAMP
        )
    }

    fn hash_at(&self, nonce: u32) -> String {
        sha(self.record(nonce).as_bytes())
    }

    fn calculate_hash(&self) -> String {
        self.hash_at(self.nonce)
    }

    fn mine(&mut self, difficulty: i32) -> Result<(), &'static str> {
        self.mine_with_limit(difficulty, MAX_ATTEMPTS)
    }

    fn mine_with_limit(&mut self, difficulty: i32, limit: u32) -> Result<(), &'static str> {
        check_difficulty(difficulty)?;
        if limit > MAX_ATTEMPTS {
            return Err("채굴 시도 상한을 넘었습니다.");
        }

        let prefix = "0".repeat(difficulty as usize);
        for nonce in 0..limit {
            let hash = self.hash_at(nonce);
            if hash.starts_with(&prefix) {
                self.nonce = nonce;
                self.hash = hash;
                return Ok(());
            }
        }
        Err("채굴 시도 상한 안에서 조건을 만족하지 못했습니다.")
    }

    fn json(&self) -> String {
        let mut text = self.record(self.nonce);
        text.pop();
        write!(text, r#", "hash": "{}"}}"#, self.hash).unwrap();
        text
    }
}

struct Blockchain {
    difficulty: i32,
    chain: Vec<Block>,
}

impl Blockchain {
    fn new(difficulty: i32) -> Result<Self, &'static str> {
        check_difficulty(difficulty)?;
        let mut first = Block::new(0, "첫 블록: 장부 시작", ZERO_HASH);
        first.mine(difficulty)?;
        Ok(Self {
            difficulty,
            chain: vec![first],
        })
    }

    fn add_block(&mut self, data: &str) -> Result<&Block, &'static str> {
        let prev_hash = &self.chain.last().unwrap().hash;
        let mut block = Block::new(self.chain.len(), data, prev_hash);
        block.mine(self.difficulty)?;
        self.chain.push(block);
        Ok(self.chain.last().unwrap())
    }

    fn validate(&self) -> Validation {
        // 기록과 연결을 먼저 검사해야 연결 오류가 채굴 조건에 가려지지 않는다.
        let mut expected_prev = ZERO_HASH;
        for (number, block) in self.chain.iter().enumerate() {
            if block.hash != block.calculate_hash() {
                return Err((
                    number,
                    "저장된 해시가 기록으로 다시 계산한 해시와 다릅니다.".into(),
                ));
            }
            if block.prev_hash != expected_prev {
                return Err((
                    number,
                    "앞 블록 해시와 이 블록의 prev_hash가 다릅니다.".into(),
                ));
            }
            expected_prev = &block.hash;
        }

        let prefix = "0".repeat(self.difficulty as usize);
        for (number, block) in self.chain.iter().enumerate() {
            if !block.hash.starts_with(&prefix) {
                return Err((
                    number,
                    format!("해시 앞의 0이 난이도 {}개보다 적습니다.", self.difficulty),
                ));
            }
        }
        Ok(())
    }

    fn remine_from_one(&mut self) -> Result<(), &'static str> {
        // 중간에 상한에 도달해도 기존 장부는 그대로 둔다.
        let mut candidate = self.chain.clone();
        for number in 1..candidate.len() {
            let prev_hash = candidate[number - 1].hash.clone();
            candidate[number].prev_hash = prev_hash;
            candidate[number].mine(self.difficulty)?;
        }
        self.chain = candidate;
        Ok(())
    }

    fn json(&self) -> String {
        let blocks: Vec<_> = self.chain.iter().map(Block::json).collect();
        format!("[{}]", blocks.join(", "))
    }
}

fn original_chain() -> Result<Blockchain, &'static str> {
    let mut blockchain = Blockchain::new(DIFFICULTY)?;
    for data in RECORDS {
        blockchain.add_block(data)?;
    }
    Ok(blockchain)
}

fn validation_json(result: Validation) -> String {
    match result {
        Ok(()) => "[true, null]".into(),
        Err((number, reason)) => format!("[false, {}, {}]", number, quote(&reason)),
    }
}

fn demonstrate() -> Result<(), &'static str> {
    let mut blockchain = original_chain()?;
    let original = blockchain.json();
    let original_validation = validation_json(blockchain.validate());

    blockchain.chain[1].data = CHANGED.into();
    let after_data_change = validation_json(blockchain.validate());

    let block = &mut blockchain.chain[1];
    block.hash = block.calculate_hash();
    let after_hash_only = validation_json(blockchain.validate());

    blockchain.remine_from_one()?;
    let remined = blockchain.json();
    let remined_validation = validation_json(blockchain.validate());

    println!(
        concat!(
            r#"{{"difficulty": {}, "original": {}, "original_validation": {}, "#,
            r#""after_data_change": {}, "after_hash_only": {}, "#,
            r#""remined": {}, "remined_validation": {}}}"#
        ),
        DIFFICULTY,
        original,
        original_validation,
        after_data_change,
        after_hash_only,
        remined,
        remined_validation
    );
    Ok(())
}

fn benchmark() -> Result<(), &'static str> {
    let started = Instant::now();
    let mut rows = Vec::new();

    for (difficulty, runs) in [(1, 20u64), (2, 20), (3, 10), (4, 5), (5, 2)] {
        let mut tries_total = 0u64;
        let mut elapsed = Duration::ZERO;

        for run in 0..runs {
            let data = format!("난이도 {difficulty} 비교 {run}회째");
            let mut block = Block::new(1, &data, ZERO_HASH);
            let block_started = Instant::now();
            block.mine(difficulty)?;
            elapsed += block_started.elapsed();
            tries_total += u64::from(block.nonce) + 1;
        }

        rows.push(format!(
            concat!(
                r#"{{"difficulty": {}, "runs": {}, "average_attempts": {}, "#,
                r#""theoretical_average": {}, "average_seconds": {}}}"#
            ),
            difficulty,
            runs,
            tries_total / runs,
            16u64.pow(difficulty as u32),
            elapsed.as_secs_f64() / runs as f64
        ));
    }

    println!(
        r#"{{"benchmark": [{}], "elapsed_seconds": {}}}"#,
        rows.join(", "),
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

fn main() -> Result<(), &'static str> {
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next()) {
        (None, None) => demonstrate(),
        (Some(arg), None) if arg == "--bench" => benchmark(),
        _ => Err("사용법: cargo run --example step1 [-- --bench]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_failure(blockchain: &Blockchain, number: usize, reason: &str) {
        let (actual, message) = blockchain.validate().unwrap_err();
        assert_eq!(actual, number);
        assert!(message.contains(reason), "{message}");
    }

    #[test]
    fn test_normal_chain() {
        let blockchain = original_chain().unwrap();
        assert_eq!(blockchain.validate(), Ok(()));
        assert_eq!(blockchain.chain.len(), 4);
        for (number, block) in blockchain.chain.iter().enumerate() {
            assert_eq!(block.index, number);
            assert!(block.hash.starts_with("00"));
        }
    }

    #[test]
    fn test_data_tampering() {
        let mut blockchain = original_chain().unwrap();
        blockchain.chain[1].data = CHANGED.into();
        assert_failure(&blockchain, 1, "저장된 해시");
    }

    #[test]
    fn test_hash_only_tampering() {
        let mut blockchain = original_chain().unwrap();
        let block = &mut blockchain.chain[1];
        block.data = CHANGED.into();
        block.hash = block.calculate_hash();
        assert_failure(&blockchain, 2, "prev_hash");
    }

    #[test]
    fn test_broken_prev_hash() {
        let mut blockchain = original_chain().unwrap();
        let block = &mut blockchain.chain[3];
        block.prev_hash = "f".repeat(64);
        block.mine(2).unwrap();
        assert_failure(&blockchain, 3, "prev_hash");
    }

    #[test]
    fn test_insufficient_proof_of_work() {
        let mut blockchain = original_chain().unwrap();
        let block = &mut blockchain.chain[3];
        block.nonce = (0..MAX_ATTEMPTS)
            .find(|&nonce| !block.hash_at(nonce).starts_with("00"))
            .unwrap();
        block.hash = block.calculate_hash();
        assert_failure(&blockchain, 3, "난이도 2");
    }

    #[test]
    fn test_deterministic_hash() {
        let expected = "0414789d2d2ba97d1aed51990efedec5a93cec3dbff604e57f3fe1a455d42e03";
        let mut first = Block::new(1, RECORDS[0], ZERO_HASH);
        let mut second = Block::new(1, RECORDS[0], ZERO_HASH);
        first.nonce = 7;
        second.nonce = 7;
        assert_eq!(first.calculate_hash(), expected);
        assert_eq!(second.calculate_hash(), expected);
        first.hash = "저장된 해시 자체는 계산에 넣지 않습니다.".into();
        assert_eq!(first.calculate_hash(), expected);
    }

    #[test]
    fn test_genesis_tampering() {
        let mut blockchain = original_chain().unwrap();
        blockchain.chain[0].data = "첫 블록도 몰래 바꿈".into();
        assert_failure(&blockchain, 0, "저장된 해시");
    }

    #[test]
    fn test_remining_all_changed_blocks() {
        let mut blockchain = original_chain().unwrap();
        blockchain.chain[1].data = CHANGED.into();
        blockchain.remine_from_one().unwrap();
        assert_eq!(blockchain.validate(), Ok(()));
        assert_eq!(blockchain.chain[1].data, CHANGED);
    }

    #[test]
    fn test_mining_starts_at_zero_and_finds_first_match() {
        let mut block = Block::new(1, "채굴 순서 확인", ZERO_HASH);
        block.nonce = 999;
        block.mine(2).unwrap();
        let found_nonce = block.nonce;
        let found_hash = block.hash.clone();

        for nonce in 0..found_nonce {
            block.nonce = nonce;
            assert!(!block.calculate_hash().starts_with("00"));
        }
        block.nonce = found_nonce;
        assert_eq!(block.calculate_hash(), found_hash);
        assert!(found_hash.starts_with("00"));
    }

    // 제공된 Python 원문에는 이름이 있는 시험이 9개다.
    // 열 번째 시험은 원문의 난이도 검사와 양쪽 경계를 확인한다.
    #[test]
    fn test_invalid_difficulty() {
        assert!(check_difficulty(0).is_ok());
        assert!(check_difficulty(64).is_ok());
        let mut block = Block::new(1, RECORDS[0], ZERO_HASH);
        let before = block.clone();

        for difficulty in [-1, 65] {
            assert!(Blockchain::new(difficulty).is_err());
            assert!(block.mine(difficulty).is_err());
            assert_eq!(block, before);
        }
    }

    #[test]
    fn test_nonce_cap() {
        assert_eq!(MAX_ATTEMPTS, 16_777_216);
        let mut block = Block::new(1, "채굴 순서 확인", ZERO_HASH);
        block.mine(2).unwrap();
        let mined = block.clone();

        block.nonce = 999;
        block.hash = block.calculate_hash();
        let before = block.clone();

        assert!(block.mine_with_limit(0, 0).is_err());
        assert_eq!(block, before);
        assert!(block.mine_with_limit(0, MAX_ATTEMPTS + 1).is_err());
        assert_eq!(block, before);

        // 정답 nonce 직전까지 허용하면 실패하고, 한 번 더 허용하면 성공한다.
        assert!(block.mine_with_limit(2, mined.nonce).is_err());
        assert_eq!(block, before);
        block.mine_with_limit(2, mined.nonce + 1).unwrap();
        assert_eq!(block, mined);

        block.mine_with_limit(0, 1).unwrap();
        assert_eq!(block.nonce, 0);
        assert_eq!(block.hash, block.calculate_hash());
    }

    #[test]
    fn test_json_escaping() {
        assert_eq!(quote(""), r#""""#);
        assert_eq!(quote("\"\\/\u{08}\u{0c}\n\r\t"), r#""\"\\/\b\f\n\r\t""#);
        assert_eq!(
            quote("\0\u{01}\u{1f} ~\u{7f}\u{80}"),
            r#""\u0000\u0001\u001f ~\u007f\u0080""#
        );
        assert_eq!(
            quote("영희→철수 5개"),
            r#""\uc601\ud76c\u2192\ucca0\uc218 5\uac1c""#
        );
        assert_eq!(
            quote("😀\u{10000}\u{10ffff}"),
            r#""\ud83d\ude00\ud800\udc00\udbff\udfff""#
        );
    }
}
