#![forbid(unsafe_code)]

//! Offline adapter for immutable ledger inputs.
//!
//! Usage: read_restart issue|load CHAIN GENESIS CURRENT_HEIGHT CURRENT_TIP NOW HEIGHT_OR_DIGEST
//!
//! The caller must independently authenticate the current tip, supply the
//! current clock, and retain the digest from a successful trusted issuance.
//! A digest derived from an untrusted capsule provides no authentication.
//! Simultaneous rollback of the independent evidence is outside this model.
//!
//! Stdin contains three big-endian u32 lengths followed by settings, rows,
//! and capsule bytes in that order. A zero capsule length means absence.

use std::env;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use anyhow::{Result, anyhow, ensure};
use awl::ledger::restart::{Tip, issue, load};

const MAX_SETTINGS: usize = 4096;
const MAX_LEDGER: usize = 4_194_304;
const MAX_CAPSULE: usize = 4_194_304;

struct Frame {
    settings: Vec<u8>,
    rows: Vec<u8>,
    capsule: Vec<u8>,
}

enum Operation<'a> {
    Issue(u64),
    Load(Option<&'a str>),
}

fn decimal(value: &str) -> Result<u64> {
    ensure!(
        !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()),
        "invalid decimal"
    );
    Ok(value.parse()?)
}

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn read_length(input: &mut impl Read) -> Result<usize> {
    let mut bytes = [0_u8; 4];
    input.read_exact(&mut bytes)?;
    Ok(usize::try_from(u32::from_be_bytes(bytes))?)
}

fn read_frame(mut input: impl Read, allow_capsule: bool) -> Result<Frame> {
    let settings_len = read_length(&mut input)?;
    let rows_len = read_length(&mut input)?;
    let capsule_len = read_length(&mut input)?;

    ensure!(settings_len <= MAX_SETTINGS, "settings too large");
    ensure!(
        settings_len
            .checked_add(rows_len)
            .is_some_and(|total| total <= MAX_LEDGER),
        "ledger too large"
    );
    ensure!(capsule_len <= MAX_CAPSULE, "capsule too large");
    ensure!(allow_capsule || capsule_len == 0, "unexpected capsule");

    let mut settings = vec![0_u8; settings_len];
    let mut rows = vec![0_u8; rows_len];
    let mut capsule = vec![0_u8; capsule_len];

    input.read_exact(&mut settings)?;
    input.read_exact(&mut rows)?;
    input.read_exact(&mut capsule)?;

    let mut extra = [0_u8; 1];
    ensure!(input.read(&mut extra)? == 0, "trailing input");

    Ok(Frame {
        settings,
        rows,
        capsule,
    })
}

fn ascii_json(value: &serde_json::Value) -> Result<String> {
    let json = serde_json::to_string(value)?;
    let mut output = String::with_capacity(json.len());

    // Escape UTF-16 code units so supplementary characters become valid
    // JSON surrogate pairs. DEL and all non-ASCII controls are escaped too.
    for unit in json.encode_utf16() {
        match unit {
            0x20..=0x7e => output.push(char::from(unit as u8)),
            _ => write!(&mut output, "\\u{unit:04x}")?,
        }
    }
    Ok(output)
}

fn run() -> Result<()> {
    let args = env::args_os().skip(1);
    ensure!(args.len() == 7, "invalid argument count");

    let args = args
        .map(|arg| arg.into_string().map_err(|_| anyhow!("invalid argument")))
        .collect::<Result<Vec<_>>>()?;

    let [mode, chain, genesis, current_height, current_tip, now, last] = args.as_slice() else {
        return Err(anyhow!("invalid argument count"));
    };

    ensure!(
        !chain.is_empty() && !chain.chars().any(char::is_control),
        "invalid chain"
    );
    ensure!(is_digest(genesis), "invalid genesis");
    ensure!(is_digest(current_tip), "invalid current tip");

    let current = Tip {
        chain,
        genesis,
        height: decimal(current_height)?,
        tip: current_tip,
    };
    let now = decimal(now)?;

    let operation = match mode.as_str() {
        "issue" => {
            let height = decimal(last)?;
            ensure!(
                height > 0 && height % 32 == 0 && height <= current.height,
                "invalid checkpoint height"
            );
            Operation::Issue(height)
        }
        "load" if last == "-" => Operation::Load(None),
        "load" if is_digest(last) => Operation::Load(Some(last.as_str())),
        _ => return Err(anyhow!("invalid operation or digest")),
    };

    let frame = read_frame(io::stdin().lock(), matches!(operation, Operation::Load(_)))?;

    match operation {
        Operation::Issue(height) => {
            let (capsule, digest) = issue(&frame.settings, &frame.rows, &current, height, now)
                .map_err(|_| anyhow!("issuance failed"))?;

            ensure!(
                !capsule.is_empty() && capsule.len() <= MAX_CAPSULE && is_digest(&digest),
                "invalid issuance result"
            );

            let mut stdout = io::stdout().lock();
            stdout.write_all(&capsule)?;
            stdout.flush()?;

            let mut stderr = io::stderr().lock();
            writeln!(stderr, "{digest}")?;
            stderr.flush()?;
        }
        Operation::Load(independent_digest) => {
            let capsule = (!frame.capsule.is_empty()).then_some(frame.capsule.as_slice());
            let report = load(
                &frame.settings,
                &frame.rows,
                &current,
                now,
                capsule,
                independent_digest,
            )
            .map_err(|_| anyhow!("validation failed"))?;

            let output = ascii_json(&serde_json::json!({
                "summary": report.summary,
                "checked": report.checked,
                "reused": report.reused,
            }))?;

            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{output}")?;
            stdout.flush()?;
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn header(settings: u32, rows: u32, capsule: u32) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(12);
        for length in [settings, rows, capsule] {
            bytes.extend_from_slice(&length.to_be_bytes());
        }
        bytes
    }

    #[test]
    fn exact_frame_preserves_binary_payloads() {
        let mut bytes = header(2, 4, 3);
        bytes.extend_from_slice(b"{}");
        bytes.extend_from_slice(b"\0\xff\r\n");
        bytes.extend_from_slice(b"\x80\0\xfe");

        let frame = read_frame(bytes.as_slice(), true).unwrap();
        assert_eq!(frame.settings, b"{}");
        assert_eq!(frame.rows, b"\0\xff\r\n");
        assert_eq!(frame.capsule, b"\x80\0\xfe");
    }

    #[test]
    fn zero_capsule_is_absent_and_allowed_for_issue() {
        let mut bytes = header(2, 1, 0);
        bytes.extend_from_slice(b"{}\n");

        for allow_capsule in [false, true] {
            let frame = read_frame(bytes.as_slice(), allow_capsule).unwrap();
            assert_eq!(frame.settings, b"{}");
            assert_eq!(frame.rows, b"\n");
            assert!(frame.capsule.is_empty());
        }
    }

    #[test]
    fn rejects_every_truncation_of_valid_frame() {
        let mut bytes = header(2, 3, 4);
        bytes.extend_from_slice(b"ab123WXYZ");

        for end in 0..bytes.len() {
            assert!(
                read_frame(&bytes[..end], true).is_err(),
                "accepted truncation at byte {end}"
            );
        }
        assert!(read_frame(bytes.as_slice(), true).is_ok());
    }

    #[test]
    fn rejects_extra_bytes_and_concatenated_frames() {
        let mut bytes = header(1, 1, 0);
        bytes.extend_from_slice(b"ab");

        for extra in [vec![0], vec![b'\n'], header(0, 0, 0)] {
            let mut malformed = bytes.clone();
            malformed.extend_from_slice(&extra);
            assert!(read_frame(malformed.as_slice(), true).is_err());
        }
    }

    #[test]
    fn rejects_invalid_lengths_before_reading_payloads() {
        let settings = MAX_SETTINGS as u32;
        let ledger = MAX_LEDGER as u32;
        let capsule = MAX_CAPSULE as u32;

        for (s, r, c) in [
            (settings + 1, 0, 0),
            (0, ledger + 1, 0),
            (1, ledger, 0),
            (settings, ledger - settings + 1, 0),
            (0, 0, capsule + 1),
            (1, u32::MAX, 0),
            (u32::MAX, 1, 0),
            (0, 0, u32::MAX),
            (u32::MAX, u32::MAX, u32::MAX),
        ] {
            let mut bytes = header(s, r, c);
            bytes.extend_from_slice(b"unread payload");
            let mut input = Cursor::new(bytes);
            assert!(read_frame(&mut input, true).is_err());
            assert_eq!(input.position(), 12);
        }
    }

    #[test]
    fn issue_rejects_capsule_before_reading_payloads() {
        let mut bytes = header(2, 1, 1);
        bytes.extend_from_slice(b"{}\nx");
        let mut input = Cursor::new(bytes);

        assert!(read_frame(&mut input, false).is_err());
        assert_eq!(input.position(), 12);
    }

    #[test]
    fn accepts_exact_size_limits() {
        let mut bytes = header(
            MAX_SETTINGS as u32,
            (MAX_LEDGER - MAX_SETTINGS) as u32,
            MAX_CAPSULE as u32,
        );
        bytes.resize(12 + MAX_LEDGER + MAX_CAPSULE, 0xa5);

        let frame = read_frame(bytes.as_slice(), true).unwrap();
        assert_eq!(frame.settings.len(), MAX_SETTINGS);
        assert_eq!(frame.rows.len(), MAX_LEDGER - MAX_SETTINGS);
        assert_eq!(frame.capsule.len(), MAX_CAPSULE);
    }

    #[test]
    fn decimal_requires_unsigned_ascii_digits_and_u64_range() {
        assert_eq!(decimal("0").unwrap(), 0);
        assert_eq!(decimal("0032").unwrap(), 32);
        assert_eq!(decimal("18446744073709551615").unwrap(), u64::MAX);

        for invalid in [
            "",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1\n",
            "1.0",
            "0x20",
            "１",
            "18446744073709551616",
        ] {
            assert!(decimal(invalid).is_err());
        }
    }

    #[test]
    fn digest_requires_exact_lowercase_hex() {
        assert!(is_digest(&"0123456789abcdef".repeat(4)));
        assert!(!is_digest(&"a".repeat(63)));
        assert!(!is_digest(&"a".repeat(65)));
        assert!(!is_digest(&"A".repeat(64)));
        assert!(!is_digest(&"g".repeat(64)));
        assert!(!is_digest("-"));
        assert!(!is_digest(&format!("{}\n", "a".repeat(63))));
    }

    #[test]
    fn json_is_printable_ascii_and_round_trips() {
        let value = serde_json::json!({
            "summary": {
                "한글": "\0\u{001b}[31m\n\r\t\u{007f}\u{0085}\u{202e}\u{2066}😀",
                "literal": "\\u202e\"quoted\"",
            },
            "checked": 18,
            "reused": 32,
        });

        let rendered = ascii_json(&value).unwrap();
        assert!(rendered.bytes().all(|b| (0x20..=0x7e).contains(&b)));
        assert!(rendered.contains("\\u007f"));
        assert!(rendered.contains("\\u202e"));
        assert!(rendered.contains("\\ud83d\\ude00"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&rendered).unwrap(),
            value
        );
    }
}
