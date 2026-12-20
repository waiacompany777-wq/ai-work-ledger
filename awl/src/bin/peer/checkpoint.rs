use super::data;
use anyhow::{Context, Result, anyhow, ensure};
use awl::{ledger, wire};
use serde_json::{Value, json};
use std::path::Path;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum Reference {
    #[default]
    None,
    Matched,
    Missing,
    TipMismatch,
    DigestMismatch,
    Unchecked,
}

impl Reference {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Matched => "matched",
            Self::Missing => "missing",
            Self::TipMismatch => "tip_mismatch",
            Self::DigestMismatch => "digest_mismatch",
            Self::Unchecked => "unchecked",
        }
    }

    pub(crate) fn blocked(self) -> bool {
        !matches!(self, Self::None | Self::Matched)
    }
}

#[derive(Clone)]
struct Pin {
    height: usize,
    tip_hash: String,
    state_sha256: String,
}

fn checked_height(height: u64) -> Result<usize> {
    ensure!(
        (32..=1024).contains(&height) && height % 32 == 0,
        "invalid checkpoint height"
    );
    Ok(usize::try_from(height)?)
}

fn hash(value: &Value) -> Result<&str> {
    ensure!(wire::is_hex(value, 64), "invalid checkpoint hash");
    let text = value.as_str().context("invalid checkpoint hash")?;
    ensure!(
        text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "checkpoint hash must be lowercase hexadecimal"
    );
    Ok(text)
}

impl Pin {
    fn parse(value: &Value) -> Result<Self> {
        data::fields(value, &["height", "tip_hash", "state_sha256"])?;
        let height = value["height"]
            .as_u64()
            .context("invalid checkpoint height")?;
        Ok(Self {
            height: checked_height(height)?,
            tip_hash: hash(&value["tip_hash"])?.to_owned(),
            state_sha256: hash(&value["state_sha256"])?.to_owned(),
        })
    }

    fn compute(
        current: &Value,
        height: usize,
        expected_tip: Option<&str>,
        now: u64,
    ) -> Result<Self, Reference> {
        let history = &current["history"];
        let blocks = history["blocks"].as_array().ok_or(Reference::Unchecked)?;
        let prefix = blocks.get(..=height).ok_or(Reference::Missing)?;
        let tip = prefix.last().ok_or(Reference::Unchecked)?;
        let tip_hash = hash(&tip["hash"]).map_err(|_| Reference::Unchecked)?;

        if expected_tip.is_some_and(|expected| expected != tip_hash) {
            return Err(Reference::TipMismatch);
        }

        // Replay only the requested prefix, including genesis. The ledger
        // enforces its own input and output budgets independently of the vault.
        let state_sha256 = ledger::peer_checkpoint_digest(&history["ledger"], prefix, now)
            .map_err(|_| Reference::Unchecked)?;

        Ok(Self {
            height,
            tip_hash: tip_hash.to_owned(),
            state_sha256,
        })
    }

    fn compare(&self, current: &Value, now: u64) -> Reference {
        match Self::compute(current, self.height, Some(&self.tip_hash), now) {
            Ok(actual) if actual.state_sha256 == self.state_sha256 => Reference::Matched,
            Ok(_) => Reference::DigestMismatch,
            Err(status) => status,
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct Guard {
    pin: Option<Pin>,
    startup: Reference,
}

impl Guard {
    pub(crate) fn load(path: Option<&Path>, current: &Value, now: u64) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };

        // Only the operator supplies this path. Read it once, before serving
        // requests, and retain the parsed values for subsequent rechecks.
        Self::from_value(&data::read(path)?, current, now)
    }

    pub(super) fn from_value(value: &Value, current: &Value, now: u64) -> Result<Self> {
        let pin = Pin::parse(value)?;
        let startup = pin.compare(current, now);
        Ok(Self {
            pin: Some(pin),
            startup,
        })
    }

    pub(crate) fn reference(&self) -> Reference {
        self.startup
    }

    pub(crate) fn recheck(&self, current: &Value, now: u64) -> Reference {
        match &self.pin {
            Some(pin) => pin.compare(current, now),
            None => Reference::None,
        }
    }
}

pub(crate) fn export(current: &Value, height: u64, now: u64) -> Result<Value> {
    let height = checked_height(height)?;
    let pin = Pin::compute(current, height, None, now)
        .map_err(|status| anyhow!("checkpoint unavailable: {}", status.label()))?;
    Ok(json!({
        "height": pin.height,
        "tip_hash": pin.tip_hash,
        "state_sha256": pin.state_sha256
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_900_000_000;

    fn fixture() -> Result<(Value, Value)> {
        let mut ledger = wire::parse(include_bytes!(
            "../../../../fixtures-checkpoint/ledger.json"
        ))?;
        let fields = ledger.as_object_mut().context("invalid fixture ledger")?;
        fields.remove("format");
        fields.remove("version");

        let blocks = include_bytes!("../../../../fixtures-checkpoint/blocks.jsonl")
            .split_inclusive(|&b| b == b'\n')
            .map(wire::parse)
            .collect::<Result<Vec<_>>>()?;

        // The Python cache body is never an input to reference comparison.
        let first = include_bytes!("../../../../fixtures-checkpoint/verified_state.json")
            .split(|&b| b == b'\n')
            .next()
            .context("missing fixture header")?;
        let header = wire::parse(first)?;
        let reference = json!({
            "height": header["height"],
            "tip_hash": header["tip_hash"],
            "state_sha256": header["state_sha256"]
        });
        let current = json!({
            "history": {"ledger": ledger, "blocks": blocks}
        });
        Ok((current, reference))
    }

    fn flip(value: &Value) -> Value {
        let mut text = value.as_str().unwrap().to_owned();
        let replacement = if text.starts_with('0') { "1" } else { "0" };
        text.replace_range(..1, replacement);
        Value::String(text)
    }

    #[test]
    fn strict_reference_schema_and_height() -> Result<()> {
        let valid = json!({
            "height": 32,
            "tip_hash": "a".repeat(64),
            "state_sha256": "0".repeat(64)
        });
        Pin::parse(&valid)?;
        let mut upper = valid.clone();
        upper["height"] = json!(1024);
        Pin::parse(&upper)?;

        for height in [
            json!(0),
            json!(-32),
            json!(31),
            json!(33),
            json!(1056),
            json!(32.0),
            json!("32"),
            json!(true),
            Value::Null,
        ] {
            let mut bad = valid.clone();
            bad["height"] = height;
            assert!(Pin::parse(&bad).is_err());
        }

        for key in ["tip_hash", "state_sha256"] {
            for invalid in [
                json!("A".repeat(64)),
                json!("g".repeat(64)),
                json!("a".repeat(63)),
                json!("a".repeat(65)),
                json!(123),
                Value::Null,
            ] {
                let mut bad = valid.clone();
                bad[key] = invalid;
                assert!(Pin::parse(&bad).is_err());
            }
        }

        for key in ["height", "tip_hash", "state_sha256"] {
            let mut bad = valid.clone();
            bad.as_object_mut().unwrap().remove(key);
            assert!(Pin::parse(&bad).is_err());
        }

        for key in ["path", "format", "version", "body"] {
            let mut bad = valid.clone();
            bad[key] = json!("unexpected");
            assert!(Guard::from_value(&bad, &json!({}), NOW).is_err());
        }
        assert!(Pin::parse(&json!([])).is_err());
        assert!(Guard::load(Some(Path::new("")), &json!({}), NOW).is_err());
        Ok(())
    }

    #[test]
    fn export_matches_python_header_and_ignores_later_blocks() -> Result<()> {
        let (mut current, reference) = fixture()?;
        assert_eq!(reference["height"], 32);
        assert_eq!(export(&current, 32, NOW)?, reference);

        let guard = Guard::from_value(&reference, &current, NOW)?;
        assert_eq!(guard.reference().label(), "matched");
        assert!(!guard.reference().blocked());
        assert_eq!(guard.recheck(&current, NOW).label(), "matched");

        // Isolate prefix selection from validation of the enclosing vault.
        current["history"]["blocks"]
            .as_array_mut()
            .unwrap()
            .truncate(33);
        assert_eq!(export(&current, 32, NOW)?, reference);
        assert_eq!(guard.recheck(&current, NOW).label(), "matched");

        for height in [0, 31, 33, 64, 1056, u64::MAX] {
            assert!(export(&current, height, NOW).is_err());
        }
        Ok(())
    }

    #[test]
    fn comparison_distinguishes_missing_tip_digest_and_replay_failure() -> Result<()> {
        let (current, reference) = fixture()?;

        let absent = Guard::load(None, &current, NOW)?;
        assert_eq!(absent.reference().label(), "none");
        assert!(!absent.reference().blocked());
        assert_eq!(absent.recheck(&current, NOW).label(), "none");

        let mut short = current.clone();
        short["history"]["blocks"]
            .as_array_mut()
            .unwrap()
            .truncate(32);
        let missing = Guard::from_value(&reference, &short, NOW)?;
        assert_eq!(missing.reference().label(), "missing");
        assert!(missing.reference().blocked());
        assert!(export(&short, 32, NOW).is_err());

        // A later successful comparison cannot replace the startup decision.
        assert_eq!(missing.recheck(&current, NOW).label(), "matched");
        assert_eq!(missing.reference().label(), "missing");
        assert!(missing.reference().blocked());

        for (key, label) in [
            ("tip_hash", "tip_mismatch"),
            ("state_sha256", "digest_mismatch"),
        ] {
            let mut bad = reference.clone();
            bad[key] = flip(&reference[key]);
            let guard = Guard::from_value(&bad, &current, NOW)?;
            assert_eq!(guard.reference().label(), label);
            assert!(guard.reference().blocked());
            assert_eq!(guard.recheck(&current, NOW).label(), label);
        }

        let healthy = Guard::from_value(&reference, &current, NOW)?;
        let mut oversized = current;
        oversized["history"]["ledger"]["padding"] = json!("x".repeat(4 * 1024 * 1024));
        let unchecked = Guard::from_value(&reference, &oversized, NOW)?;
        assert_eq!(unchecked.reference().label(), "unchecked");
        assert!(unchecked.reference().blocked());
        assert!(export(&oversized, 32, NOW).is_err());
        assert_eq!(healthy.recheck(&oversized, NOW).label(), "unchecked");
        assert_eq!(healthy.reference().label(), "matched");

        oversized["history"]["ledger"]["padding"] =
            Value::String("x".repeat(wire::PEER_STATE_LIMIT));
        let over_limit = Guard::from_value(&reference, &oversized, NOW)?;
        assert_eq!(over_limit.reference().label(), "unchecked");
        assert!(over_limit.reference().blocked());
        assert!(export(&oversized, 32, NOW).is_err());
        assert!(healthy.recheck(&oversized, NOW).blocked());
        assert_eq!(healthy.reference().label(), "matched");
        Ok(())
    }
}
