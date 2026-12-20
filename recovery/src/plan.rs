use anyhow::{Context, Result, ensure};
use awl::{store, wire};
use serde_json::json;

/// Independently trusted identity and final block of one complete ledger image.
#[derive(Clone, Debug)]
pub struct Pin {
    pub chain: String,
    pub genesis: String,
    pub height: u64,
    pub tip: String,
}

/// A validated transition retaining the exact authorized bytes for recovery.
#[derive(Clone)]
pub struct Plan {
    pub(crate) chain: String,
    pub(crate) settings: Vec<u8>,
    pub(crate) before: Vec<u8>,
    pub(crate) after: Vec<u8>,
    pub(crate) cut: usize,
    pub(crate) undo: Option<Vec<u8>>,
}

impl Plan {
    /// Validate both images against independently supplied pins before deriving undo.
    /// The caller must retain trusted inputs independently of the mutable store.
    pub fn new(
        settings: &[u8],
        before: &[u8],
        after: &[u8],
        old: &Pin,
        new: &Pin,
        now: u64,
    ) -> Result<Self> {
        ensure!(
            old.chain == new.chain && old.genesis == new.genesis,
            "chain mismatch"
        );
        for (rows, pin, label) in [(before, old, "PRE"), (after, new, "POST")] {
            store::import(
                settings,
                rows,
                &pin.chain,
                &pin.genesis,
                pin.height,
                &pin.tip,
                now,
            )
            .with_context(|| format!("invalid {label} image"))?;
        }
        ensure!(
            before != after && !old.tip.eq_ignore_ascii_case(&new.tip),
            "unchanged tip"
        );

        let (mut cut, mut edge_offset, mut fork_height) = (0usize, 0usize, 0usize);
        let left = before.split_inclusive(|&b| b == b'\n');
        let right = after.split_inclusive(|&b| b == b'\n');
        for (index, (a, b)) in left.zip(right).enumerate() {
            if a != b {
                break;
            }
            edge_offset = cut;
            cut = cut.checked_add(a.len()).context("prefix offset overflow")?;
            fork_height = index;
        }
        ensure!(cut > 0, "genesis bytes differ");
        ensure!(
            before[..cut] == after[..cut] && wire::sha(&before[..cut]) == wire::sha(&after[..cut]),
            "common prefix mismatch"
        );

        let undo = if cut == before.len() && old.height.checked_add(1) == Some(new.height) {
            None
        } else {
            let body = &before[cut..];
            let mut bytes = wire::canonical(&json!({
                "format": "ai-work-ledger-undo",
                "version": 1,
                "fork_height": fork_height,
                "cut": cut,
                "old_size": before.len(),
                "edge_offset": edge_offset,
                "edge_sha256": wire::sha(&before[edge_offset..cut]),
                "body_sha256": wire::sha(body),
            }));
            bytes.push(b'\n');
            ensure!(bytes.len() <= 4096, "oversized undo header");
            bytes.extend_from_slice(body);
            Some(bytes)
        };
        Ok(Self {
            chain: old.chain.clone(),
            settings: settings.to_vec(),
            before: before.to_vec(),
            after: after.to_vec(),
            cut,
            undo,
        })
    }

    /// Accept only exact prefixes reachable during writing or restoration.
    pub(crate) fn reachable(&self, current: &[u8]) -> bool {
        if self.undo.is_none() {
            return current.starts_with(&self.before) && self.after.starts_with(current);
        }
        current.starts_with(&self.before[..self.cut])
            && (self.before.starts_with(current) || self.after.starts_with(current))
    }
}
