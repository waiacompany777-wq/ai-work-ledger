use anyhow::{Context, Result, ensure};
use num_bigint::BigUint;
use serde_json::Value;

use crate::ledger;

fn chain(doc: &Value) -> Result<(&Value, &[Value])> {
    let envelope = doc.as_object().context("expected history object")?;
    ensure!(
        envelope
            .keys()
            .all(|key| matches!(key.as_str(), "ledger" | "blocks" | "work_id")),
        "unexpected history field"
    );

    let meta = envelope.get("ledger").context("missing ledger")?;
    let fields = meta
        .as_object()
        .context("expected ledger metadata object")?;
    ensure!(
        fields.len() == 3
            && fields.contains_key("chain_id")
            && fields.contains_key("settings")
            && fields.contains_key("genesis"),
        "invalid ledger metadata fields"
    );

    let blocks = envelope
        .get("blocks")
        .and_then(Value::as_array)
        .context("expected blocks array")?;
    ensure!(!blocks.is_empty(), "missing genesis block");

    Ok((meta, blocks.as_slice()))
}

fn replay_work(meta: &Value, blocks: &[Value], now: u64) -> Result<BigUint> {
    let state = ledger::replay(meta, blocks, now)?;
    let decimal = state
        .get("cumulative_work")
        .and_then(Value::as_str)
        .context("missing decimal cumulative_work in replay state")?;

    ensure!(
        !decimal.is_empty() && decimal.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid cumulative_work"
    );

    decimal
        .parse::<BigUint>()
        .context("cannot parse cumulative_work")
}

/// Adopt a fully validated, strictly heavier extension of the current history.
///
/// Both histories are replayed independently at the same validation time.
/// Existing blocks, including genesis, must match exactly. Reorganizations
/// and peer-supplied work estimates are outside this operation.
pub fn adopt(current: &mut Value, candidate: &Value, now: u64) -> Result<()> {
    let (current_meta, current_blocks) = chain(current).context("invalid current history")?;
    let (candidate_meta, candidate_blocks) =
        chain(candidate).context("invalid candidate history")?;

    ensure!(current_meta == candidate_meta, "ledger metadata mismatch");

    let current_work =
        replay_work(current_meta, current_blocks, now).context("current replay failed")?;
    let candidate_work =
        replay_work(candidate_meta, candidate_blocks, now).context("candidate replay failed")?;

    ensure!(
        candidate_blocks.len() > current_blocks.len(),
        "candidate does not extend the current height"
    );
    ensure!(
        candidate_blocks.starts_with(current_blocks),
        "candidate diverges from the current history"
    );
    ensure!(
        candidate_work > current_work,
        "candidate cumulative work is not strictly greater"
    );

    // Prepare the complete replacement before changing any current field.
    // Keep the original metadata and discard both selection hints.
    let replacement = Value::Array(candidate_blocks.to_vec());
    let envelope = current
        .as_object_mut()
        .context("invalid current history object")?;
    envelope.insert("blocks".to_owned(), replacement);
    envelope.remove("work_id");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire;
    use anyhow::anyhow;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::thread;
    use std::time::Duration;

    const HISTORY: &[u8] = include_bytes!("../../fixtures-join/history.json");
    const PREFIX: &[u8] = include_bytes!("../../fixtures-join/prefix.json");
    const FORK: &[u8] = include_bytes!("../../fixtures-join/fork.json");

    // Fixed synthetic validation time, 2100-01-01 UTC.
    const NOW: u64 = 4_102_444_800;
    const MAX_PAYLOAD: usize = 4 * 1024 * 1024;
    const HEADER_LEN: usize = 4;
    const MAX_FRAME: usize = HEADER_LEN + MAX_PAYLOAD;
    const TIMEOUT: Duration = Duration::from_secs(5);

    fn fixture(raw: &[u8]) -> Result<Value> {
        let doc = wire::parse(raw)?;
        let (meta, blocks) = chain(&doc)?;
        ledger::replay(meta, blocks, NOW)?;
        Ok(doc)
    }

    fn blocks_mut(doc: &mut Value) -> Result<&mut Vec<Value>> {
        doc.get_mut("blocks")
            .and_then(Value::as_array_mut)
            .context("fixture has no blocks array")
    }

    fn rejected_unchanged(current: &mut Value, candidate: &Value) {
        let before = current.clone();
        let result = adopt(current, candidate, NOW);
        assert!(result.is_err(), "unexpected adoption");
        assert_eq!(*current, before, "rejection changed current history");
    }

    // Test-only framing: a big-endian u32 byte count, one strict JSON
    // document, then EOF. This is a synthetic transport, not a node protocol.
    fn frame(doc: &Value) -> Result<Vec<u8>> {
        let payload = wire::canonical(doc);
        ensure!(
            !payload.is_empty() && payload.len() <= MAX_PAYLOAD,
            "payload outside test bounds"
        );

        let length = u32::try_from(payload.len())?;
        let capacity = HEADER_LEN
            .checked_add(payload.len())
            .context("frame length overflow")?;
        let mut bytes = Vec::with_capacity(capacity);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&payload);
        Ok(bytes)
    }

    fn decode_frame(bytes: &[u8]) -> Result<Value> {
        ensure!(bytes.len() <= MAX_FRAME, "oversized frame");

        let header: [u8; HEADER_LEN] = bytes
            .get(..HEADER_LEN)
            .context("incomplete frame header")?
            .try_into()?;
        let length = usize::try_from(u32::from_be_bytes(header))?;
        ensure!(
            length > 0 && length <= MAX_PAYLOAD,
            "invalid declared payload length"
        );

        let body = bytes.get(HEADER_LEN..).context("missing frame body")?;
        ensure!(body.len() == length, "incomplete frame or trailing bytes");
        wire::parse(body)
    }

    // The runner owns both endpoints. No address, port, executable or
    // connection target is accepted from the caller or the fixture.
    fn loopback(bytes: &[u8]) -> Result<Vec<u8>> {
        ensure!(bytes.len() <= MAX_FRAME, "oversized outbound frame");

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?;
        ensure!(
            matches!(
                address,
                SocketAddr::V4(addr)
                    if *addr.ip() == Ipv4Addr::LOCALHOST && addr.port() != 0
            ),
            "unexpected listener address"
        );

        let mut sender = TcpStream::connect_timeout(&address, TIMEOUT)?;
        let sender_address = sender.local_addr()?;
        ensure!(
            matches!(
                sender_address,
                SocketAddr::V4(addr)
                    if *addr.ip() == Ipv4Addr::LOCALHOST && addr.port() != 0
            ),
            "unexpected sender address"
        );
        ensure!(sender.peer_addr()? == address, "unexpected sender peer");

        // connect_timeout has completed the local connection. Never wait
        // indefinitely for a connection if the listener queue is empty.
        listener.set_nonblocking(true)?;
        let started = std::time::Instant::now();
        let (receiver, peer) = loop {
            ensure!(started.elapsed() < TIMEOUT, "loopback accept timed out");
            match listener.accept() {
                Ok(connection) => break connection,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => return Err(error.into()),
            }
        };
        drop(listener);

        ensure!(peer == sender_address, "unexpected incoming connection");
        ensure!(
            receiver.local_addr()? == address && receiver.peer_addr()? == sender_address,
            "loopback endpoint mismatch"
        );

        sender.set_write_timeout(Some(TIMEOUT))?;
        receiver.set_nonblocking(false)?;
        receiver.set_read_timeout(Some(TIMEOUT))?;

        let read_limit = MAX_FRAME.checked_add(1).context("read limit overflow")?;
        let read_limit = u64::try_from(read_limit)?;

        thread::scope(|scope| -> Result<Vec<u8>> {
            let writer = scope.spawn(move || -> std::io::Result<()> {
                sender.write_all(bytes)?;
                sender.shutdown(Shutdown::Write)
            });

            let mut incoming = Vec::new();
            let mut bounded = receiver.take(read_limit);
            let read_result = bounded.read_to_end(&mut incoming);
            drop(bounded);

            writer
                .join()
                .map_err(|_| anyhow!("loopback writer panicked"))??;
            read_result?;

            ensure!(incoming.len() <= MAX_FRAME, "oversized inbound frame");
            Ok(incoming)
        })
    }

    fn receive_and_adopt(current: &mut Value, outbound: &[u8]) -> Result<()> {
        let received = loopback(outbound)?;
        let candidate = decode_frame(&received)?;
        adopt(current, &candidate, NOW)
    }

    #[test]
    fn python_history_extends_prefix_over_loopback() -> Result<()> {
        let mut current = fixture(PREFIX)?;
        let mut candidate = fixture(HISTORY)?;

        let (old_meta, old_blocks) = chain(&current)?;
        let (new_meta, new_blocks) = chain(&candidate)?;
        assert_eq!(old_meta, new_meta);
        assert_eq!(old_blocks.first(), new_blocks.first());
        assert!(new_blocks.len() > old_blocks.len());
        assert!(new_blocks.starts_with(old_blocks));

        let original_meta = old_meta.clone();
        let original_genesis = old_blocks.first().context("missing genesis")?.clone();
        let original_blocks = old_blocks.to_vec();
        let expected_blocks = new_blocks.to_vec();

        let old_work = replay_work(old_meta, old_blocks, NOW)?;
        let new_work = replay_work(new_meta, new_blocks, NOW)?;
        assert!(new_work > old_work);

        current["work_id"] = json!("old-selection");
        candidate["work_id"] = json!("peer-selection");
        let candidate_before = candidate.clone();

        receive_and_adopt(&mut current, &frame(&candidate)?)?;

        let (adopted_meta, adopted_blocks) = chain(&current)?;
        assert_eq!(adopted_meta, &original_meta);
        assert_eq!(adopted_blocks.first(), Some(&original_genesis));
        assert!(adopted_blocks.starts_with(&original_blocks));
        assert_eq!(adopted_blocks, expected_blocks.as_slice());
        assert_eq!(replay_work(adopted_meta, adopted_blocks, NOW)?, new_work);
        assert!(current.get("work_id").is_none());
        assert_eq!(candidate, candidate_before);

        Ok(())
    }

    #[test]
    fn same_height_shorter_and_repeated_delivery_are_rejected() -> Result<()> {
        let prefix = fixture(PREFIX)?;
        let history = fixture(HISTORY)?;
        let mut current = prefix.clone();

        current["work_id"] = json!("keep-on-rejection");
        rejected_unchanged(&mut current, &prefix);

        let outbound = frame(&history)?;
        receive_and_adopt(&mut current, &outbound)?;

        current["work_id"] = json!("keep-on-repeat");
        let before = current.clone();
        assert!(receive_and_adopt(&mut current, &outbound).is_err());
        assert_eq!(current, before);

        rejected_unchanged(&mut current, &prefix);
        Ok(())
    }

    #[test]
    fn independently_valid_forks_cannot_replace_existing_blocks() -> Result<()> {
        let history = fixture(HISTORY)?;
        let fork = fixture(FORK)?;

        let (history_meta, history_blocks) = chain(&history)?;
        let (fork_meta, fork_blocks) = chain(&fork)?;
        assert_eq!(history_meta, fork_meta);
        assert_eq!(history_blocks.first(), fork_blocks.first());

        let divergence = history_blocks
            .iter()
            .zip(fork_blocks)
            .position(|(left, right)| left != right)
            .context("fork fixture has no divergent block")?;
        assert!(divergence > 0);

        let divergent_len = divergence
            .checked_add(1)
            .context("divergent height overflow")?;
        let mut left = history.clone();
        let mut right = fork.clone();
        blocks_mut(&mut left)?.truncate(divergent_len);
        blocks_mut(&mut right)?.truncate(divergent_len);

        let (left_meta, left_blocks) = chain(&left)?;
        let (right_meta, right_blocks) = chain(&right)?;
        ledger::replay(left_meta, left_blocks, NOW)?;
        ledger::replay(right_meta, right_blocks, NOW)?;
        assert_eq!(left_blocks.len(), right_blocks.len());
        assert_ne!(left_blocks, right_blocks);

        rejected_unchanged(&mut left, &right);
        rejected_unchanged(&mut right, &left);

        // A longer branch must also fail even when it has more work.
        if history_blocks.len() > divergent_len {
            let (meta, blocks) = chain(&right)?;
            let branch_work = replay_work(meta, blocks, NOW)?;
            let history_work = replay_work(history_meta, history_blocks, NOW)?;
            if history_work > branch_work {
                assert!(!history_blocks.starts_with(blocks));
            }
            rejected_unchanged(&mut right, &history);
        }
        if fork_blocks.len() > divergent_len {
            let (meta, blocks) = chain(&left)?;
            let branch_work = replay_work(meta, blocks, NOW)?;
            let fork_work = replay_work(fork_meta, fork_blocks, NOW)?;
            if fork_work > branch_work {
                assert!(!fork_blocks.starts_with(blocks));
            }
            rejected_unchanged(&mut left, &fork);
        }

        let mut full_history = history.clone();
        let mut full_fork = fork.clone();
        rejected_unchanged(&mut full_history, &fork);
        rejected_unchanged(&mut full_fork, &history);

        Ok(())
    }

    #[test]
    fn corrupted_middle_and_discontinuous_extension_are_rejected() -> Result<()> {
        let history = fixture(HISTORY)?;
        let mut current = history.clone();
        blocks_mut(&mut current)?.truncate(1);
        current["work_id"] = json!("preserve");
        let (meta, blocks) = chain(&current)?;
        ledger::replay(meta, blocks, NOW)?;

        let mut corrupted = history.clone();
        let candidate_blocks = blocks_mut(&mut corrupted)?;
        ensure!(
            candidate_blocks.len() >= 3,
            "history fixture needs a middle block"
        );
        let middle = candidate_blocks.len() / 2;
        let genesis = candidate_blocks.first().context("missing genesis")?.clone();
        let block = candidate_blocks
            .get_mut(middle)
            .context("missing middle block")?;
        *block = genesis;

        let (candidate_meta, candidate_blocks) = chain(&corrupted)?;
        assert!(candidate_blocks.starts_with(blocks));
        assert!(ledger::replay(candidate_meta, candidate_blocks, NOW).is_err());

        let before = current.clone();
        assert!(receive_and_adopt(&mut current, &frame(&corrupted)?).is_err());
        assert_eq!(current, before);

        let mut gap = history.clone();
        blocks_mut(&mut gap)?.remove(middle);
        let (gap_meta, gap_blocks) = chain(&gap)?;
        assert!(ledger::replay(gap_meta, gap_blocks, NOW).is_err());
        rejected_unchanged(&mut current, &gap);

        Ok(())
    }

    #[test]
    fn metadata_and_genesis_mismatches_leave_current_untouched() -> Result<()> {
        let mut current = fixture(PREFIX)?;
        let history = fixture(HISTORY)?;
        current["work_id"] = json!("preserve");

        let mut changed_settings = history.clone();
        changed_settings
            .get_mut("ledger")
            .and_then(|meta| meta.get_mut("settings"))
            .and_then(Value::as_object_mut)
            .context("missing settings object")?
            .insert("synthetic_config_mismatch".to_owned(), json!(true));
        rejected_unchanged(&mut current, &changed_settings);

        let mut changed_chain = history.clone();
        changed_chain["ledger"]["chain_id"] = json!("different-synthetic-chain");
        assert_ne!(
            changed_chain["ledger"]["chain_id"],
            current["ledger"]["chain_id"]
        );
        rejected_unchanged(&mut current, &changed_chain);

        let mut changed_meta_genesis = history.clone();
        changed_meta_genesis["ledger"]["genesis"] = Value::Null;
        assert_ne!(
            changed_meta_genesis["ledger"]["genesis"],
            current["ledger"]["genesis"]
        );
        rejected_unchanged(&mut current, &changed_meta_genesis);

        let mut changed_block_genesis = history.clone();
        let first = blocks_mut(&mut changed_block_genesis)?
            .first_mut()
            .context("missing genesis block")?;
        *first = Value::Null;
        rejected_unchanged(&mut current, &changed_block_genesis);

        Ok(())
    }

    #[test]
    fn invalid_current_history_is_never_repaired_by_adoption() -> Result<()> {
        let history = fixture(HISTORY)?;
        let mut current = fixture(PREFIX)?;
        current["work_id"] = json!("preserve");

        let last = blocks_mut(&mut current)?
            .last_mut()
            .context("missing current tip")?;
        *last = Value::Null;
        let (meta, blocks) = chain(&current)?;
        assert!(ledger::replay(meta, blocks, NOW).is_err());
        rejected_unchanged(&mut current, &history);

        let mut empty = json!({
            "ledger": history.get("ledger").context("missing metadata")?,
            "blocks": [],
            "work_id": "preserve"
        });
        rejected_unchanged(&mut empty, &history);

        Ok(())
    }

    #[test]
    fn incomplete_and_malformed_loopback_frames_are_atomic() -> Result<()> {
        let mut current = fixture(PREFIX)?;
        current["work_id"] = json!("preserve");
        let history = fixture(HISTORY)?;
        let outbound = frame(&history)?;
        let last = outbound.len().checked_sub(1).context("empty frame")?;

        for cut in [0, 1, 3, HEADER_LEN, outbound.len() / 2, last] {
            let partial = outbound.get(..cut).context("invalid frame cut")?;
            let before = current.clone();
            assert!(
                receive_and_adopt(&mut current, partial).is_err(),
                "accepted truncated frame at byte {cut}"
            );
            assert_eq!(current, before);
        }

        let oversized = u32::try_from(
            MAX_PAYLOAD
                .checked_add(1)
                .context("payload bound overflow")?,
        )?
        .to_be_bytes();

        let zero = 0_u32.to_be_bytes();
        let malformed = [0_u8, 0, 0, 1, b'{'];
        let trailing = [0_u8, 0, 0, 2, b'{', b'}', b'x'];

        for invalid in [
            oversized.as_slice(),
            zero.as_slice(),
            malformed.as_slice(),
            trailing.as_slice(),
        ] {
            let before = current.clone();
            assert!(receive_and_adopt(&mut current, invalid).is_err());
            assert_eq!(current, before);
        }

        // A failed transfer must not poison a later complete delivery.
        receive_and_adopt(&mut current, &outbound)?;
        assert_eq!(chain(&current)?.1, chain(&history)?.1);
        Ok(())
    }

    #[test]
    fn strict_wire_parsing_rejects_duplicate_fields_over_loopback() -> Result<()> {
        let mut current = fixture(PREFIX)?;
        let before = current.clone();
        let payload = br#"{"ledger":{},"blocks":[],"blocks":[]}"#;
        let mut outbound = u32::try_from(payload.len())?.to_be_bytes().to_vec();
        outbound.extend_from_slice(payload);

        let received = loopback(&outbound)?;
        assert!(decode_frame(&received).is_err());
        assert!(receive_and_adopt(&mut current, &outbound).is_err());
        assert_eq!(current, before);
        Ok(())
    }

    #[test]
    fn peer_supplied_work_and_unexpected_fields_are_rejected() -> Result<()> {
        let mut current = fixture(PREFIX)?;
        let mut candidate = fixture(HISTORY)?;
        candidate["cumulative_work"] = json!("9999999999999999999999999999999999999999");
        rejected_unchanged(&mut current, &candidate);

        let mut extra_meta = fixture(HISTORY)?;
        extra_meta["ledger"]["unexpected"] = json!(true);
        rejected_unchanged(&mut current, &extra_meta);

        for malformed in [
            Value::Null,
            json!({}),
            json!({"ledger": {}, "blocks": []}),
            json!({"ledger": null, "blocks": [null]}),
            json!({"ledger": current.get("ledger"), "blocks": null}),
            json!({"ledger": current.get("ledger"), "blocks": []}),
        ] {
            rejected_unchanged(&mut current, &malformed);
        }

        Ok(())
    }
}
