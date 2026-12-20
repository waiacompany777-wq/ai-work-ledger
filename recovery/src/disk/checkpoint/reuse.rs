use super::*;

/// Process-local evidence. No field is reconstructed from the disk cache.
pub struct Checkpoint {
    verified: ledger::VerifiedPrefix,
    settings: Vec<u8>,
    prefix: Vec<u8>,
    expected: Vec<u8>,
    code_tag: String,
    height: u64,
    tip: String,
    now: u64,
}

#[derive(Debug)]
pub struct Replay {
    pub summary: Value,
    pub checked: usize,
    pub reused: u64,
    pub cache_matches: bool,
}

fn pinned_rows<'a>(files: &LockedFiles, plan: &'a Plan) -> Result<&'a [u8]> {
    ensure!(
        !files.entries.contains_key(UNDO) && !files.entries.contains_key(TMP),
        "pending ledger recovery"
    );
    ensure!(
        files.read(SETTINGS, HEADER_LIMIT)? == plan.settings,
        "settings mismatch"
    );
    let rows = files.read(DATA, LIMIT)?;
    ensure!(
        rows.len() <= LIMIT - plan.settings.len(),
        "ledger exceeds 4 MiB"
    );
    if rows == plan.before {
        Ok(&plan.before)
    } else if rows == plan.after {
        Ok(&plan.after)
    } else {
        anyhow::bail!("ledger is neither the trusted PRE nor POST image")
    }
}

// Plan::new already checked the exact document and record limits with store::import.
fn metadata(plan: &Plan) -> Result<Value> {
    let mut meta: Value = serde_json::from_slice(&plan.settings)?;
    ensure!(
        meta["format"].as_str() == Some("ai-work-ledger-chain")
            && meta["version"].as_u64() == Some(1)
            && meta["chain_id"].as_str() == Some(plan.chain.as_str()),
        "invalid pinned metadata"
    );
    let fields = meta.as_object_mut().context("invalid metadata")?;
    fields.remove("format");
    fields.remove("version");
    Ok(meta)
}

fn parse_rows(rows: &[u8]) -> Result<Vec<Value>> {
    ensure!(rows.is_empty() || rows.ends_with(b"\n"), "missing block LF");
    rows.split_inclusive(|&byte| byte == b'\n')
        .map(|line| serde_json::from_slice(line).context("invalid pinned block"))
        .collect()
}

impl Lab {
    pub fn save_checkpoint(
        &self,
        plan: &Plan,
        height: u64,
        code_tag: &str,
        now: u64,
    ) -> Result<Checkpoint> {
        ensure!(self.chain == plan.chain, "wrong ledger chain");
        save_at(self.root.path(), plan, height, code_tag, now)
    }

    pub fn load_checkpoint(
        &self,
        plan: &Plan,
        height: u64,
        code_tag: &str,
        now: u64,
        warm: Option<&Checkpoint>,
    ) -> Result<Replay> {
        ensure!(self.chain == plan.chain, "wrong ledger chain");
        ensure!(
            height >= 32 && height % 32 == 0,
            "invalid checkpoint height"
        );
        ensure!(lower_hex_digest(code_tag), "invalid checkpoint code tag");
        let files = LockedFiles::open(self)?;
        let rows = pinned_rows(&files, plan)?;
        let cache = if files.entries.contains_key(CACHE) && !files.entries.contains_key(CACHE_TMP) {
            Some(files.read(CACHE, LIMIT)?)
        } else {
            None
        };

        let candidate = warm.filter(|handle| {
            handle.height == height
                && handle.code_tag == code_tag
                && handle.now == now
                && handle.settings == plan.settings
                && rows.starts_with(&handle.prefix)
        });
        let hit = candidate.filter(|handle| cache.as_deref() == Some(handle.expected.as_slice()));
        let segment = match hit {
            Some(handle) => &rows[handle.prefix.len()..],
            None => rows,
        };
        let blocks = parse_rows(segment)?;
        let (full_height, full_tip) = match blocks.last() {
            Some(last) => (
                last["index"].as_u64().context("missing pinned height")?,
                last["hash"].as_str().context("missing pinned tip")?,
            ),
            None => {
                // The exact retained prefix is the entire pinned image.
                let handle = hit.context("missing genesis block")?;
                (handle.height, handle.tip.as_str())
            }
        };
        ensure!(height <= full_height, "checkpoint beyond ledger tip");

        let result = if let Some(handle) = hit {
            let (summary, checked) = handle.verified.resume_tail(&blocks, now)?;
            ensure!(checked == blocks.len(), "incomplete suffix replay");
            Replay {
                summary,
                checked,
                reused: height,
                cache_matches: true,
            }
        } else {
            let meta = metadata(plan)?;
            let summary = ledger::replay(&meta, &blocks, now)?;
            let cache_matches = match (cache.as_deref(), candidate) {
                (Some(actual), None) => {
                    let expected = files.reference_inner(plan, height, code_tag, now)?;
                    actual == expected.as_slice()
                }
                // A matching handle already supplied the independent expected
                // bytes. Reaching this branch means they differed or were absent.
                _ => false,
            };
            Replay {
                summary,
                checked: blocks.len().checked_sub(1).context("missing genesis")?,
                reused: 0,
                cache_matches,
            }
        };
        ensure!(
            result.summary["height"].as_u64() == Some(full_height)
                && result.summary["tip"].as_str() == Some(full_tip)
                && result.reused.checked_add(u64::try_from(result.checked)?) == Some(full_height),
            "replay does not match pinned ledger tip"
        );
        files.recheck()?;
        Ok(result)
    }
}

pub(crate) fn save_at(
    root: &Path,
    plan: &Plan,
    height: u64,
    code_tag: &str,
    now: u64,
) -> Result<Checkpoint> {
    let files = LockedFiles::at(root, &plan.chain)?;
    ensure!(
        !(files.entries.contains_key(CACHE) && files.entries.contains_key(CACHE_TMP)),
        "conflicting checkpoint artifacts"
    );
    let rows = pinned_rows(&files, plan)?;
    let expected = files.reference_inner(plan, height, code_tag, now)?;
    let count = usize::try_from(height)?
        .checked_add(1)
        .context("checkpoint height overflow")?;
    let offset = rows
        .split_inclusive(|&byte| byte == b'\n')
        .take(count)
        .map(|line| line.len())
        .sum::<usize>();
    let prefix = &rows[..offset];
    let blocks = parse_rows(prefix)?;
    ensure!(blocks.len() == count, "incomplete checkpoint prefix");
    let meta = metadata(plan)?;
    let verified = ledger::VerifiedPrefix::verify(&meta, &blocks, now)?;
    let tip = blocks
        .last()
        .and_then(|block| block["hash"].as_str())
        .context("missing checkpoint tip")?
        .to_owned();

    publish_cache(files, plan, rows, &expected)?;
    Ok(Checkpoint {
        verified,
        settings: plan.settings.clone(),
        prefix: prefix.to_vec(),
        expected,
        code_tag: code_tag.to_owned(),
        height,
        tip,
        now,
    })
}

fn publish_cache(mut files: LockedFiles, plan: &Plan, rows: &[u8], expected: &[u8]) -> Result<()> {
    // Keep independent copies of the original source identities across every
    // recapture. Only the two cache names may change under this lease.
    let mut fixed = Vec::new();
    for name in [SETTINGS, DATA, LOCK] {
        let st = inspect(&files.disk.dir, name)?.context("missing source file")?;
        unchanged(
            files.entries.get(name).context("missing source identity")?,
            &st,
        )?;
        fixed.push((name, st));
    }

    let verify_step = |view: &LockedFiles, artifact: Option<(&str, &File, &[u8])>| -> Result<()> {
        for (name, original) in &fixed {
            unchanged(
                original,
                view.entries.get(*name).context("source disappeared")?,
            )?;
        }
        ensure!(pinned_rows(view, plan)? == rows, "ledger source changed");
        for name in [CACHE, CACHE_TMP] {
            ensure!(
                view.entries.contains_key(name) == (artifact.map(|item| item.0) == Some(name)),
                "unexpected checkpoint membership"
            );
        }
        if let Some((name, file, bytes)) = artifact {
            let st = view
                .entries
                .get(name)
                .context("missing checkpoint artifact")?;
            unchanged(st, &fs::fstat(file)?)?;
            ensure!(view.read(name, LIMIT)? == bytes, "checkpoint byte mismatch");
            unchanged(st, &fs::fstat(file)?)?;
        }
        view.recheck()
    };

    files.recheck()?;
    let installed = if files.entries.contains_key(CACHE) {
        let file = existing(&files.disk.dir, CACHE, OFlags::RDWR)?
            .context("installed checkpoint disappeared")?;
        verify_step(&files, Some((CACHE, &file, expected)))?;
        file.sync_all()?;
        mark("cache_file_sync")?;
        file
    } else {
        if files.entries.contains_key(CACHE_TMP) {
            let old = existing(&files.disk.dir, CACHE_TMP, OFlags::RDONLY)?
                .context("temporary checkpoint disappeared")?;
            let partial = files.read(CACHE_TMP, LIMIT)?;
            ensure!(
                expected.starts_with(&partial),
                "unrecognized temporary checkpoint"
            );
            files.disk.sync()?;
            verify_step(&files, Some((CACHE_TMP, &old, &partial)))?;
            fs::unlinkat(&files.disk.dir, CACHE_TMP, AtFlags::empty())?;
            files = files.recapture()?;
            mark("cache_tmp_removed")?;
            files.disk.sync()?;
        }

        verify_step(&files, None)?;
        let mut file = new_file(&files.disk.dir, CACHE_TMP)?;
        files = files.recapture()?;
        mark("cache_create")?;
        verify_step(&files, Some((CACHE_TMP, &file, &[])))?;

        let (first, rest) = expected.split_at(expected.len() / 2);
        file.write_all(first)?;
        files = files.recapture()?;
        mark("cache_part")?;
        verify_step(&files, Some((CACHE_TMP, &file, first)))?;

        file.write_all(rest)?;
        files = files.recapture()?;
        mark("cache_written")?;
        verify_step(&files, Some((CACHE_TMP, &file, expected)))?;
        file.sync_all()?;
        mark("cache_file_sync")?;
        verify_step(&files, Some((CACHE_TMP, &file, expected)))?;

        fs::renameat_with(
            &files.disk.dir,
            CACHE_TMP,
            &files.disk.dir,
            CACHE,
            RenameFlags::NOREPLACE,
        )?;
        files = files.recapture()?;
        mark("cache_rename")?;
        file
    };

    verify_step(&files, Some((CACHE, &installed, expected)))?;
    files.disk.sync()?;
    mark("cache_dir_sync")?;
    verify_step(&files, Some((CACHE, &installed, expected)))
}
