#![cfg(test)]

use super::*;

const SAVED: &str = "blocks.jsonl.salvage-20261218T000000";
const CORRUPT: &str = "blocks.jsonl.corrupt-20261218T000000";
const LIMIT: usize = 4 * 1024 * 1024;

fn authorize(plan: &Plan, damaged: &[u8]) -> Result<()> {
    // Plan::new checked both pins. Only its direct, single-block append qualifies.
    let prefix = plan.before.as_slice();
    ensure!(
        plan.chain == "store-test"
            && plan.settings.len() <= 4096
            && plan.undo.is_none()
            && plan.cut == prefix.len()
            && prefix.ends_with(b"\n")
            && plan.after.len() <= LIMIT - 2
            && damaged.len() <= LIMIT - plan.settings.len(),
        "unauthorized salvage plan"
    );
    let next = plan
        .after
        .strip_prefix(prefix)
        .context("append does not preserve authorized prefix")?;
    let block = next.strip_suffix(b"\n").context("incomplete append")?;
    ensure!(
        !block.is_empty() && !block.contains(&b'\n'),
        "expected one complete appended block"
    );
    ensure!(
        damaged
            .strip_prefix(prefix)
            .and_then(|tail| tail.strip_prefix(b"\xff\n"))
            == Some(next),
        "damage differs from prepared image"
    );
    Ok(())
}

fn verify(dir: &File, plan: &Plan, images: &[(&str, &[u8])]) -> Result<()> {
    let mut expected = vec![(SETTINGS, plan.settings.as_slice()), (LOCK, &[][..])];
    expected.extend_from_slice(images);

    for entry in fs::Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_str()?;
        if matches!(name, "." | "..") {
            continue;
        }
        let index = expected
            .iter()
            .position(|&(key, _)| key == name)
            .context("unexpected or duplicate salvage artifact")?;
        let (_, bytes) = expected.swap_remove(index);
        let file = existing(dir, name, OFlags::RDONLY)?.context("missing salvage entry")?;
        ensure!(
            file.metadata()?.len() == bytes.len() as u64,
            "salvage entry size mismatch"
        );
        let mut actual = Vec::with_capacity(bytes.len());
        file.take(bytes.len() as u64 + 1).read_to_end(&mut actual)?;
        ensure!(actual == bytes, "salvage entry content mismatch");
    }
    ensure!(expected.is_empty(), "incomplete salvage state");
    Ok(())
}

pub(crate) fn run(root: &Path, plan: &Plan, damaged: &[u8], finish: bool) -> Result<()> {
    authorize(plan, damaged)?;
    let parent = chain_dir(root, &plan.chain, false)?;
    let dir = directory(&parent, Path::new("ledger"), false)?;
    let lock = existing(&dir, LOCK, OFlags::RDWR)?.context("missing node lock")?;
    let _lease = Lease::acquire(lock)?;

    let prefix = plan.before.as_slice();
    let pair = [(CORRUPT, damaged), (SAVED, prefix)];
    let done = [(CORRUPT, damaged), (DATA, prefix)];

    if !finish {
        // Hold even a complete preexisting copy: its bytes cannot prove intent.
        // Never remove a partial copy or overwrite a competing artifact.
        verify(&dir, plan, &[(DATA, damaged)])?;
        let mut saved = new_file(&dir, SAVED)?;
        let (left, right) = prefix.split_at(prefix.len() / 2);
        saved.write_all(left)?;
        mark("saved_half")?;
        saved.write_all(right)?;
        mark("saved_full")?;
        saved.sync_all()?;
        mark("saved_sync")?;
        dir.sync_all()?;
        mark("saved_pre_move")?;

        verify(&dir, plan, &[(DATA, damaged), (SAVED, prefix)])?;
        fs::renameat_with(&dir, DATA, &dir, CORRUPT, RenameFlags::NOREPLACE)?;
        mark("saved_pair")?;
    }

    if !finish || inspect(&dir, DATA)?.is_none() {
        verify(&dir, plan, &pair)?;
        dir.sync_all()?;
        mark("saved_pair_sync")?;
        verify(&dir, plan, &pair)?;
        fs::renameat_with(&dir, SAVED, &dir, DATA, RenameFlags::NOREPLACE)?;
        mark("saved_install")?;
    }

    // Success is terminal for W1/W2: retain CORRUPT and only re-confirm on finish.
    verify(&dir, plan, &done)?;
    dir.sync_all()?;
    mark("saved_done")
}
