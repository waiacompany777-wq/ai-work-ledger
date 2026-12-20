//! Process-crash recovery for private, disposable ledgers. The caller retains
//! the independently verified plan across attempts. Each attempt takes a new
//! lock and reconciles the complete disk image before changing any bytes.
use crate::{disk::Disk, mark, plan::Plan};
use anyhow::{Context, Result, bail, ensure};
use std::fs::{File, Permissions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tempfile::{Builder, TempDir};

const SETTINGS: &str = "ledger.json";
const DATA: &str = "blocks.jsonl";
const UNDO: &str = "blocks.jsonl.undo";
const TMP: &str = "blocks.jsonl.undo.tmp";

/// A newly created synthetic ledger, with no public path-based constructor.
pub struct Lab {
    pub(crate) root: TempDir,
    pub(crate) chain: String,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The clean pre-image is ready for an explicit apply.
    Ready,
    /// Recovery finished. Applying the change requires another call.
    Restored,
    /// The exact post-image was already present and has been synced again.
    Already,
    /// This call installed and synced the post-image.
    Committed,
}

impl Lab {
    /// Initialize a fresh private root. Failed staging is never reused.
    pub fn create(plan: &Plan) -> Result<Self> {
        let root = Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()?;
        if let Err(error) = Disk::create(root.path(), plan) {
            let _ = root.keep();
            return Err(error);
        }
        Ok(Self {
            root,
            chain: plan.chain.clone(),
        })
    }

    /// Reconcile an interrupted attempt without starting a new transaction.
    pub fn recover(&self, plan: &Plan) -> Result<Outcome> {
        ensure!(self.chain == plan.chain, "wrong ledger chain");
        run(self.root.path(), plan, false)
    }

    /// Apply only from a clean pre-image. Recovery takes precedence.
    pub fn apply(&self, plan: &Plan) -> Result<Outcome> {
        ensure!(self.chain == plan.chain, "wrong ledger chain");
        run(self.root.path(), plan, true)
    }
}

struct Image {
    rows: Vec<u8>,
    undo: Option<Vec<u8>>,
    tmp: Option<Vec<u8>>,
}

/// Validate the joint state. A reachable tail alone cannot authorize recovery.
fn inspect(d: &Disk, p: &Plan) -> Result<Image> {
    ensure!(
        d.read(SETTINGS)?.as_deref() == Some(p.settings.as_slice()),
        "settings mismatch"
    );
    let rows = d.read(DATA)?.context("missing blocks")?;
    let undo = d.read(UNDO)?;
    let tmp = d.read(TMP)?;
    ensure!(p.reachable(&rows), "unrecognized block image");
    match (undo.as_deref(), tmp.as_deref()) {
        (Some(_), Some(_)) => bail!("conflicting undo markers"),
        (Some(bytes), None) => {
            ensure!(p.undo.as_deref() == Some(bytes), "unexpected undo");
        }
        (None, Some(bytes)) => {
            let expected = p.undo.as_deref().context("unexpected temporary undo")?;
            ensure!(
                rows == p.before && expected.starts_with(bytes),
                "unrecognized staging state"
            );
        }
        (None, None) => {
            ensure!(
                rows == p.before
                    || rows == p.after
                    || (p.undo.is_none()
                        && rows.starts_with(&p.before)
                        && p.after.starts_with(&rows)),
                "intermediate replacement without undo"
            );
        }
    }
    Ok(Image { rows, undo, tmp })
}

fn verify(d: &Disk, p: &Plan, rows: &[u8], undo: Option<&[u8]>, tmp: Option<&[u8]>) -> Result<()> {
    let state = inspect(d, p)?;
    ensure!(
        state.rows == rows && state.undo.as_deref() == undo && state.tmp.as_deref() == tmp,
        "transaction image changed"
    );
    Ok(())
}

fn sync_clean(d: &Disk, file: &File, p: &Plan, rows: &[u8]) -> Result<()> {
    file.sync_all()?;
    d.sync()?;
    verify(d, p, rows, None, None)
}

pub(crate) fn run(root: &Path, plan: &Plan, apply: bool) -> Result<Outcome> {
    let d = Disk::lock(root, &plan.chain)?;
    let state = inspect(&d, plan)?;
    let mut file = d.data()?;

    if state.undo.is_some() {
        return restore(&d, &mut file, plan);
    }
    if state.tmp.is_some() {
        file.sync_all()?;
        verify(&d, plan, &plan.before, None, state.tmp.as_deref())?;
        d.remove(TMP)?;
        d.sync()?;
        verify(&d, plan, &plan.before, None, None)?;
        return Ok(Outcome::Restored);
    }
    if state.rows == plan.after {
        sync_clean(&d, &file, plan, &plan.after)?;
        return Ok(Outcome::Already);
    }
    if state.rows != plan.before {
        // inspect admitted only an exact, incomplete direct append here.
        file.set_len(u64::try_from(plan.before.len())?)?;
        sync_clean(&d, &file, plan, &plan.before)?;
        return Ok(Outcome::Restored);
    }
    if !apply {
        sync_clean(&d, &file, plan, &plan.before)?;
        return Ok(Outcome::Ready);
    }
    match plan.undo.as_deref() {
        None => append(&d, &mut file, plan)?,
        Some(undo) => replace(&d, &mut file, plan, undo)?,
    }
    Ok(Outcome::Committed)
}

fn append(d: &Disk, file: &mut File, p: &Plan) -> Result<()> {
    let start = u64::try_from(p.before.len())?;
    let suffix = p
        .after
        .strip_prefix(p.before.as_slice())
        .context("invalid append")?;
    let (first, rest) = suffix.split_at(suffix.len() / 2);
    file.seek(SeekFrom::Start(start))?;
    let attempt = (|| -> Result<()> {
        mark("append_pending")?;
        file.write_all(first)?;
        mark("append_half")?;
        file.write_all(rest)?;
        mark("append_full")?;
        file.sync_all()?;
        mark("append_sync")?;
        d.sync()?;
        verify(d, p, &p.after, None, None)
    })();
    if let Err(error) = attempt {
        let rollback = (|| -> Result<()> {
            // Recheck ownership of the suffix before discarding any bytes.
            let current = inspect(d, p)?;
            ensure!(
                current.rows.starts_with(&p.before) && p.after.starts_with(&current.rows),
                "append rollback conflict"
            );
            mark("rollback_trim")?;
            file.set_len(start)?;
            mark("rollback_sync")?;
            sync_clean(d, file, p, &p.before)
        })();
        if let Err(failure) = rollback {
            return Err(error.context(format!("append rollback failed: {failure:#}")));
        }
        return Err(error.context("append failed and was rolled back"));
    }
    Ok(())
}

fn replace(d: &Disk, file: &mut File, p: &Plan, undo: &[u8]) -> Result<()> {
    let cut = u64::try_from(p.cut)?;
    let (first, rest) = undo.split_at(undo.len() / 2);
    {
        let mut tmp = d.fresh(TMP)?;
        tmp.write_all(first)?;
        mark("tmp_half")?;
        tmp.write_all(rest)?;
        mark("undo_write")?;
        tmp.sync_all()?;
        mark("tmp_sync")?;
    }
    verify(d, p, &p.before, None, Some(undo))?;
    d.publish()?;
    mark("undo_publish")?;
    d.sync()?;
    mark("undo_sync")?;
    verify(d, p, &p.before, Some(undo), None)?;

    // From publication until unlink, every failure leaves recovery to reopen.
    file.set_len(cut)?;
    mark("cut")?;
    file.sync_all()?;
    mark("cut_sync")?;
    verify(d, p, &p.before[..p.cut], Some(undo), None)?;
    file.seek(SeekFrom::Start(cut))?;
    let tail = &p.after[p.cut..];
    let (first, rest) = tail.split_at(tail.len() / 2);
    mark("replace_data")?;
    file.write_all(first)?;
    mark("replace_half")?;
    file.write_all(rest)?;
    mark("replace_full")?;
    file.sync_all()?;
    mark("replace_sync")?;
    verify(d, p, &p.after, Some(undo), None)?;
    d.remove(UNDO)?;
    mark("unlink")?;
    d.sync()?;
    mark("commit_sync")?;
    verify(d, p, &p.after, None, None)
}

/// Published undo always wins, including over a complete post-image.
/// Repeating the cut also handles a previously interrupted restoration.
fn restore(d: &Disk, file: &mut File, p: &Plan) -> Result<Outcome> {
    let undo = p.undo.as_deref().context("missing trusted undo")?;
    let cut = u64::try_from(p.cut)?;
    d.sync()?;
    file.set_len(cut)?;
    mark("restore_cut")?;
    file.seek(SeekFrom::Start(cut))?;
    let tail = &p.before[p.cut..];
    let (first, rest) = tail.split_at(tail.len() / 2);
    file.write_all(first)?;
    mark("restore_half")?;
    file.write_all(rest)?;
    file.sync_all()?;
    mark("restore_sync")?;
    verify(d, p, &p.before, Some(undo), None)?;
    d.remove(UNDO)?;
    mark("restore_unlink")?;
    d.sync()?;
    mark("restore_done")?;
    verify(d, p, &p.before, None, None)?;
    Ok(Outcome::Restored)
}
