use super::data;
use anyhow::{Context, Result, ensure};
use awl::wire;
use serde_json::{Value, json};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const CHUNK: usize = 1024 * 1024;
const FORMAT: &str = "awl-parts-1";

fn check_size(size: usize) -> Result<()> {
    ensure!(
        size > data::LIMIT && size <= data::STATE_LIMIT,
        "invalid segmented state size"
    );
    Ok(())
}

// The caller supplies a stable, private Unix directory. Only the generation
// number determines sibling names. Manifest contents never supply paths.
fn directory(path: &Path) -> Result<&Path> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("invalid manifest name")?;
    let stem = name
        .strip_suffix(".json")
        .context("invalid manifest name")?;
    ensure!(
        stem.len() == 6 && stem.bytes().all(|b| b.is_ascii_digit()),
        "invalid manifest generation"
    );

    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let meta = fs::symlink_metadata(parent)?;
    ensure!(
        meta.is_dir() && meta.mode() & 0o7777 == 0o700,
        "invalid checkpoint directory"
    );
    Ok(parent)
}

fn part_path(path: &Path, index: usize) -> PathBuf {
    path.with_extension(format!("part-{index:04}"))
}

fn same_inode(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

fn unchanged(before: &Metadata, after: &Metadata) -> Result<()> {
    ensure!(
        same_inode(before, after)
            && before.mode() == after.mode()
            && before.nlink() == after.nlink()
            && before.uid() == after.uid()
            && before.gid() == after.gid()
            && before.len() == after.len()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec(),
        "checkpoint file changed"
    );
    Ok(())
}

fn private_file(meta: &Metadata, size: usize, links: u64) -> Result<()> {
    ensure!(
        meta.is_file()
            && meta.mode() & 0o7777 == 0o600
            && meta.nlink() == links
            && meta.len() == size as u64,
        "invalid checkpoint file"
    );
    Ok(())
}

fn read_private(path: &Path, before: &Metadata, size: usize) -> Result<Vec<u8>> {
    ensure!(size <= data::LIMIT, "checkpoint file exceeds byte limit");
    private_file(before, size, 1)?;
    unchanged(before, &fs::symlink_metadata(path)?)?;

    let file = File::open(path)?;
    unchanged(before, &file.metadata()?)?;

    let mut bytes = Vec::with_capacity(size);
    (&file).take(size as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() == size, "checkpoint file length mismatch");

    unchanged(before, &file.metadata()?)?;
    unchanged(before, &fs::symlink_metadata(path)?)?;
    Ok(bytes)
}

fn require_absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
        Ok(_) => anyhow::bail!("checkpoint path already exists"),
    }
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<File> {
    ensure!(
        bytes.len() <= data::LIMIT,
        "checkpoint file exceeds byte limit"
    );
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;

    let meta = file.metadata()?;
    private_file(&meta, bytes.len(), 1)?;
    unchanged(&meta, &fs::symlink_metadata(path)?)?;
    Ok(file)
}

fn is_manifest_candidate(doc: &Value) -> bool {
    ["format", "size", "sha256", "parts"]
        .iter()
        .any(|key| doc.get(*key).is_some())
}

fn parse_document(bytes: &[u8]) -> Result<Value> {
    check_size(bytes.len())?;
    let doc = wire::parse_peer_state(bytes).context("invalid segmented state JSON")?;
    ensure!(
        doc.is_object() && !is_manifest_candidate(&doc),
        "invalid or nested segmented state"
    );
    ensure!(
        wire::canonical(&doc) == bytes,
        "noncanonical segmented state"
    );
    Ok(doc)
}

fn manifest(bytes: &[u8]) -> Value {
    let parts: Vec<String> = bytes.chunks(CHUNK).map(wire::sha).collect();
    json!({
        "format": FORMAT,
        "size": bytes.len(),
        "sha256": wire::sha(bytes),
        "parts": parts
    })
}

fn layout(marker: &Value) -> Result<(usize, &[Value])> {
    data::fields(marker, &["format", "size", "sha256", "parts"])?;
    ensure!(
        marker["format"].as_str() == Some(FORMAT),
        "invalid checkpoint format"
    );

    let size = usize::try_from(
        marker["size"]
            .as_u64()
            .context("invalid segmented state size")?,
    )?;
    check_size(size)?;

    let parts = marker["parts"]
        .as_array()
        .context("invalid checkpoint parts")?;
    ensure!(
        parts.len() == size.div_ceil(CHUNK),
        "invalid checkpoint part count"
    );
    ensure!(
        wire::is_hex(&marker["sha256"], 64) && parts.iter().all(|digest| wire::is_hex(digest, 64)),
        "invalid checkpoint digest"
    );
    Ok((size, parts))
}

fn assemble(path: &Path, marker: &Value) -> Result<Vec<u8>> {
    let (size, parts) = layout(marker)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size)?;
    let mut observed = Vec::with_capacity(parts.len());

    for (index, digest) in parts.iter().enumerate() {
        let part = part_path(path, index);
        let meta = fs::symlink_metadata(&part)?;
        let length = (size - bytes.len()).min(CHUNK);
        let chunk = read_private(&part, &meta, length)?;
        ensure!(
            digest.as_str() == Some(wire::sha(&chunk).as_str()),
            "checkpoint part digest mismatch"
        );
        bytes.extend_from_slice(&chunk);
        observed.push((part, meta));
    }

    ensure!(bytes.len() == size, "segmented state length mismatch");
    ensure!(
        marker["sha256"].as_str() == Some(wire::sha(&bytes).as_str()),
        "segmented state digest mismatch"
    );
    for (part, meta) in observed {
        unchanged(&meta, &fs::symlink_metadata(part)?)?;
    }
    Ok(bytes)
}

// Only the requested checkpoint is considered. The caller must perform full
// vault validation before adopting the returned document. A digest does not
// establish authenticity or identify the freshest generation.
pub(crate) fn read(path: &Path) -> Result<Value> {
    let before = fs::symlink_metadata(path)?;
    let marker = data::read(path)?;
    if !is_manifest_candidate(&marker) {
        return Ok(marker);
    }

    directory(path)?;
    layout(&marker)?;
    let canonical = wire::canonical(&marker);
    let raw = read_private(path, &before, canonical.len())?;
    ensure!(raw == canonical, "noncanonical checkpoint manifest");

    let bytes = assemble(path, &marker)?;
    let doc = parse_document(&bytes)?;
    unchanged(&before, &fs::symlink_metadata(path)?)?;
    Ok(doc)
}

fn publish(path: &Path, pending: &Path, file: &File, size: usize) -> Result<()> {
    let before = file.metadata()?;
    private_file(&before, size, 1)?;
    unchanged(&before, &fs::symlink_metadata(pending)?)?;

    // hard_link cannot replace an existing generation. A crash before unlink
    // leaves two links, which read_private deliberately rejects on restart.
    fs::hard_link(pending, path)?;
    let linked = file.metadata()?;
    private_file(&linked, size, 2)?;
    ensure!(same_inode(&before, &linked), "manifest inode changed");
    unchanged(&linked, &fs::symlink_metadata(path)?)?;
    unchanged(&linked, &fs::symlink_metadata(pending)?)?;

    // The only removal in this protocol is our own pending directory entry.
    fs::remove_file(pending)?;
    let published = file.metadata()?;
    private_file(&published, size, 1)?;
    ensure!(
        same_inode(&before, &published),
        "published manifest inode changed"
    );
    unchanged(&published, &fs::symlink_metadata(path)?)?;
    Ok(())
}

// The caller has validated the candidate. Large states still require a full
// read and replay on restore, bounded by the peer's 32 MiB logical limit.
// Failed saves leave their candidates in place and must never be retried by
// adopting existing parts or by selecting another generation automatically.
pub(crate) fn store(path: &Path, bytes: &[u8]) -> Result<()> {
    check_size(bytes.len())?;
    let parent = directory(path)?;
    let pending = path.with_extension("pending");

    // In particular, never complete the missing parts of an old manifest.
    require_absent(path)?;
    require_absent(&pending)?;
    for index in 0..bytes.len().div_ceil(CHUNK) {
        require_absent(&part_path(path, index))?;
    }

    parse_document(bytes)?;
    let marker = manifest(bytes);
    let encoded = wire::canonical(&marker);
    let dir = File::open(parent)?;
    let mut written = Vec::with_capacity(bytes.len().div_ceil(CHUNK));

    for (index, chunk) in bytes.chunks(CHUNK).enumerate() {
        let part = part_path(path, index);
        let file = write_new(&part, chunk)?;
        written.push((part, file.metadata()?));
    }

    // Verify the entire candidate from disk before creating the marker.
    let restored = assemble(path, &marker)?;
    ensure!(restored == bytes, "checkpoint candidate byte mismatch");
    drop(restored);
    for (part, meta) in written {
        unchanged(&meta, &fs::symlink_metadata(part)?)?;
    }
    dir.sync_all()?;

    let file = write_new(&pending, &encoded)?;
    let meta = file.metadata()?;
    ensure!(
        read_private(&pending, &meta, encoded.len())? == encoded,
        "pending manifest byte mismatch"
    );
    publish(path, &pending, &file, encoded.len())?;
    dir.sync_all()?;

    let restored = read(path)?;
    ensure!(
        wire::canonical(&restored) == bytes,
        "published checkpoint byte mismatch"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::TempDir;

    fn private_dir() -> Result<TempDir> {
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        Ok(dir)
    }

    // These documents exercise storage independently of ledger validation.
    fn document(size: usize) -> Vec<u8> {
        let prefix = br#"{"padding":""#;
        let suffix = br#"","v":1}"#;
        let mut bytes = Vec::with_capacity(size);
        bytes.extend_from_slice(prefix);
        bytes.resize(size.checked_sub(suffix.len()).unwrap(), b'x');
        bytes.extend_from_slice(suffix);
        assert_eq!(bytes.len(), size);
        bytes
    }

    fn write_parts(path: &Path, bytes: &[u8]) -> Result<()> {
        for (index, chunk) in bytes.chunks(CHUNK).enumerate() {
            write_new(&part_path(path, index), chunk)?;
        }
        Ok(())
    }

    #[test]
    fn legacy_reads_keep_the_original_parser_and_physical_limit() -> Result<()> {
        let dir = private_dir()?;
        let path = dir.path().join("legacy-input.json");
        let raw = b" { \"v\": 1, \"n\": -0 } \n";
        fs::write(&path, raw)?;
        assert_eq!(read(&path)?, data::read(&path)?);
        assert_eq!(read(&path)?, json!({"v": 1, "n": 0}));

        fs::write(&path, br#"{"v":1,"v":2}"#)?;
        assert!(read(&path).is_err());

        assert_eq!(data::LIMIT, 2 * CHUNK);
        let exact = document(data::LIMIT);
        fs::write(&path, &exact)?;
        assert_eq!(wire::canonical(&read(&path)?), exact);

        let marker = dir.path().join("000001.json");
        assert!(store(&marker, &exact).is_err());
        assert!(!marker.exists());
        assert!(!part_path(&marker, 0).exists());

        let oversized = document(data::LIMIT + 1);
        fs::write(&path, &oversized)?;
        assert!(data::read(&path).is_err());
        assert!(read(&path).is_err());
        Ok(())
    }

    #[test]
    fn exact_chunk_edges_and_split_utf8_round_trip() -> Result<()> {
        let dir = private_dir()?;
        for (generation, size) in [
            data::LIMIT + 1,
            3 * CHUNK - 1,
            3 * CHUNK,
            3 * CHUNK + 1,
            wire::STATE_LIMIT + 1,
        ]
        .into_iter()
        .enumerate()
        {
            let path = dir.path().join(format!("{generation:06}.json"));
            let mut bytes = document(size);
            bytes[CHUNK - 1..CHUNK + 2].copy_from_slice("한".as_bytes());
            let expected = wire::parse_peer_state(&bytes)?;
            store(&path, &bytes)?;
            assert_eq!(read(&path)?, expected);

            let marker = data::read(&path)?;
            assert_eq!(marker["format"], "awl-parts-1");
            assert_eq!(marker["size"], size as u64);
            assert_eq!(marker["sha256"], wire::sha(&bytes));
            assert_eq!(fs::read(&path)?, wire::canonical(&marker));
            let parts = marker["parts"].as_array().unwrap();
            assert_eq!(parts.len(), size.div_ceil(CHUNK));

            for (index, chunk) in bytes.chunks(CHUNK).enumerate() {
                let part = dir.path().join(format!("{generation:06}.part-{index:04}"));
                private_file(&fs::symlink_metadata(&part)?, chunk.len(), 1)?;
                assert_eq!(fs::read(&part)?, chunk);
                assert_eq!(parts[index], wire::sha(chunk));
            }
            assert!(!part_path(&path, parts.len()).exists());
            assert!(!path.with_extension("pending").exists());
            private_file(
                &fs::symlink_metadata(&path)?,
                wire::canonical(&marker).len(),
                1,
            )?;
        }
        Ok(())
    }

    #[test]
    fn logical_ceiling_is_inclusive_and_checked_before_writes() -> Result<()> {
        assert_eq!(CHUNK, 1024 * 1024);
        assert_eq!(wire::STATE_LIMIT, 16 * CHUNK);
        assert_eq!(data::STATE_LIMIT, 32 * CHUNK);
        let dir = private_dir()?;
        let path = dir.path().join("000001.json");
        let bytes = document(data::STATE_LIMIT);
        assert!(wire::parse(&bytes).is_err());
        assert!(wire::parse_state(&bytes).is_err());
        assert!(wire::parse_peer_state(&bytes).is_ok());

        store(&path, &bytes)?;
        assert_eq!(wire::canonical(&read(&path)?), bytes);
        let mut marker = data::read(&path)?;
        assert_eq!(marker["parts"].as_array().unwrap().len(), 32);
        let last = part_path(&path, 31);
        let original = &bytes[31 * CHUNK..];
        let mut damaged = original.to_vec();
        damaged[0] ^= 1;
        fs::write(&last, &damaged)?;
        assert_eq!(
            read(&path).unwrap_err().to_string(),
            "checkpoint part digest mismatch"
        );
        fs::remove_file(&last)?;
        assert!(read(&path).is_err());
        write_new(&last, original)?;
        assert_eq!(wire::canonical(&read(&path)?), bytes);
        drop(bytes);

        let next = dir.path().join("000002.json");
        let oversized = document(data::STATE_LIMIT + 1);
        assert!(wire::parse_state(&oversized).is_err());
        assert!(wire::parse_peer_state(&oversized).is_err());
        let before = fs::read_dir(dir.path())?.count();
        assert_eq!(
            store(&next, &oversized).unwrap_err().to_string(),
            "invalid segmented state size"
        );
        assert_eq!(fs::read_dir(dir.path())?.count(), before);
        assert!(!next.exists());
        assert!(!part_path(&next, 0).exists());
        assert!(!next.with_extension("pending").exists());

        marker["size"] = json!(data::STATE_LIMIT + 1);
        write_new(&next, &wire::canonical(&marker))?;
        assert_eq!(
            read(&next).unwrap_err().to_string(),
            "invalid segmented state size"
        );

        marker["size"] = json!(u64::MAX);
        fs::write(&next, wire::canonical(&marker))?;
        assert!(read(&next).is_err());

        marker["size"] = json!(data::LIMIT);
        marker["parts"] = json!(["0".repeat(64), "0".repeat(64)]);
        fs::write(&next, wire::canonical(&marker))?;
        assert!(read(&next).is_err());
        Ok(())
    }

    #[test]
    fn interrupted_publication_never_selects_pending_or_two_link_marker() -> Result<()> {
        let dir = private_dir()?;
        let path = dir.path().join("000001.json");
        let pending = path.with_extension("pending");
        let bytes = document(data::LIMIT + 27);
        let encoded = wire::canonical(&manifest(&bytes));

        for (index, chunk) in bytes.chunks(CHUNK).enumerate() {
            write_new(&part_path(&path, index), chunk)?;
            assert!(read(&path).is_err());
        }

        write_new(&pending, &encoded[..encoded.len() / 2])?;
        assert!(read(&path).is_err());
        assert!(read(&pending).is_err());

        fs::write(&pending, &encoded)?;
        assert!(read(&path).is_err());
        assert!(read(&pending).is_err());

        fs::hard_link(&pending, &path)?;
        assert_eq!(fs::symlink_metadata(&path)?.nlink(), 2);
        assert!(read(&path).is_err());
        assert!(read(&pending).is_err());

        fs::remove_file(&pending)?;
        assert_eq!(wire::canonical(&read(&path)?), bytes);

        fs::write(&path, &encoded[..encoded.len() - 1])?;
        assert!(read(&path).is_err());
        Ok(())
    }

    #[test]
    fn missing_torn_extended_and_wrong_parts_are_rejected() -> Result<()> {
        let dir = private_dir()?;
        let path = dir.path().join("000001.json");
        let bytes = document(data::LIMIT + 31);
        let marker = manifest(&bytes);
        write_new(&path, &wire::canonical(&marker))?;
        assert!(read(&path).is_err());

        let mut chunks = bytes.chunks(CHUNK);
        write_new(&part_path(&path, 0), chunks.next().unwrap())?;
        write_new(&part_path(&path, 1), chunks.next().unwrap())?;
        assert!(read(&path).is_err());

        let last = chunks.next().unwrap();
        let part = part_path(&path, 2);
        write_new(&part, &last[..last.len() - 1])?;
        assert!(read(&path).is_err());

        let mut extended = last.to_vec();
        extended.push(b' ');
        fs::write(&part, extended)?;
        assert!(read(&path).is_err());

        let mut wrong = last.to_vec();
        wrong[0] = b'y';
        fs::write(&part, &wrong)?;
        assert!(read(&path).is_err());

        // Even a matching replacement part digest cannot bypass the whole
        // document digest.
        let mut changed = marker.clone();
        changed["parts"][2] = json!(wire::sha(&wrong));
        fs::write(&path, wire::canonical(&changed))?;
        assert!(read(&path).is_err());

        fs::write(&part, last)?;
        fs::write(&path, wire::canonical(&marker))?;
        assert_eq!(wire::canonical(&read(&path)?), bytes);

        fs::remove_file(part_path(&path, 1))?;
        assert!(read(&path).is_err());
        Ok(())
    }

    #[test]
    fn existing_marker_pending_and_parts_are_never_replaced_or_adopted() -> Result<()> {
        let dir = private_dir()?;
        let bytes = document(data::LIMIT + 13);
        let first = dir.path().join("000001.json");
        let encoded = wire::canonical(&manifest(&bytes));
        write_new(&first, &encoded)?;
        assert!(store(&first, &bytes).is_err());
        assert_eq!(fs::read(&first)?, encoded);
        assert!(!part_path(&first, 0).exists());
        assert!(read(&first).is_err());

        let second = dir.path().join("000002.json");
        let pending = second.with_extension("pending");
        write_new(&pending, b"existing pending")?;
        assert!(store(&second, &bytes).is_err());
        assert_eq!(fs::read(&pending)?, b"existing pending");
        assert!(!second.exists());
        assert!(!part_path(&second, 0).exists());

        let third = dir.path().join("000003.json");
        let part = part_path(&third, 1);
        write_new(&part, &bytes[CHUNK..2 * CHUNK])?;
        let before = fs::symlink_metadata(&part)?;
        assert!(store(&third, &bytes).is_err());
        unchanged(&before, &fs::symlink_metadata(&part)?)?;
        assert!(!third.exists());
        assert!(!part_path(&third, 0).exists());

        let fourth = dir.path().join("000004.json");
        store(&fourth, &bytes)?;
        let before = fs::symlink_metadata(&fourth)?;
        assert!(store(&fourth, &document(bytes.len() + 1)).is_err());
        unchanged(&before, &fs::symlink_metadata(&fourth)?)?;
        assert_eq!(wire::canonical(&read(&fourth)?), bytes);
        Ok(())
    }

    #[test]
    fn publication_itself_cannot_clobber_a_late_destination() -> Result<()> {
        let dir = private_dir()?;
        let path = dir.path().join("000001.json");
        let pending = path.with_extension("pending");
        let bytes = b"candidate";
        let file = write_new(&pending, bytes)?;
        write_new(&path, b"other generation")?;

        assert!(publish(&path, &pending, &file, bytes.len()).is_err());
        assert_eq!(fs::read(&path)?, b"other generation");
        assert_eq!(fs::read(&pending)?, bytes);
        Ok(())
    }

    #[test]
    fn manifest_requires_exact_fields_hashes_count_and_encoding() -> Result<()> {
        let dir = private_dir()?;
        let path = dir.path().join("000001.json");
        let bytes = document(data::LIMIT + 17);
        store(&path, &bytes)?;
        let original = data::read(&path)?;

        let mut invalid = Vec::new();
        let mut extra = original.clone();
        extra["extra"] = json!(null);
        invalid.push(extra);

        let mut missing = original.clone();
        missing.as_object_mut().unwrap().remove("format");
        invalid.push(missing);

        let mut version = original.clone();
        version["format"] = json!("awl-parts-2");
        invalid.push(version);

        let mut short = original.clone();
        short["parts"].as_array_mut().unwrap().pop();
        invalid.push(short);

        let mut long = original.clone();
        long["parts"]
            .as_array_mut()
            .unwrap()
            .push(json!("0".repeat(64)));
        invalid.push(long);

        let mut reordered = original.clone();
        reordered["parts"].as_array_mut().unwrap().swap(0, 1);
        invalid.push(reordered);

        let mut uppercase = original.clone();
        uppercase["parts"][0] = json!("A".repeat(64));
        invalid.push(uppercase);

        let mut bad_total = original.clone();
        bad_total["sha256"] = json!("0".repeat(64));
        invalid.push(bad_total);

        let mut bad_size = original.clone();
        bad_size["size"] = json!(bytes.len() - 1);
        invalid.push(bad_size);

        let mut filename = original.clone();
        filename["parts"][0] = json!("../other");
        invalid.push(filename);

        for marker in invalid {
            fs::write(&path, wire::canonical(&marker))?;
            assert!(read(&path).is_err(), "{marker}");
        }

        let mut noncanonical = wire::canonical(&original);
        noncanonical.push(b'\n');
        fs::write(&path, &noncanonical)?;
        assert!(read(&path).is_err());

        fs::write(&path, wire::canonical(&original))?;
        assert_eq!(wire::canonical(&read(&path)?), bytes);
        Ok(())
    }

    #[test]
    fn noncanonical_duplicate_and_nested_documents_fail_with_matching_hashes() -> Result<()> {
        let dir = private_dir()?;
        let mut noncanonical = document(data::LIMIT + 1);
        noncanonical.push(b'\n');

        let mut duplicate = document(data::LIMIT + 1);
        duplicate.pop();
        duplicate.extend_from_slice(br#","v":1}"#);

        let nested = wire::canonical(&json!({
            "format": FORMAT,
            "size": data::LIMIT + 1,
            "sha256": "0".repeat(64),
            "parts": ["0".repeat(64)],
            "padding": "x".repeat(data::LIMIT)
        }));

        for (index, bytes) in [noncanonical, duplicate, nested].into_iter().enumerate() {
            let path = dir.path().join(format!("{index:06}.json"));
            assert!(store(&path, &bytes).is_err());
            assert!(!path.exists());
            assert!(!part_path(&path, 0).exists());

            write_parts(&path, &bytes)?;
            write_new(&path, &wire::canonical(&manifest(&bytes)))?;
            assert!(read(&path).is_err());
        }
        Ok(())
    }

    #[test]
    fn segmented_files_require_private_modes_and_single_regular_links() -> Result<()> {
        let dir = private_dir()?;
        let path = dir.path().join("000001.json");
        let bytes = document(data::LIMIT + 1);
        store(&path, &bytes)?;

        for target in [part_path(&path, 0), path.clone()] {
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644))?;
            assert!(read(&path).is_err());
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;

            let alias = dir.path().join("alias");
            fs::hard_link(&target, &alias)?;
            assert!(read(&path).is_err());
            fs::remove_file(&alias)?;

            fs::rename(&target, &alias)?;
            symlink(&alias, &target)?;
            assert!(read(&path).is_err());
            fs::remove_file(&target)?;
            fs::rename(&alias, &target)?;
            assert_eq!(wire::canonical(&read(&path)?), bytes);
        }
        Ok(())
    }

    #[test]
    fn only_six_digit_json_names_can_select_or_store_manifests() -> Result<()> {
        let dir = private_dir()?;
        let bytes = document(data::LIMIT + 1);
        let encoded = wire::canonical(&manifest(&bytes));
        for name in [
            "1.json",
            "00001.json",
            "0000001.json",
            "00000x.json",
            "000001.JSON",
            "000001.pending",
            "000001.json.pending",
        ] {
            let path = dir.path().join(name);
            assert!(store(&path, &bytes).is_err(), "{name}");
            assert!(!path.exists());
            write_new(&path, &encoded)?;
            assert!(read(&path).is_err(), "{name}");
        }
        Ok(())
    }
}
