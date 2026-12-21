use anyhow::{Result, ensure};
use openssl::sha::Sha256;
use std::io::Read;

pub fn valid_version(v: &str) -> bool {
    if !(3..=11).contains(&v.len()) {
        return false;
    }

    let mut count = 0;
    for part in v.split('.') {
        if !(1..=3).contains(&part.len())
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return false;
        }
        count += 1;
    }
    matches!(count, 2 | 3)
}

fn valid_nonce(nonce: &str) -> bool {
    nonce.len() == 32
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn frame(hash: &mut Sha256, bytes: &[u8]) {
    hash.update(&(bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

pub fn commit(version: &str, proof: &str) -> String {
    let mut hash = Sha256::new();
    frame(&mut hash, b"awl-easy/audit-v1/commitment");
    frame(&mut hash, version.as_bytes());
    frame(&mut hash, proof.as_bytes());
    hex::encode(hash.finish())
}

#[cfg(any(target_os = "macos", test))]
fn hash_file(hash: &mut Sha256, label: &[u8], reader: &mut dyn Read, size: u64) -> Result<()> {
    frame(hash, label);
    hash.update(&size.to_be_bytes());

    let mut remaining = size;
    let mut buffer = [0u8; 64 * 1024];

    while remaining != 0 {
        let n = remaining.min(buffer.len() as u64) as usize;
        reader.read_exact(&mut buffer[..n])?;
        hash.update(&buffer[..n]);
        remaining -= n as u64;
    }

    let mut extra = [0u8; 1];
    ensure!(
        reader.read(&mut extra)? == 0,
        "observed file grew during measurement"
    );
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn evidence(
    nonce: &str,
    app: (&mut dyn Read, u64),
    helper: (&mut dyn Read, u64),
    plist: &[u8],
) -> Result<String> {
    ensure!(valid_nonce(nonce), "invalid observation nonce");

    let mut hash = Sha256::new();
    frame(&mut hash, b"awl-easy/audit-v1/observation");
    frame(&mut hash, nonce.as_bytes());

    hash_file(&mut hash, b"Contents/MacOS/EasyLedger", app.0, app.1)?;
    hash_file(&mut hash, b"Contents/MacOS/awl-easy", helper.0, helper.1)?;
    frame(&mut hash, b"Contents/Info.plist");
    frame(&mut hash, plist);

    Ok(hex::encode(hash.finish()))
}

#[cfg(target_os = "macos")]
mod bundle {
    use super::{evidence, valid_nonce, valid_version};
    use anyhow::{Context, Result, ensure};
    use std::env;
    use std::ffi::OsStr;
    use std::fs::{self, File, Metadata, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Component, Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    const O_NOFOLLOW: i32 = 0x100;
    const O_NONBLOCK: i32 = 0x0004;

    const MAX_EXECUTABLE_BYTES: u64 = 512 * 1024 * 1024;
    const MAX_PLIST_BYTES: u64 = 16 * 1024;
    const MAX_FIELD_BYTES: u64 = 255;
    const PLUTIL_TIMEOUT: Duration = Duration::from_secs(3);

    // Fixed by Mac/build.sh, never supplied by a peer.
    fn expected_bundle_id() -> Result<&'static str> {
        Ok("org.aiworkledger.EasyLedger")
    }

    fn valid_identifier(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= MAX_FIELD_BYTES as usize
            && id.split('.').all(|part| {
                !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Stamp {
        dev: u64,
        ino: u64,
        size: u64,
        mode: u32,
        mtime: i64,
        mtime_nsec: i64,
        ctime: i64,
        ctime_nsec: i64,
    }

    impl Stamp {
        fn from_metadata(m: &Metadata) -> Self {
            Self {
                dev: m.dev(),
                ino: m.ino(),
                size: m.size(),
                mode: m.mode(),
                mtime: m.mtime(),
                mtime_nsec: m.mtime_nsec(),
                ctime: m.ctime(),
                ctime_nsec: m.ctime_nsec(),
            }
        }

        fn file_path(path: &Path) -> Result<Self> {
            let m =
                fs::symlink_metadata(path).context("cannot inspect required application file")?;
            ensure!(
                m.file_type().is_file(),
                "expected a regular application file"
            );
            Ok(Self::from_metadata(&m))
        }

        fn directory(path: &Path) -> Result<Self> {
            let m = fs::symlink_metadata(path).context("cannot inspect application directory")?;
            ensure!(m.file_type().is_dir(), "invalid application directory");
            Ok(Self::from_metadata(&m))
        }

        fn descriptor(file: &File) -> Result<Self> {
            let m = file.metadata()?;
            ensure!(m.file_type().is_file(), "descriptor is not a regular file");
            Ok(Self::from_metadata(&m))
        }

        fn same_object(&self, other: &Self) -> bool {
            self.dev == other.dev && self.ino == other.ino
        }
    }

    struct Layout {
        directories: [PathBuf; 3],
        files: [PathBuf; 3],
    }

    impl Layout {
        fn from_executable(exe: &Path) -> Result<Self> {
            ensure!(exe.is_absolute(), "application path must be absolute");
            ensure!(
                exe.components()
                    .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
                "invalid application path"
            );
            ensure!(
                exe.file_name() == Some(OsStr::new("awl-easy")),
                "unexpected helper executable"
            );

            let macos = exe.parent().context("missing MacOS directory")?;
            ensure!(
                macos.file_name() == Some(OsStr::new("MacOS")),
                "helper must be inside Contents/MacOS"
            );

            let contents = macos.parent().context("missing Contents directory")?;
            ensure!(
                contents.file_name() == Some(OsStr::new("Contents")),
                "missing application Contents directory"
            );

            let app = contents.parent().context("missing application bundle")?;
            ensure!(
                app.extension() == Some(OsStr::new("app"))
                    && app.file_stem().is_some_and(|s| !s.is_empty()),
                "helper must belong to an application bundle"
            );

            Ok(Self {
                directories: [
                    app.to_path_buf(),
                    contents.to_path_buf(),
                    macos.to_path_buf(),
                ],
                files: [
                    macos.join("EasyLedger"),
                    macos.join("awl-easy"),
                    contents.join("Info.plist"),
                ],
            })
        }

        fn directory_stamps(&self) -> Result<[Stamp; 3]> {
            Ok([
                Stamp::directory(&self.directories[0])?,
                Stamp::directory(&self.directories[1])?,
                Stamp::directory(&self.directories[2])?,
            ])
        }

        fn file_stamps(&self) -> Result<[Stamp; 3]> {
            Ok([
                Stamp::file_path(&self.files[0])?,
                Stamp::file_path(&self.files[1])?,
                Stamp::file_path(&self.files[2])?,
            ])
        }
    }

    struct Snapshot {
        layout: Layout,
        directories: [Stamp; 3],
        stamps: [Stamp; 3],
        files: [File; 3],
    }

    impl Snapshot {
        fn open(layout: Layout) -> Result<Self> {
            let directories = layout.directory_stamps()?;
            let stamps = layout.file_stamps()?;

            for stamp in &stamps[..2] {
                ensure!(
                    (1..=MAX_EXECUTABLE_BYTES).contains(&stamp.size),
                    "invalid application executable size"
                );
            }
            ensure!(
                (1..=MAX_PLIST_BYTES).contains(&stamps[2].size),
                "invalid Info.plist size"
            );

            for i in 0..stamps.len() {
                for j in 0..i {
                    ensure!(
                        !stamps[i].same_object(&stamps[j]),
                        "application files must be distinct"
                    );
                }
            }

            let open = |index: usize| -> Result<File> {
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(O_NOFOLLOW | O_NONBLOCK)
                    .open(&layout.files[index])
                    .context("cannot open required application file")?;

                ensure!(
                    Stamp::descriptor(&file)? == stamps[index],
                    "application file changed while opening"
                );
                Ok(file)
            };

            let files = [open(0)?, open(1)?, open(2)?];
            let snapshot = Self {
                layout,
                directories,
                stamps,
                files,
            };
            snapshot.verify()?;
            Ok(snapshot)
        }

        fn verify(&self) -> Result<()> {
            ensure!(
                self.layout.directory_stamps()? == self.directories,
                "application directories changed during observation"
            );

            for (file, expected) in self.files.iter().zip(self.stamps.iter()) {
                ensure!(
                    Stamp::descriptor(file)? == *expected,
                    "open application file changed during observation"
                );
            }

            ensure!(
                self.layout.file_stamps()? == self.stamps,
                "application file path changed during observation"
            );

            ensure!(
                self.layout.directory_stamps()? == self.directories,
                "application directory changed during path verification"
            );
            Ok(())
        }

        fn measure(&mut self, nonce: &str, expected_id: &str) -> Result<(String, String)> {
            ensure!(valid_nonce(nonce), "invalid observation nonce");
            ensure!(
                valid_identifier(expected_id),
                "invalid expected bundle identifier"
            );
            self.verify()?;

            let [app, helper, plist_file] = &mut self.files;
            let plist_size = self.stamps[2].size;
            let mut plist = vec![0u8; plist_size as usize];
            plist_file.read_exact(&mut plist)?;

            let mut extra = [0u8; 1];
            ensure!(
                plist_file.read(&mut extra)? == 0,
                "Info.plist grew during observation"
            );

            let proof = evidence(
                nonce,
                (app, self.stamps[0].size),
                (helper, self.stamps[1].size),
                &plist,
            )?;

            self.verify()?;

            // Every extraction uses exactly the bytes included in the proof.
            let identifier = plist_string(&plist, "CFBundleIdentifier")?;
            ensure!(
                identifier == expected_id,
                "unexpected application bundle identifier"
            );

            let executable = plist_string(&plist, "CFBundleExecutable")?;
            ensure!(
                executable == "EasyLedger",
                "unexpected application executable declaration"
            );

            let version = plist_string(&plist, "LSMinimumSystemVersion")?;
            ensure!(
                valid_version(&version),
                "invalid LSMinimumSystemVersion declaration"
            );

            self.verify()?;
            Ok((version, proof))
        }
    }

    fn plist_string(plist: &[u8], key: &'static str) -> Result<String> {
        ensure!(
            !plist.is_empty() && plist.len() as u64 <= MAX_PLIST_BYTES,
            "Info.plist exceeds observation limit"
        );
        ensure!(
            matches!(
                key,
                "CFBundleIdentifier" | "CFBundleExecutable" | "LSMinimumSystemVersion"
            ),
            "unsupported observation field"
        );

        let mut child = Command::new("/usr/bin/plutil")
            .env_clear()
            .args([
                "-extract", key, "raw", "-expect", "string", "-n", "-o", "-", "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("cannot start system plutil")?;

        let output = thread::scope(|scope| -> Result<Vec<u8>> {
            let result = (|| -> Result<Vec<u8>> {
                let mut stdin = child.stdin.take().context("missing plutil input")?;
                let stdout = child.stdout.take().context("missing plutil output")?;

                // Drain stdout independently of stdin and supervise the child.
                // Neither a full pipe nor a malformed plist can leave us
                // waiting indefinitely for the other end of a pipe.
                let writer =
                    thread::Builder::new().spawn_scoped(scope, move || stdin.write_all(plist))?;

                let reader = thread::Builder::new().spawn_scoped(
                    scope,
                    move || -> std::io::Result<Vec<u8>> {
                        let mut output = Vec::with_capacity(MAX_FIELD_BYTES as usize + 1);
                        stdout.take(MAX_FIELD_BYTES + 1).read_to_end(&mut output)?;
                        Ok(output)
                    },
                )?;

                let start = Instant::now();
                let status = loop {
                    if let Some(status) = child.try_wait()? {
                        break status;
                    }
                    ensure!(start.elapsed() < PLUTIL_TIMEOUT, "plutil timed out");
                    thread::sleep(Duration::from_millis(5));
                };

                writer
                    .join()
                    .map_err(|_| anyhow::anyhow!("plutil input thread failed"))??;
                let output = reader
                    .join()
                    .map_err(|_| anyhow::anyhow!("plutil output thread failed"))??;

                ensure!(status.success(), "cannot extract required plist string");
                ensure!(
                    !output.is_empty() && output.len() as u64 <= MAX_FIELD_BYTES,
                    "invalid plist field length"
                );
                Ok(output)
            })();

            if result.is_err() {
                let _ = child.kill();
                let _ = child.wait();
            }
            result
        })?;

        let value = String::from_utf8(output).context("invalid plist field encoding")?;
        ensure!(
            value.is_ascii() && !value.bytes().any(|b| b.is_ascii_control()),
            "invalid plist field characters"
        );
        Ok(value)
    }

    pub(super) fn read(nonce: &str) -> Result<(String, String)> {
        ensure!(valid_nonce(nonce), "invalid observation nonce");
        let expected_id = expected_bundle_id()?;
        let exe = env::current_exe().context("cannot locate running helper")?;
        let layout = Layout::from_executable(&exe)?;
        let mut snapshot = Snapshot::open(layout)?;
        let result = snapshot.measure(nonce, expected_id)?;

        ensure!(
            env::current_exe()? == exe,
            "running helper path changed during observation"
        );
        snapshot.verify()?;

        // This is a local filesystem observation. Matching snapshots cannot
        // rule out transient restoration or a compromised observing host.
        Ok(result)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use openssl::rand::rand_bytes;
        use std::os::unix::fs::symlink;

        const NONCE: &str = "0123456789abcdef0123456789abcdef";
        const TEST_ID: &str = "org.example.EasyLedger";

        struct Fixture {
            root: PathBuf,
            exe: PathBuf,
        }

        impl Fixture {
            fn new() -> Result<Self> {
                let mut random = [0u8; 16];
                rand_bytes(&mut random)?;
                let root = env::temp_dir().join(format!("awl-probe-test-{}", hex::encode(random)));
                fs::create_dir(&root)?;

                let exe = root.join("EasyLedger.app/Contents/MacOS/awl-easy");
                let fixture = Self { root, exe };
                let macos = fixture.exe.parent().unwrap();
                fs::create_dir_all(macos)?;
                fs::write(&fixture.exe, b"fixture helper")?;
                fs::write(macos.join("EasyLedger"), b"fixture application")?;
                fixture.write_plist(TEST_ID, "13.4")?;
                Ok(fixture)
            }

            fn layout(&self) -> Result<Layout> {
                Layout::from_executable(&self.exe)
            }

            fn write_plist(&self, identifier: &str, version: &str) -> Result<()> {
                let bytes = format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
<key>CFBundleIdentifier</key><string>{identifier}</string>
<key>CFBundleExecutable</key><string>EasyLedger</string>
<key>LSMinimumSystemVersion</key><string>{version}</string>
</dict>
</plist>"#
                );
                fs::write(&self.layout()?.files[2], bytes)?;
                Ok(())
            }

            fn measure(&self, nonce: &str) -> Result<(String, String)> {
                Snapshot::open(self.layout()?)?.measure(nonce, TEST_ID)
            }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.root);
            }
        }

        #[test]
        fn rejects_wrong_layout() {
            for path in [
                "EasyLedger.app/Contents/MacOS/awl-easy",
                "/Applications/EasyLedger.app/Contents/MacOS/other",
                "/Applications/EasyLedger.app/Contents/Helpers/awl-easy",
                "/Applications/EasyLedger.app/MacOS/awl-easy",
                "/Applications/EasyLedger/Contents/MacOS/awl-easy",
                "/Applications/EasyLedger.app/Contents/../Contents/MacOS/awl-easy",
            ] {
                assert!(Layout::from_executable(Path::new(path)).is_err());
            }
        }

        #[test]
        fn missing_required_files_are_rejected() -> Result<()> {
            for index in 0..3 {
                let fixture = Fixture::new()?;
                let layout = fixture.layout()?;
                fs::remove_file(&layout.files[index])?;
                assert!(Snapshot::open(layout).is_err());
            }
            Ok(())
        }

        #[test]
        fn symlinks_are_rejected() -> Result<()> {
            for index in 0..3 {
                let fixture = Fixture::new()?;
                let layout = fixture.layout()?;
                let target = fixture.root.join("original");
                fs::rename(&layout.files[index], &target)?;
                symlink(&target, &layout.files[index])?;
                assert!(Snapshot::open(layout).is_err());
            }
            Ok(())
        }

        #[test]
        fn nonregular_files_are_rejected() -> Result<()> {
            let fixture = Fixture::new()?;
            let layout = fixture.layout()?;
            fs::remove_file(&layout.files[2])?;
            fs::create_dir(&layout.files[2])?;
            assert!(Snapshot::open(layout).is_err());
            Ok(())
        }

        #[test]
        fn replacement_after_open_is_rejected() -> Result<()> {
            for index in 0..3 {
                let fixture = Fixture::new()?;
                let layout = fixture.layout()?;
                let path = layout.files[index].clone();
                let snapshot = Snapshot::open(layout)?;
                let replacement = fixture.root.join("replacement");
                fs::copy(&path, &replacement)?;
                fs::rename(&replacement, &path)?;
                assert!(snapshot.verify().is_err());
            }
            Ok(())
        }

        #[test]
        fn changed_open_file_is_rejected() -> Result<()> {
            let fixture = Fixture::new()?;
            let layout = fixture.layout()?;
            let path = layout.files[0].clone();
            let snapshot = Snapshot::open(layout)?;
            fs::write(path, b"changed application with different length")?;
            assert!(snapshot.verify().is_err());
            Ok(())
        }

        #[test]
        fn observes_same_bytes_and_detects_changes() -> Result<()> {
            let fixture = Fixture::new()?;
            let first = fixture.measure(NONCE)?;
            assert_eq!(first.0, "13.4");
            assert_eq!(first.1.len(), 64);
            assert_eq!(first, fixture.measure(NONCE)?);

            let other = fixture.measure("1123456789abcdef0123456789abcdef")?;
            assert_eq!(first.0, other.0);
            assert_ne!(first.1, other.1);

            fs::write(&fixture.layout()?.files[0], b"changed application")?;
            let second = fixture.measure(NONCE)?;
            assert_eq!(first.0, second.0);
            assert_ne!(first.1, second.1);

            fs::write(&fixture.exe, b"changed helper")?;
            let third = fixture.measure(NONCE)?;
            assert_ne!(second.1, third.1);

            fixture.write_plist(TEST_ID, "14.0.1")?;
            let fourth = fixture.measure(NONCE)?;
            assert_eq!(fourth.0, "14.0.1");
            assert_ne!(third.1, fourth.1);
            Ok(())
        }

        #[test]
        fn rejects_wrong_identifier_and_invalid_version() -> Result<()> {
            let fixture = Fixture::new()?;
            fixture.write_plist("org.example.OtherApp", "13.4")?;
            assert!(fixture.measure(NONCE).is_err());

            for version in ["13", "013.4", "13.4 ", "13.4.5.6"] {
                fixture.write_plist(TEST_ID, version)?;
                assert!(fixture.measure(NONCE).is_err());
            }
            Ok(())
        }

        #[test]
        fn rejects_wrong_plist_type_and_oversized_plist() -> Result<()> {
            let fixture = Fixture::new()?;
            let path = fixture.layout()?.files[2].clone();
            let xml = fs::read_to_string(&path)?;
            fs::write(
                &path,
                xml.replace("<string>13.4</string>", "<real>13.4</real>"),
            )?;
            assert!(fixture.measure(NONCE).is_err());

            fs::write(&path, vec![b'x'; MAX_PLIST_BYTES as usize + 1])?;
            assert!(Snapshot::open(fixture.layout()?).is_err());
            Ok(())
        }
    }
}

#[cfg(target_os = "macos")]
pub fn read(nonce: &str) -> Result<(String, String)> {
    bundle::read(nonce)
}

#[cfg(not(target_os = "macos"))]
pub fn read(nonce: &str) -> Result<(String, String)> {
    ensure!(valid_nonce(nonce), "invalid observation nonce");
    anyhow::bail!("application observation requires macOS")
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    fn proof(nonce: &str, app: &[u8], helper: &[u8], plist: &[u8]) -> Result<String> {
        let mut app_reader = app;
        let mut helper_reader = helper;
        evidence(
            nonce,
            (&mut app_reader, app.len() as u64),
            (&mut helper_reader, helper.len() as u64),
            plist,
        )
    }

    #[test]
    fn accepts_canonical_versions() {
        for version in [
            "0.0",
            "1.2",
            "10.15",
            "10.15.7",
            "13.0",
            "14.3.1",
            "100.20.3",
            "999.999.999",
        ] {
            assert!(valid_version(version), "{version:?}");
        }
    }

    #[test]
    fn rejects_noncanonical_versions() {
        for version in [
            "",
            "1",
            ".1",
            "1.",
            "1..2",
            "1.2.",
            "1.2.3.4",
            "1000.0",
            "1.1000",
            "1.2.1000",
            "01.2",
            "1.02",
            "1.2.00",
            "-1.2",
            "+1.2",
            " 1.2",
            "1.2 ",
            "1.2\n",
            "1.2\0",
            "１２.３",
            "1.2beta",
        ] {
            assert!(!valid_version(version), "{version:?}");
        }
    }

    #[test]
    fn validates_nonce_encoding() {
        assert!(valid_nonce(NONCE));
        assert!(valid_nonce(&"0".repeat(32)));
        assert!(!valid_nonce(&"0".repeat(31)));
        assert!(!valid_nonce(&"0".repeat(33)));
        assert!(!valid_nonce(&"A".repeat(32)));
        assert!(!valid_nonce(&"g".repeat(32)));
        assert!(proof("invalid", b"a", b"b", b"c").is_err());
    }

    #[test]
    fn evidence_binds_nonce_and_every_file() -> Result<()> {
        let original = proof(NONCE, b"app", b"helper", b"plist")?;
        assert_eq!(original.len(), 64);
        assert!(
            original
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        );
        assert_eq!(original, proof(NONCE, b"app", b"helper", b"plist")?);
        assert_ne!(original, proof(NONCE, b"App", b"helper", b"plist")?);
        assert_ne!(original, proof(NONCE, b"app", b"Helper", b"plist")?);
        assert_ne!(original, proof(NONCE, b"app", b"helper", b"Plist")?);
        assert_ne!(
            original,
            proof(
                "1123456789abcdef0123456789abcdef",
                b"app",
                b"helper",
                b"plist"
            )?
        );
        Ok(())
    }

    #[test]
    fn evidence_preserves_file_boundaries() -> Result<()> {
        assert_ne!(
            proof(NONCE, b"ab", b"c", b"d")?,
            proof(NONCE, b"a", b"bc", b"d")?
        );
        assert_ne!(
            proof(NONCE, b"a", b"bc", b"d")?,
            proof(NONCE, b"a", b"b", b"cd")?
        );
        Ok(())
    }

    #[test]
    fn rejects_short_or_growing_file_streams() {
        let mut short = &b"ab"[..];
        let mut long = &b"abcd"[..];
        assert!(hash_file(&mut Sha256::new(), b"file", &mut short, 3).is_err());
        assert!(hash_file(&mut Sha256::new(), b"file", &mut long, 3).is_err());
    }

    #[test]
    fn commitment_binds_version_and_evidence() -> Result<()> {
        let first = proof(NONCE, b"app", b"helper", b"plist")?;
        let second = proof(NONCE, b"app", b"helper", b"other")?;
        let commitment = commit("13.4", &first);
        assert_eq!(commitment.len(), 64);
        assert_eq!(commitment, commit("13.4", &first));
        assert_ne!(commitment, commit("13.5", &first));
        assert_ne!(commitment, commit("13.4", &second));
        assert_ne!(commitment, first);
        assert_ne!(commit("a", "bc"), commit("ab", "c"));
        Ok(())
    }
}
