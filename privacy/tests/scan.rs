#![cfg(unix)]

use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::{self, File};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::symlink;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;

const NAMES: [&str; 10] = [
    "tailscale_ip",
    "private_ip",
    "email",
    "pem_private",
    "keyfile_v1",
    "hex_secret_ctx",
    "abs_path",
    "ssh_user_host",
    "secret_filename",
    "terms",
];

const ALLOW: &str = ".privacy-allow";
const BINARY: &str = ".privacy-binary-allow";
const MIB: usize = 1024 * 1024;

struct Tree {
    dir: TempDir,
    root: PathBuf,
}

impl Tree {
    fn new() -> Self {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let dir = tempfile::tempdir_in(base).unwrap();
        let root = dir.path().join("tree");
        fs::create_dir(&root).unwrap();
        Self { dir, root }
    }

    fn outside(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) {
        fs::write(self.root.join(name), bytes).unwrap();
    }

    fn scan(&self) -> Command {
        scan(&self.root)
    }

    fn with_terms(&self, path: &Path) -> Command {
        let mut cmd = self.scan();
        cmd.arg("--terms-file").arg(path);
        cmd
    }
}

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_awl-privacy"))
}

fn scan(root: &Path) -> Command {
    let mut cmd = cli();
    cmd.arg(root);
    cmd
}

fn check(mut cmd: Command, counts: [u64; 10], unchecked: u64) {
    let output = cmd.output().unwrap();
    let expected_code = i32::from(unchecked != 0 || counts.iter().any(|&n| n != 0));
    assert_eq!(output.status.code(), Some(expected_code));
    assert!(output.stderr.is_empty(), "unexpected diagnostic");
    let mut expected = String::new();
    for (name, count) in NAMES.iter().zip(counts) {
        expected.push_str(&format!("{name} {count}\n"));
    }
    expected.push_str(&format!("unchecked {unchecked}\n"));
    assert!(
        output.stdout == expected.as_bytes(),
        "unexpected counts or non-aggregate output"
    );
}

fn reject(cmd: &mut Command) {
    let baseline = cli().output().unwrap();
    assert_eq!(baseline.status.code(), Some(2));
    assert!(baseline.stdout.is_empty());
    assert!(!baseline.stderr.is_empty());
    let output = cmd.output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        output.stderr == baseline.stderr,
        "diagnostic must be fixed and independent of input"
    );
}

fn ip(octets: [u16; 4]) -> String {
    octets.map(|n| n.to_string()).join(".")
}

fn email() -> String {
    format!("{}@{}.{}", "synthetic", "example", "invalid")
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn utf16(text: &str, little: bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    for unit in std::iter::once(0xfeff).chain(text.encode_utf16()) {
        bytes.extend(if little {
            unit.to_le_bytes()
        } else {
            unit.to_be_bytes()
        });
    }
    bytes
}

fn utf32(text: &str, little: bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    for unit in std::iter::once(0xfeff_u32).chain(text.chars().map(u32::from)) {
        bytes.extend(if little {
            unit.to_le_bytes()
        } else {
            unit.to_be_bytes()
        });
    }
    bytes
}

#[test]
fn clean_and_all_rule_counts_are_exact_and_never_disclose_input() {
    let tree = Tree::new();
    check(tree.scan(), [0; 10], 0);

    let marker = "synthetic-marker-7319";
    let terms = tree.outside("dictionary");
    fs::write(&terms, format!("{marker}\n")).unwrap();
    let values = [
        ip([100, 64, 1, 2]),
        ip([172, 31, 3, 4]),
        email(),
        ["-----", "BEGIN ", "RSA ", "PRIVATE", " KEY", "-----"].concat(),
        format!(
            "\"format\"\u{1c}:\t\"{}\"",
            ["ai", "work", "ledger", "key"].join("-")
        ),
        format!("{}={}", ["private", "key"].join("_"), "a".repeat(64)),
        ["", "Users", "synthetic-folder"].join("/"),
        format!("{}@{}", "ab", ip([203, 0, 113, 7])),
        marker.to_owned(),
    ];
    let text = values.join("\n");
    tree.write(&format!("{marker}\n\u{1b}[31m"), &text);
    tree.write(&["hidden", "pem"].join("."), &text);
    check(tree.with_terms(&terms), [1; 10], 1);
}

#[test]
fn ip_ranges_and_python_word_boundaries() {
    let tree = Tree::new();
    let private = ip([10, 1, 2, 3]);
    let host = format!("{}@{}", "ab", ip([203, 0, 113, 8]));
    let values = [
        ip([100, 63, 1, 2]),
        ip([100, 64, 1, 2]),
        ip([100, 127, 1, 2]),
        ip([100, 128, 1, 2]),
        ip([172, 15, 1, 2]),
        ip([172, 16, 1, 2]),
        ip([172, 31, 1, 2]),
        ip([172, 32, 1, 2]),
        ip([192, 168, 1, 2]),
        format!("x10.{private}"),
        format!("\u{301}{private}\u{301}"),
        format!("_{private}"),
        format!("{private}²"),
        format!("한{private}"),
        format!("{private},{private}"),
        ["10", "١", "٢", "٣"].join("."),
        format!("\u{301}{host}\u{301}"),
        format!("π{host}"),
        format!("{host}_"),
        format!("{host},{host}"),
    ];
    tree.write("boundaries", values.join("\n"));
    check(tree.scan(), [2, 8, 0, 0, 0, 0, 0, 3, 0, 0], 0);
}

#[test]
fn python_case_insensitivity_and_nonword_context() {
    let tree = Tree::new();
    let hex = "b".repeat(64);
    let values = [
        format!("PR\u{130}VATEKEY={hex}"),
        format!("PR\u{131}VATEKEY={hex}"),
        format!("\u{17f}ecret\u{301}{hex}"),
        format!("private\u{212a}ey{}{}", "!".repeat(20), hex),
        format!("secret_{}", hex),
        format!("secret²{}", hex),
        format!("secret{}{}", "!".repeat(21), hex),
        format!("password={}", "c".repeat(63)),
    ];
    tree.write("context", values.join("\n"));
    check(tree.scan(), [0, 0, 0, 0, 0, 4, 0, 0, 0, 0], 0);
}

#[test]
fn strict_bom_decoding_and_malformed_inputs() {
    let tree = Tree::new();
    let marker = "sample-\u{1f340}";
    let terms = tree.outside("dictionary");
    fs::write(&terms, utf32(marker, false)).unwrap();
    let text = format!("{marker}\0");
    let valid = [
        [b"\xef\xbb\xbf".as_slice(), text.as_bytes()].concat(),
        utf16(&text, true),
        utf16(&text, false),
        utf32(&text, true),
        utf32(&text, false),
    ];
    for (i, bytes) in valid.iter().enumerate() {
        tree.write(&format!("valid-{i}"), bytes);
    }
    tree.write("plain", marker);
    let invalid: &[&[u8]] = &[
        b"x\0y",
        b"\xff",
        b"\xef\xbb\xbf\xff",
        b"\xff\xfe\x41",
        b"\xfe\xff\xd8\x00",
        b"\xff\xfe\x00\x00\x01",
        b"\x00\x00\xfe\xff\x00\x11\x00\x00",
        b"\xff\xfe\x00\x00\x00\xd8\x00\x00",
    ];
    for (i, bytes) in invalid.iter().enumerate() {
        tree.write(&format!("invalid-{i}"), bytes);
    }
    check(
        tree.with_terms(&terms),
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 6],
        invalid.len() as u64,
    );
}

#[test]
fn terms_splitlines_literal_matching_and_exact_text_allow() {
    let tree = Tree::new();
    let terms = tree.outside("dictionary");
    let separators = [
        "\n", "\r", "\r\n", "\u{b}", "\u{c}", "\u{1c}", "\u{1d}", "\u{1e}", "\u{85}", "\u{2028}",
        "\u{2029}",
    ];
    let mut dictionary = String::from("# comment\n\n");
    let mut text = String::new();
    for (i, separator) in separators.iter().enumerate() {
        let term = format!("[unit-{i:02}]");
        dictionary.push_str(&term);
        dictionary.push_str(separator);
        text.push_str(&term);
    }
    dictionary.push_str("aba\n");
    text.push_str("ababa");
    fs::write(&terms, utf16(&dictionary, true)).unwrap();
    fs::create_dir(tree.root.join("nested")).unwrap();
    tree.write("nested/data", &text);
    tree.write("other", "[unit-00]");
    tree.write(
        ALLOW,
        utf32(
            "nested/data\tterms\t[unit-00]\u{2028}other\tterms\t[unit-01]\n",
            true,
        ),
    );
    check(tree.with_terms(&terms), [0, 0, 0, 0, 0, 0, 0, 0, 0, 12], 0);
}

#[test]
fn allowances_require_exact_label_rule_value_and_binary_digest() {
    let tree = Tree::new();
    let value = email();
    let other = value.replace("synthetic", "another");
    tree.write("one", format!("{value}\n{value}\n{other}"));
    tree.write("two", &value);
    tree.write("three", &value);
    tree.write(
        ALLOW,
        format!("one\temail\t{value}\ntwo\tterms\t{value}\nthree\temail\t{other}\n"),
    );
    let data = b"\0\xff";
    tree.write("opaque", data);
    tree.write("changed", b"\0\xfe");
    tree.write("unlisted", data);
    tree.write("permitted-text", &value);
    tree.write(
        BINARY,
        format!(
            "opaque\t{}\nchanged\t{}\npermitted-text\t{}\n",
            digest(data),
            digest(data),
            digest(value.as_bytes())
        ),
    );
    check(tree.scan(), [0, 0, 3, 0, 0, 0, 0, 0, 0, 0], 2);
}

#[test]
fn malformed_controls_are_configuration_errors() {
    let hash = digest(b"sample");
    let bad_text = [
        "# comment\n",
        "name\temail\n",
        "name\temail\tvalue\textra\n",
        "\temail\tvalue\n",
        "name\tunknown\tvalue\n",
        "name\temail\t\n",
    ];
    let bad_binary = [
        "# comment\n".to_owned(),
        format!("\t{hash}\n"),
        format!("name\t{hash}\textra\n"),
        format!("name\t{hash}\nname\t{hash}\n"),
        format!("name\t{}\n", hash.to_uppercase()),
        format!("name\t{}\n", "0".repeat(63)),
        format!("name\t{}\n", "g".repeat(64)),
    ];
    for line in bad_text {
        let tree = Tree::new();
        tree.write(ALLOW, line);
        reject(&mut tree.scan());
    }
    for line in bad_binary {
        let tree = Tree::new();
        tree.write(BINARY, line);
        reject(&mut tree.scan());
    }
    for name in [ALLOW, BINARY] {
        let tree = Tree::new();
        tree.write(name, b"\xff");
        reject(&mut tree.scan());
        let tree = Tree::new();
        fs::create_dir(tree.root.join(name)).unwrap();
        reject(&mut tree.scan());
    }
}

#[test]
fn sensitive_names_cannot_be_allowed_or_scanned() {
    let tree = Tree::new();
    let names = [
        ["id", "_rsa", "-sample"].concat(),
        ["sample", "PeM"].join("."),
        ["sample", "KEY"].join("."),
        ["sample", "pass"].join("."),
        ["", "EnV", "local"].join("."),
        ["sample", "p12"].join("."),
        ["auth", "json"].join("."),
        ["sample", "plist"].join("."),
        ["x", "pa\u{df}"].join("."),
        ["id", "_r\u{17f}a"].concat(),
    ];
    let value = email();
    let mut allowed = String::new();
    let mut binaries = String::new();
    for name in &names {
        tree.write(name, &value);
        allowed.push_str(&format!("{name}\tsecret_filename\t{name}\n"));
        binaries.push_str(&format!("{name}\t{}\n", digest(value.as_bytes())));
    }
    tree.write(ALLOW, allowed);
    tree.write(BINARY, binaries);
    let n = names.len() as u64;
    check(tree.scan(), [0, 0, 0, 0, 0, 0, 0, 0, n, 0], n);
}

#[test]
fn ambiguous_unicode_suffix_is_unchecked_without_content_matches() {
    let tree = Tree::new();
    tree.write("sample.p\u{e9}m", email());
    let output = tree.scan().output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let mut expected = String::new();
    for name in NAMES {
        expected.push_str(&format!("{name} 0\n"));
    }
    expected.push_str("unchecked 1\n");
    let conservative = expected.replace("secret_filename 0", "secret_filename 1");
    assert!(output.stdout == expected.as_bytes() || output.stdout == conservative.as_bytes());
}

#[test]
fn only_the_top_level_git_directory_is_skipped() {
    let tree = Tree::new();
    fs::create_dir_all(tree.root.join(".git")).unwrap();
    fs::create_dir_all(tree.root.join("nested/.git")).unwrap();
    tree.write(".git/ignored", email());
    tree.write("nested/.git/scanned", email());
    tree.write("nested/.privacy-allow", email());
    check(tree.scan(), [0, 0, 2, 0, 0, 0, 0, 0, 0, 0], 0);

    let tree = Tree::new();
    tree.write(".git", email());
    check(tree.scan(), [0, 0, 1, 0, 0, 0, 0, 0, 0, 0], 0);
}

#[test]
fn special_entries_links_and_non_utf8_names_are_unchecked() {
    let tree = Tree::new();
    let outside = tree.outside("outside");
    fs::write(&outside, email()).unwrap();
    symlink(&outside, tree.root.join("link")).unwrap();
    symlink(tree.dir.path(), tree.root.join("directory-link")).unwrap();
    symlink(tree.outside("missing"), tree.root.join("dangling")).unwrap();
    symlink(tree.dir.path(), tree.root.join(".git")).unwrap();
    let _socket = UnixListener::bind(tree.root.join("s")).unwrap();
    let invalid_name = OsString::from_vec(vec![b'x', 0xff]);
    // Some macOS volumes reject malformed UTF-8 at creation (EILSEQ).
    let invalid = tree.root.join(invalid_name);
    let extra = match fs::write(&invalid, email()) {
        Ok(()) => 1,
        #[cfg(target_os = "macos")]
        Err(error) if error.raw_os_error() == Some(92) => {
            assert!(!invalid.exists());
            0
        }
        Err(error) => panic!("cannot create filename fixture: {error}"),
    };
    fs::hard_link(&outside, tree.root.join("hard")).unwrap();
    tree.write("ordinary", email());
    check(tree.scan(), [0, 0, 1, 0, 0, 0, 0, 0, 0, 0], 6 + extra);
}

#[test]
fn reject_root_links_before_normalization_and_non_directory_roots() {
    let tree = Tree::new();
    let link = tree.outside("alias");
    symlink(&tree.root, &link).unwrap();
    for suffix in ["", "/", "/.", "/../tree"] {
        let mut raw = link.as_os_str().to_owned();
        raw.push(suffix);
        reject(&mut scan(Path::new(&raw)));
    }
    fs::create_dir(tree.root.join("subdir")).unwrap();
    reject(&mut scan(&link.join("subdir")));
    tree.write("regular", "safe");
    reject(&mut scan(&tree.root.join("regular")));
    reject(&mut scan(&tree.outside("missing")));
    check(scan(&tree.root.join(".")), [0; 10], 0);
}

#[test]
fn reject_unsafe_terms_even_when_canonical_target_is_outside() {
    let tree = Tree::new();
    let terms = tree.outside("dictionary");
    fs::write(&terms, "sample\n").unwrap();
    tree.write("inside", "sample");
    reject(&mut tree.with_terms(&tree.root.join("inside")));
    reject(&mut tree.with_terms(&tree.outside("missing")));
    reject(&mut tree.with_terms(tree.dir.path()));

    let alias = tree.outside("alias");
    symlink(&terms, &alias).unwrap();
    reject(&mut tree.with_terms(&alias));
    let parent = tree.outside("parent-alias");
    symlink(&tree.root, &parent).unwrap();
    reject(&mut tree.with_terms(&parent.join("../dictionary")));

    for name in [
        ["auth", "json"].join("."),
        ["sample", "plist"].join("."),
        ["sample", "pa\u{df}"].join("."),
    ] {
        let path = tree.outside(&name);
        fs::write(&path, "sample").unwrap();
        reject(&mut tree.with_terms(&path));
    }

    fs::write(&terms, b"\xff").unwrap();
    reject(&mut tree.with_terms(&terms));
    fs::write(&terms, "sample\n").unwrap();
    fs::hard_link(&terms, tree.root.join("linked-dictionary")).unwrap();
    reject(&mut tree.with_terms(&terms));
}

#[test]
fn reject_symlinked_and_multiply_linked_controls() {
    for name in [ALLOW, BINARY] {
        let tree = Tree::new();
        let outside = tree.outside("control");
        fs::write(&outside, "").unwrap();
        symlink(&outside, tree.root.join(name)).unwrap();
        reject(&mut tree.scan());

        let tree = Tree::new();
        symlink(tree.outside("missing"), tree.root.join(name)).unwrap();
        reject(&mut tree.scan());

        let tree = Tree::new();
        let outside = tree.outside("control");
        fs::write(&outside, "").unwrap();
        fs::hard_link(&outside, tree.root.join(name)).unwrap();
        reject(&mut tree.scan());
    }
}

#[test]
fn reject_unexpected_flags_and_argument_shapes() {
    let tree = Tree::new();
    let terms = tree.outside("dictionary");
    fs::write(&terms, "").unwrap();
    for args in [
        vec!["--show"],
        vec!["--git"],
        vec!["--allow-file", "other"],
        vec!["--terms-file"],
        vec!["--unknown"],
        vec!["extra"],
        vec!["--"],
    ] {
        reject(tree.scan().args(args));
    }
    reject(tree.with_terms(&terms).arg("--terms-file").arg(&terms));
    reject(cli().arg("--terms-file").arg(&terms).arg(&tree.root));
    fs::create_dir(tree.outside("--unexpected")).unwrap();
    reject(cli().current_dir(tree.dir.path()).arg("--unexpected"));
}

#[test]
fn control_and_term_limits_are_enforced_at_the_boundary() {
    let tree = Tree::new();
    let prefix = "unused\tterms\t";
    let mut row = format!("{prefix}{}", "a".repeat(64 * 1024 - prefix.len()));
    tree.write(ALLOW, &row);
    check(tree.scan(), [0; 10], 0);
    row.push('a');
    tree.write(ALLOW, row);
    reject(&mut tree.scan());

    let tree = Tree::new();
    let terms = tree.outside("dictionary");
    let mut dictionary = (0..128)
        .map(|i| format!("unit-{i:03}\n"))
        .collect::<String>();
    fs::write(&terms, &dictionary).unwrap();
    tree.write("data", "unit-127");
    check(tree.with_terms(&terms), [0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 0);
    dictionary.push_str("one-more\n");
    fs::write(&terms, dictionary).unwrap();
    reject(&mut tree.with_terms(&terms));
    fs::write(&terms, format!("#{}", "a".repeat(64 * 1024))).unwrap();
    reject(&mut tree.with_terms(&terms));
}

#[test]
fn permitted_hits_still_consume_the_per_file_match_budget() {
    let tree = Tree::new();
    let terms = tree.outside("dictionary");
    fs::write(&terms, "!\n?\n").unwrap();
    tree.write(ALLOW, "data\tterms\t!\ndata\tterms\t?\n");
    for (n, unchecked) in [(99_999, 0), (100_000, 0), (100_001, 1)] {
        tree.write(
            "data",
            format!("{}{}", "!".repeat(50_000), "?".repeat(n - 50_000)),
        );
        check(tree.with_terms(&terms), [0; 10], unchecked);
    }
}

#[test]
fn file_size_limit_precedes_binary_allowance() {
    let tree = Tree::new();
    let mut allow = String::new();
    for (name, size) in [("exact", 8 * MIB), ("over", 8 * MIB + 1)] {
        let file = File::create_new(tree.root.join(name)).unwrap();
        file.set_len(size as u64).unwrap();
        allow.push_str(&format!("{name}\t{}\n", digest(&vec![0; size])));
    }
    tree.write(BINARY, allow);
    check(tree.scan(), [0; 10], 1);
}

#[test]
fn aggregate_byte_limit_includes_binary_allowed_files() {
    let tree = Tree::new();
    let mut allow = String::new();
    let large_hash = digest(&vec![0; 8 * MIB]);
    let small_hash = digest(&vec![0; 5 * MIB]);
    for i in 0..17 {
        let name = format!("part-{i:02}");
        let (size, hash) = if i < 15 {
            (8 * MIB, &large_hash)
        } else {
            (5 * MIB, &small_hash)
        };
        let file = File::create_new(tree.root.join(&name)).unwrap();
        file.set_len(size as u64).unwrap();
        allow.push_str(&format!("{name}\t{hash}\n"));
    }
    tree.write(BINARY, allow);
    check(tree.scan(), [0; 10], 1);
}

#[test]
fn excessive_directory_depth_is_not_clean() {
    let tree = Tree::new();
    let mut path = tree.root.clone();
    for _ in 0..66 {
        path.push("d");
    }
    fs::create_dir_all(&path).unwrap();
    fs::write(path.join("data"), "ordinary").unwrap();
    check(tree.scan(), [0; 10], 1);
}

#[test]
fn global_entry_limit_applies_across_directories() {
    let tree = Tree::new();
    for group in 0..2 {
        let dir = tree.root.join(format!("group-{group}"));
        fs::create_dir(&dir).unwrap();
        for i in 0..25_000 {
            File::create_new(dir.join(i.to_string())).unwrap();
        }
    }
    let output = tree.scan().output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let mut prefix = String::new();
    for name in NAMES {
        prefix.push_str(&format!("{name} 0\n"));
    }
    prefix.push_str("unchecked ");
    let count = output
        .stdout
        .strip_prefix(prefix.as_bytes())
        .and_then(|s| s.strip_suffix(b"\n"))
        .and_then(|s| std::str::from_utf8(s).ok())
        .and_then(|s| s.parse::<u64>().ok());
    assert!(matches!(count, Some(n) if n > 0));
}

#[test]
fn broken_report_destination_is_an_io_error() {
    let tree = Tree::new();
    let (reader, writer) = UnixStream::pair().unwrap();
    drop(reader);
    let fd: OwnedFd = writer.into();
    let output = tree.scan().stdout(Stdio::from(fd)).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn hangul_names_are_scanned_including_decomposed_and_range_edges() {
    let tree = Tree::new();
    let names = [
        "업무.txt",
        "report.한글",
        "\u{110b}\u{1165}\u{11b8}\u{1106}\u{116e}.data",
        "report.\u{1112}\u{1161}\u{11ab}",
        "low.\u{ac00}",
        "high.\u{d7a3}",
        "jamo-low.\u{1100}",
        "jamo-high.\u{11ff}",
        "id_한π.txt",
    ];
    for name in names {
        tree.write(name, "ordinary");
    }
    check(tree.scan(), [0; 10], 0);
    for name in names {
        tree.write(name, email());
    }
    let n = names.len() as u64;
    check(tree.scan(), [0, 0, n, 0, 0, 0, 0, 0, 0, 0], 0);
}

#[test]
fn hangul_does_not_relax_sensitive_names_or_unresolved_unicode() {
    let tree = Tree::new();
    let names = [
        ["업무", "pem"].join("."),
        ["인증", "KEY"].join("."),
        ["비밀", "pa\u{df}"].join("."),
        ["", "env개발"].join("."),
        ["id", "_rsa한글"].concat(),
        "sample.p\u{e9}M".to_owned(),
        "report.한\u{e9}글".to_owned(),
        "id_π한글.txt".to_owned(),
        "jamo-before.\u{10ff}".to_owned(),
        "jamo-after.\u{1200}".to_owned(),
    ];
    for name in &names {
        tree.write(name, email());
    }
    let n = names.len() as u64;
    check(tree.scan(), [0, 0, 0, 0, 0, 0, 0, 0, n, 0], n);
}

#[test]
fn ambiguous_prefix_uses_the_actual_disk_spelling() {
    let tree = Tree::new();
    tree.write("id_\u{e9}한글.txt", email());
    let entry = fs::read_dir(&tree.root).unwrap().next().unwrap().unwrap();
    let label = entry.file_name().into_string().unwrap();
    // A decomposed accent leaves an ASCII 'e' that rules out the sensitive prefix.
    if label.starts_with("id_e\u{301}") {
        check(tree.scan(), [0, 0, 1, 0, 0, 0, 0, 0, 0, 0], 0);
    } else {
        assert!(label.starts_with("id_\u{e9}"));
        check(tree.scan(), [0, 0, 0, 0, 0, 0, 0, 0, 1, 0], 1);
    }
}

#[test]
fn hangul_allow_preserves_exact_disk_label() {
    let tree = Tree::new();
    let value = email();
    tree.write("업무.txt", &value);
    let entry = fs::read_dir(&tree.root).unwrap().next().unwrap().unwrap();
    let label = entry.file_name().into_string().unwrap();
    tree.write(ALLOW, format!("{label}\temail\t{value}\n"));
    check(tree.scan(), [0; 10], 0);
    tree.write("자료.txt", &value);
    check(tree.scan(), [0, 0, 1, 0, 0, 0, 0, 0, 0, 0], 0);
}

fn selected(tree: &Tree, label: &str) -> Command {
    let mut cmd = tree.scan();
    cmd.args(["--file", label]);
    cmd
}

#[test]
fn selected_file_ignores_siblings_and_preserves_relative_label() {
    let tree = Tree::new();
    let value = email();
    fs::create_dir(tree.root.join("nested")).unwrap();
    tree.write("nested/data", &value);
    tree.write("nested/other", &value);
    tree.write("opaque", b"\xff");
    symlink(tree.outside("missing"), tree.root.join("dangling")).unwrap();
    let hits = [0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    check(selected(&tree, "nested/data"), hits, 0);
    tree.write(ALLOW, format!("data\temail\t{value}\n"));
    check(selected(&tree, "nested/data"), hits, 0);
    tree.write(ALLOW, format!("nested/data\temail\t{value}\n"));
    check(selected(&tree, "nested/data"), [0; 10], 0);
    check(tree.scan(), hits, 2);
}

#[test]
fn selected_sensitive_file_is_blocked_even_with_binary_allowance() {
    use std::os::unix::fs::PermissionsExt;

    let tree = Tree::new();
    let name = ["sample", "PeM"].join(".");
    let value = email();
    tree.write(&name, &value);
    tree.write(BINARY, format!("{name}\t{}\n", digest(value.as_bytes())));
    let counts = [0, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    check(selected(&tree, &name), counts, 1);
    fs::set_permissions(tree.root.join(&name), fs::Permissions::from_mode(0)).unwrap();
    check(selected(&tree, &name), counts, 1);
}

#[test]
fn external_allow_replaces_text_rules_but_validates_defaults() {
    let tree = Tree::new();
    let terms = tree.outside("dictionary");
    let allow = tree.outside("exceptions");
    let value = email();
    fs::write(&terms, "marker\n").unwrap();
    fs::write(&allow, "sub/data\tterms\tmarker\n").unwrap();
    fs::create_dir(tree.root.join("sub")).unwrap();
    tree.write("sub/data", format!("{value}\nmarker"));
    tree.write(ALLOW, format!("sub/data\temail\t{value}\n"));
    tree.write("opaque", b"\xff");
    tree.write(BINARY, format!("opaque\t{}\n", digest(b"\xff")));
    check(tree.with_terms(&terms), [0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 0);
    let hits = [0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    let mut all = tree.with_terms(&terms);
    all.arg("--allow-file").arg(&allow);
    check(all, hits, 0);
    let mut one = tree.scan();
    one.arg("--allow-file")
        .arg(&allow)
        .args(["--file", "sub/data"]);
    one.arg("--terms-file").arg(&terms);
    check(one, hits, 0);
    tree.write(ALLOW, "malformed\n");
    reject(selected(&tree, "sub/data").arg("--allow-file").arg(&allow));
    tree.write(ALLOW, "");
    fs::write(&allow, "malformed\n").unwrap();
    reject(tree.scan().arg("--allow-file").arg(&allow));
}

#[test]
fn reject_selected_links_aliases_controls_and_git() {
    let tree = Tree::new();
    fs::create_dir(tree.root.join("sub")).unwrap();
    fs::create_dir(tree.root.join(".git")).unwrap();
    for name in [
        "sub/data",
        ".git/data",
        ALLOW,
        BINARY,
        "--other",
        "original",
    ] {
        tree.write(name, "");
    }
    symlink("sub", tree.root.join("alias")).unwrap();
    symlink("sub/data", tree.root.join("link")).unwrap();
    fs::hard_link(tree.root.join("original"), tree.root.join("hard")).unwrap();
    for label in [
        "",
        ".",
        "sub",
        "missing",
        "./sub/data",
        "sub/./data",
        "sub//data",
        "sub/data/",
        "sub/../sub/data",
        "../tree/sub/data",
        "Sub/data",
        "sub/Data",
        "alias/data",
        "link",
        "hard",
        "original",
        "--other",
        ALLOW,
        BINARY,
        ".PRIVACY-ALLOW",
        ".PRIVACY-BINARY-ALLOW",
        ".git",
        ".git/data",
        ".GIT/data",
    ] {
        reject(&mut selected(&tree, label));
    }
    reject(tree.scan().arg("--file").arg(tree.root.join("sub/data")));
    reject(
        tree.scan()
            .arg("--file")
            .arg(OsString::from_vec(vec![0xff])),
    );
    reject(tree.scan().arg("--file"));
    reject(selected(&tree, "sub/data").args(["--file", "sub/data"]));
}

#[test]
fn reject_duplicate_unsafe_or_shared_external_controls() {
    let tree = Tree::new();
    let allow = tree.outside("exceptions");
    let alias = tree.outside("alias");
    let sensitive = tree.outside(&["sample", "key"].join("."));
    fs::write(&allow, "").unwrap();
    fs::write(&sensitive, "").unwrap();
    symlink(&allow, &alias).unwrap();
    tree.write("inside", "");
    reject(tree.scan().arg("--allow-file"));
    reject(
        tree.scan()
            .arg("--allow-file")
            .arg(&allow)
            .arg("--allow-file")
            .arg(&allow),
    );
    for path in [
        tree.root.join("inside"),
        alias,
        sensitive,
        tree.outside("missing"),
    ] {
        reject(tree.scan().arg("--allow-file").arg(path));
    }
    for path in [
        &allow,
        &tree.outside("EXCEPTIONS"),
        &tree.root.join("../exceptions"),
    ] {
        reject(tree.with_terms(&allow).arg("--allow-file").arg(path));
    }
    let hard = tree.outside("hard");
    fs::hard_link(&allow, &hard).unwrap();
    reject(tree.scan().arg("--allow-file").arg(&hard));
    reject(tree.with_terms(&allow).arg("--allow-file").arg(&hard));
}
