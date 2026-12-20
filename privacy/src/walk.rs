use crate::Summary;
use crate::rules::{Rules, decode, sensitive};
use std::fs::{self, File, Metadata};
use std::io::{ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const FILE_LIMIT: u64 = 8 * 1024 * 1024;
const CONFIG_LIMIT: u64 = 64 * 1024;
const HISTORY_LIMIT: u64 = 8 * 1024 * 1024;
const TOTAL_LIMIT: u64 = 128 * 1024 * 1024;
const ENTRY_LIMIT: usize = 50_000;
const DEPTH_LIMIT: usize = 64;
const ALLOW: &str = ".privacy-allow";
const BINARY_ALLOW: &str = ".privacy-binary-allow";
const RESERVED: [&str; 3] = [".git", ALLOW, BINARY_ALLOW];

#[cfg(test)]
std::thread_local! {
    static OPEN_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn checked_path(path: &Path) -> Result<PathBuf, ()> {
    let text = path.to_str().ok_or(())?;
    if text.is_empty() || text.starts_with('-') {
        return Err(());
    }

    // Check each prefix before resolving any parent components. Components
    // also expose a final symlink hidden by a trailing slash or current dir.
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component.as_os_str());
        if fs::symlink_metadata(&prefix).map_err(|_| ())?.is_symlink() {
            return Err(());
        }
    }

    fs::symlink_metadata(path).map_err(|_| ())?;
    let canonical = path.canonicalize().map_err(|_| ())?;
    canonical.to_str().ok_or(())?;
    Ok(canonical)
}

fn filename(path: &Path) -> Result<&str, ()> {
    path.file_name().and_then(|name| name.to_str()).ok_or(())
}

fn same_file(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

fn metadata_if_present(path: &Path) -> Result<Option<Metadata>, ()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

fn read_regular(
    path: &Path,
    metadata: &Metadata,
    limit: u64,
    remaining: &mut u64,
) -> Result<Vec<u8>, ()> {
    let size = metadata.len();
    if !metadata.is_file() || metadata.nlink() != 1 || size > limit.min(*remaining) {
        return Err(());
    }

    // The staging tree is static. Recheck the opened file before reading.
    #[cfg(test)]
    OPEN_ATTEMPTS.with(|count| count.set(count.get() + 1));
    let file = File::open(path).map_err(|_| ())?;
    let opened = file.metadata().map_err(|_| ())?;
    if !opened.is_file()
        || opened.nlink() != 1
        || !same_file(&opened, metadata)
        || opened.len() != size
    {
        return Err(());
    }

    let bound = (size + 1).min(*remaining);
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(bound as usize).map_err(|_| ())?;
    let result = file.take(bound).read_to_end(&mut bytes);

    // A failed read can still have appended bytes to the buffer.
    *remaining -= bytes.len() as u64;
    result.map_err(|_| ())?;
    if bytes.len() as u64 != size {
        return Err(());
    }
    Ok(bytes)
}

struct ExternalConfig {
    path: PathBuf,
    metadata: Metadata,
}

impl ExternalConfig {
    fn new(input: &Path, root: &Path, root_metadata: &Metadata) -> Result<Self, ()> {
        Self::with_limit(input, root, root_metadata, CONFIG_LIMIT)
    }

    fn with_limit(
        input: &Path,
        root: &Path,
        root_metadata: &Metadata,
        limit: u64,
    ) -> Result<Self, ()> {
        if sensitive(filename(input)?) {
            return Err(());
        }

        let path = checked_path(input)?;
        if path.starts_with(root) || sensitive(filename(&path)?) {
            return Err(());
        }

        // A case-insensitive lookup can spell an ancestor differently from
        // the root even when both names identify the same directory.
        for ancestor in path.ancestors().skip(1) {
            let metadata = fs::symlink_metadata(ancestor).map_err(|_| ())?;
            if same_file(&metadata, root_metadata) {
                return Err(());
            }
        }

        let metadata = fs::symlink_metadata(&path).map_err(|_| ())?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > limit {
            return Err(());
        }

        // Check the actual basename as well as the supplied and canonical
        // spellings. A filesystem may preserve an alias during canonicalization.
        let parent = path.parent().ok_or(())?;
        let mut found = false;
        for entry in fs::read_dir(parent).map_err(|_| ())?.take(ENTRY_LIMIT) {
            let entry = entry.map_err(|_| ())?;
            if entry.file_name() == path.file_name().ok_or(())? {
                found = true;
                break;
            }

            use std::os::unix::fs::DirEntryExt;
            if entry.ino() == metadata.ino() {
                let actual = fs::symlink_metadata(entry.path()).map_err(|_| ())?;
                if same_file(&actual, &metadata) {
                    let name = entry.file_name();
                    if sensitive(name.to_str().ok_or(())?) {
                        return Err(());
                    }
                    found = true;
                    break;
                }
            }
        }
        if !found {
            return Err(());
        }

        Ok(Self { path, metadata })
    }

    fn read(&self, remaining: &mut u64) -> Result<String, ()> {
        let bytes = read_regular(&self.path, &self.metadata, CONFIG_LIMIT, remaining)?;
        decode(&bytes)
    }
}

fn read_config(path: &Path, remaining: &mut u64) -> Result<Option<String>, ()> {
    if sensitive(filename(path)?) {
        return Err(());
    }
    let Some(metadata) = metadata_if_present(path)? else {
        return Ok(None);
    };
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(());
    }
    let canonical = path.canonicalize().map_err(|_| ())?;
    if sensitive(filename(&canonical)?) {
        return Err(());
    }
    let bytes = read_regular(path, &metadata, CONFIG_LIMIT, remaining)?;
    decode(&bytes).map(Some)
}

fn selected_label(file: &Path) -> Result<&str, ()> {
    // Path::components would discard repeated separators and internal dots.
    // Validate the original Unix argument before performing any path joins.
    let raw = file.as_os_str().as_bytes();
    let label = std::str::from_utf8(raw).map_err(|_| ())?;
    if raw.is_empty() || raw.starts_with(b"-") || raw.contains(&0) {
        return Err(());
    }

    for (index, component) in label.split('/').enumerate() {
        if index >= DEPTH_LIMIT
            || matches!(component, "" | "." | "..")
            || RESERVED
                .iter()
                .any(|reserved| component.eq_ignore_ascii_case(reserved))
        {
            return Err(());
        }
    }
    Ok(label)
}

struct Walk {
    root: PathBuf,
    rules: Rules,
    summary: Summary,
    entries_left: usize,
    bytes_left: u64,
}

impl Walk {
    fn directory(&mut self, relative: &Path, depth: usize) -> Result<(), ()> {
        let entries = fs::read_dir(self.root.join(relative)).map_err(|_| ())?;
        let mut names = Vec::new();

        for entry in entries {
            if depth >= DEPTH_LIMIT || self.entries_left == 0 {
                // An incomplete listing cannot supply a deterministic subset.
                return Err(());
            }
            self.entries_left -= 1;
            match entry {
                Ok(entry) => names.push(entry.file_name()),
                Err(_) => self.summary.unchecked += 1,
            }
        }

        names.sort_unstable();
        for name in names {
            let child = relative.join(name);
            if self.entry(&child, depth + 1).is_err() {
                self.summary.unchecked += 1;
            }
        }
        Ok(())
    }

    fn entry(&mut self, relative: &Path, depth: usize) -> Result<(), ()> {
        let label = relative.to_str().ok_or(())?;
        let name = filename(relative)?;
        if depth == 1 && matches!(name, ALLOW | BINARY_ALLOW) {
            return Ok(());
        }

        let path = self.root.join(relative);
        let metadata = fs::symlink_metadata(&path).map_err(|_| ())?;
        if metadata.is_dir() {
            if depth == 1 && name == ".git" {
                return Ok(());
            }
            return self.directory(relative, depth);
        }

        self.scan_file(label, name, &path, &metadata)
    }

    fn scan_file(
        &mut self,
        label: &str,
        name: &str,
        path: &Path,
        metadata: &Metadata,
    ) -> Result<(), ()> {
        if sensitive(name) {
            self.summary.counts[8] += 1;
            return Err(());
        }

        let bytes = read_regular(path, metadata, FILE_LIMIT, &mut self.bytes_left)?;
        self.rules.scan(label, &bytes, &mut self.summary);
        Ok(())
    }

    fn selected(&mut self, label: &str) -> Result<(), ()> {
        let mut parent = self.root.clone();
        let mut components = label.split('/').peekable();

        while let Some(component) = components.next() {
            // Complete each listing within the shared entry budget. A
            // successful lookup alone does not establish the disk spelling.
            let mut found = false;
            for entry in fs::read_dir(&parent).map_err(|_| ())? {
                self.entries_left = self.entries_left.checked_sub(1).ok_or(())?;
                let entry = entry.map_err(|_| ())?;
                if entry.file_name().as_bytes() == component.as_bytes() {
                    found = true;
                }
            }
            if !found {
                return Err(());
            }

            let path = parent.join(component);
            let metadata = fs::symlink_metadata(&path).map_err(|_| ())?;
            if metadata.is_symlink() {
                return Err(());
            }

            // Also reject filesystem aliases beyond ASCII case folding.
            for reserved in RESERVED {
                if let Some(other) = metadata_if_present(&parent.join(reserved))? {
                    if same_file(&metadata, &other) {
                        return Err(());
                    }
                }
            }

            if components.peek().is_some() {
                if !metadata.is_dir() {
                    return Err(());
                }
                parent = path;
                continue;
            }

            if !metadata.is_file() || metadata.nlink() != 1 {
                return Err(());
            }

            // Invalid selections are configuration errors. A valid target
            // that cannot be scanned has the same accounting as a tree entry.
            if self.scan_file(label, component, &path, &metadata).is_err() {
                self.summary.unchecked += 1;
            }
            return Ok(());
        }

        Err(())
    }
}

#[cfg(test)]
pub(crate) fn scan(
    root: &Path,
    terms: Option<&Path>,
    allow: Option<&Path>,
    file: Option<&Path>,
) -> Result<Summary, ()> {
    scan_with_history(root, terms, allow, file, None)
}

pub(crate) fn scan_with_history(
    root: &Path,
    terms: Option<&Path>,
    allow: Option<&Path>,
    file: Option<&Path>,
    history: Option<&Path>,
) -> Result<Summary, ()> {
    if file.is_some() && history.is_some() {
        return Err(());
    }
    let selected = file.map(selected_label).transpose()?;
    let root = checked_path(root)?;
    let root_metadata = fs::symlink_metadata(&root).map_err(|_| ())?;
    if !root_metadata.is_dir() {
        return Err(());
    }

    let terms = terms
        .map(|input| ExternalConfig::new(input, &root, &root_metadata))
        .transpose()?;
    let allow = allow
        .map(|input| ExternalConfig::new(input, &root, &root_metadata))
        .transpose()?;

    let history = history
        .map(|input| ExternalConfig::with_limit(input, &root, &root_metadata, HISTORY_LIMIT))
        .transpose()?;

    if let Some(history) = &history {
        for config in terms.iter().chain(allow.iter()) {
            if same_file(&history.metadata, &config.metadata) {
                return Err(());
            }
        }
    }

    if let (Some(terms), Some(allow)) = (&terms, &allow) {
        if same_file(&terms.metadata, &allow.metadata) {
            return Err(());
        }
    }

    let mut bytes_left = TOTAL_LIMIT;
    let terms = terms
        .as_ref()
        .map(|config| config.read(&mut bytes_left))
        .transpose()?;
    let default_allow = read_config(&root.join(ALLOW), &mut bytes_left)?;
    let binary = read_config(&root.join(BINARY_ALLOW), &mut bytes_left)?;
    let external_allow = allow
        .as_ref()
        .map(|config| config.read(&mut bytes_left))
        .transpose()?;

    // An explicit text allow list replaces the default entries, including
    // when empty. The default must still pass the original strict parser.
    if external_allow.is_some() && default_allow.is_some() {
        Rules::new(None, default_allow.as_deref(), None)?;
    }
    let rules = Rules::new(
        terms.as_deref(),
        external_allow.as_deref().or(default_allow.as_deref()),
        binary.as_deref(),
    )?;

    let mut walk = Walk {
        root,
        rules,
        summary: Summary::default(),
        entries_left: ENTRY_LIMIT,
        bytes_left,
    };
    if let Some(history) = history {
        // Preserve the raw NUL framing and charge the shared tree budget.
        let bytes = read_regular(
            &history.path,
            &history.metadata,
            HISTORY_LIMIT,
            &mut walk.bytes_left,
        )?;
        // Current staging exceptions must never suppress historical findings.
        let history_rules = Rules::new(terms.as_deref(), None, None)?;
        crate::history::scan(&bytes, &history_rules, &mut walk.summary);
    }
    if let Some(label) = selected {
        walk.selected(label)?;
    } else if walk.directory(Path::new(""), 0).is_err() {
        walk.summary.unchecked += 1;
    }
    Ok(walk.summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::TempDir;

    fn staging() -> TempDir {
        let base = std::env::temp_dir().canonicalize().unwrap();
        tempfile::tempdir_in(base).unwrap()
    }

    #[test]
    fn sensitive_selected_and_tree_targets_are_never_opened() {
        let dir = staging();
        let root = dir.path();
        let names = [
            ["mock", "pem"].join("."),
            ["auth", "json"].join("."),
            ["", "env", "mock"].join("."),
        ];
        for name in &names {
            let path = root.join(name);
            fs::write(&path, b"synthetic").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0)).unwrap();
        }

        OPEN_ATTEMPTS.set(0);
        for name in &names {
            let summary = scan(root, None, None, Some(Path::new(name))).unwrap();
            assert_eq!(summary.counts, [0, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
            assert_eq!(summary.unchecked, 1);
            assert_eq!(OPEN_ATTEMPTS.get(), 0);
        }

        let summary = scan(root, None, None, None).unwrap();
        let count = names.len() as u64;
        assert_eq!(summary.counts, [0, 0, 0, 0, 0, 0, 0, 0, count, 0]);
        assert_eq!(summary.unchecked, count);
        assert_eq!(OPEN_ATTEMPTS.get(), 0);
    }

    #[test]
    fn ordinary_selected_and_tree_targets_reach_the_open_counter() {
        let dir = staging();
        let root = dir.path();
        let name = Path::new("ordinary");
        fs::write(root.join(name), b"synthetic").unwrap();

        for file in [Some(name), None] {
            OPEN_ATTEMPTS.set(0);
            let summary = scan(root, None, None, file).unwrap();
            assert_eq!(summary.counts, [0; 10]);
            assert_eq!(summary.unchecked, 0);
            assert_eq!(OPEN_ATTEMPTS.get(), 1);
        }
    }

    #[test]
    fn selected_labels_reject_normalization_and_reserved_components() {
        let dir = staging();
        let root = dir.path();
        fs::create_dir(root.join("nested")).unwrap();
        fs::write(root.join("nested/data"), b"synthetic").unwrap();
        fs::create_dir(root.join("nested/.git")).unwrap();
        fs::write(root.join("nested/.git/data"), b"synthetic").unwrap();
        fs::write(root.join("nested/.privacy-allow"), b"synthetic").unwrap();
        fs::write(root.join("nested/.PRIVACY-BINARY-ALLOW"), b"synthetic").unwrap();

        for label in [
            "",
            ".",
            "..",
            "./nested/data",
            "nested/./data",
            "nested//data",
            "nested/data/",
            "nested/../nested/data",
            "nested/Data",
            "Nested/data",
            "nested",
            "nested/.git/data",
            "nested/.GIT/data",
            "nested/.privacy-allow",
            "nested/.PRIVACY-BINARY-ALLOW",
            "-target",
        ] {
            assert!(scan(root, None, None, Some(Path::new(label))).is_err());
        }

        let absolute = root.join("nested/data");
        assert!(scan(root, None, None, Some(&absolute)).is_err());
        let invalid = OsString::from_vec(vec![b'x', 0xff]);
        assert!(scan(root, None, None, Some(Path::new(&invalid))).is_err());

        let excessive = vec!["d"; DEPTH_LIMIT + 1].join("/");
        assert!(selected_label(Path::new(&excessive)).is_err());

        let summary = scan(root, None, None, Some(Path::new("nested/data"))).unwrap();
        assert_eq!(summary.counts, [0; 10]);
        assert_eq!(summary.unchecked, 0);

        OPEN_ATTEMPTS.set(0);
        let summary = scan(root, None, None, None).unwrap();
        assert_eq!(summary.unchecked, 0);
        assert_eq!(OPEN_ATTEMPTS.get(), 4);
    }

    #[test]
    fn selected_links_and_linked_prefixes_are_configuration_errors() {
        let dir = staging();
        let root = dir.path();
        fs::create_dir(root.join("nested")).unwrap();
        fs::write(root.join("nested/data"), b"synthetic").unwrap();
        symlink(root.join("nested"), root.join("alias")).unwrap();
        symlink(root.join("nested/data"), root.join("link")).unwrap();
        fs::hard_link(root.join("nested/data"), root.join("hard")).unwrap();

        OPEN_ATTEMPTS.set(0);
        for label in ["alias/data", "link", "hard", "nested/data"] {
            assert!(scan(root, None, None, Some(Path::new(label))).is_err());
        }
        assert_eq!(OPEN_ATTEMPTS.get(), 0);
    }

    #[test]
    fn external_allow_replaces_default_and_preserves_exact_selected_label() {
        let dir = staging();
        let root = dir.path().join("tree");
        fs::create_dir_all(root.join("nested")).unwrap();
        let terms = dir.path().join("dictionary");
        let allow = dir.path().join("exceptions");
        let label = Path::new("nested/data");
        fs::write(&terms, "first-marker\nsecond-marker\n").unwrap();
        fs::write(root.join(label), "first-marker\nsecond-marker\n").unwrap();
        fs::write(root.join(ALLOW), "nested/data\tterms\tfirst-marker\n").unwrap();
        fs::write(&allow, "nested/data\tterms\tsecond-marker\n").unwrap();

        for file in [None, Some(label)] {
            let summary = scan(&root, Some(&terms), Some(&allow), file).unwrap();
            assert_eq!(summary.counts, [0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            assert_eq!(summary.unchecked, 0);
        }

        fs::write(&allow, "").unwrap();
        let summary = scan(&root, Some(&terms), Some(&allow), Some(label)).unwrap();
        assert_eq!(summary.counts[9], 2);

        fs::write(root.join(ALLOW), "malformed").unwrap();
        assert!(scan(&root, Some(&terms), Some(&allow), Some(label)).is_err());

        fs::write(root.join(ALLOW), "").unwrap();
        fs::write(&allow, "malformed").unwrap();
        assert!(scan(&root, Some(&terms), Some(&allow), None).is_err());
    }

    #[test]
    fn history_requires_a_distinct_external_regular_file_before_open() {
        let dir = staging();
        let root = dir.path().join("tree");
        let outside = dir.path().join("exports");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        let history = outside.join("history.log");
        let inside = root.join("history.log");
        let secret = outside.join(["mock", "pem"].join("."));
        let link = dir.path().join("link");
        let prefix = dir.path().join("linked-exports");
        fs::write(&history, b"").unwrap();
        fs::write(&inside, b"").unwrap();
        fs::write(&secret, b"").unwrap();
        symlink(&history, &link).unwrap();
        symlink(&outside, &prefix).unwrap();

        OPEN_ATTEMPTS.set(0);
        for path in [
            inside.clone(),
            outside.join("../tree/history.log"),
            outside.join("missing"),
            outside.clone(),
            secret,
            link,
            prefix.join("history.log"),
        ] {
            assert!(scan_with_history(&root, None, None, None, Some(&path)).is_err());
        }
        let alias = outside.join("./history.log");
        assert!(scan_with_history(&root, Some(&history), None, None, Some(&alias)).is_err());
        assert!(scan_with_history(&root, None, Some(&history), None, Some(&alias)).is_err());
        assert!(
            scan_with_history(
                &root,
                None,
                None,
                Some(Path::new("history.log")),
                Some(&history),
            )
            .is_err()
        );
        let case_alias = outside.join("HISTORY.LOG");
        if case_alias.exists() {
            assert!(
                scan_with_history(&root, Some(&history), None, None, Some(&case_alias)).is_err()
            );
        }
        let hard = outside.join("hard");
        fs::hard_link(&history, &hard).unwrap();
        for path in [&history, &hard] {
            assert!(scan_with_history(&root, None, None, None, Some(path)).is_err());
        }
        assert_eq!(OPEN_ATTEMPTS.get(), 0);
    }

    #[test]
    fn history_size_limit_does_not_expand_configuration_limits() {
        let dir = staging();
        let root = dir.path().join("tree");
        fs::create_dir(&root).unwrap();
        let history = dir.path().join("history.log");
        fs::write(&history, vec![b'\n'; CONFIG_LIMIT as usize + 1]).unwrap();

        OPEN_ATTEMPTS.set(0);
        assert!(scan(&root, Some(&history), None, None).is_err());
        assert!(scan(&root, None, Some(&history), None).is_err());
        assert_eq!(OPEN_ATTEMPTS.get(), 0);
        let summary = scan_with_history(&root, None, None, None, Some(&history)).unwrap();
        assert!(summary.unchecked > 0);
        assert_eq!(OPEN_ATTEMPTS.get(), 1);

        let file = File::create(&history).unwrap();
        file.set_len(HISTORY_LIMIT + 1).unwrap();
        drop(file);
        OPEN_ATTEMPTS.set(0);
        assert!(scan_with_history(&root, None, None, None, Some(&history)).is_err());
        assert_eq!(OPEN_ATTEMPTS.get(), 0);
    }

    #[test]
    fn history_adds_to_tree_counts_without_inheriting_current_exceptions() {
        let dir = staging();
        let root = dir.path().join("tree");
        fs::create_dir(&root).unwrap();
        let history = dir.path().join("history.log");
        let terms = dir.path().join("dictionary");
        let allow = dir.path().join("exceptions");
        fs::write(&terms, "first-marker\nsecond-marker\n").unwrap();
        fs::write(root.join("data"), "first-marker\nsecond-marker\n").unwrap();
        let exceptions = concat!(
            "data\tterms\tfirst-marker\n",
            "<git-history>\tterms\tfirst-marker\n",
            "<git-history:data>\tterms\tfirst-marker\n",
        );
        fs::write(root.join(ALLOW), exceptions).unwrap();
        fs::write(&allow, exceptions).unwrap();
        fs::write(
            &history,
            concat!(
                "\0Author\nauthor\nCommitter\ncommitter\nfirst-marker\n\0\n",
                "diff --git a/data b/data\n",
                "index 1234567..89abcde 100644\n",
                "--- a/data\n",
                "+++ b/data\n",
                "@@ -1 +1 @@\n",
                "-first-marker\n",
                "+first-marker\n",
            ),
        )
        .unwrap();

        for external in [None, Some(allow.as_path())] {
            let tree = scan(&root, Some(&terms), external, None).unwrap();
            assert_eq!(tree.counts[9], 1);
            assert_eq!(tree.unchecked, 0);
            let combined =
                scan_with_history(&root, Some(&terms), external, None, Some(&history)).unwrap();
            assert_eq!(combined.counts, [0, 0, 0, 0, 0, 0, 0, 0, 0, 4]);
            assert_eq!(combined.unchecked, 0);
        }
    }

    #[test]
    fn unsafe_or_shared_external_controls_are_rejected_before_open() {
        let dir = staging();
        let root = dir.path().join("tree");
        fs::create_dir(&root).unwrap();
        let outside = dir.path().join("control");
        let inside = root.join("control");
        let secret = dir.path().join(["mock", "key"].join("."));
        let link = dir.path().join("alias");
        fs::write(&outside, "").unwrap();
        fs::write(&inside, "").unwrap();
        fs::write(&secret, "").unwrap();
        symlink(&outside, &link).unwrap();

        OPEN_ATTEMPTS.set(0);
        assert!(scan(&root, Some(&outside), Some(&outside), None).is_err());
        assert!(
            scan(
                &root,
                Some(&outside),
                Some(&dir.path().join("./control")),
                None
            )
            .is_err()
        );
        assert!(scan(&root, None, Some(&inside), None).is_err());
        assert!(scan(&root, None, Some(&secret), None).is_err());
        assert!(scan(&root, Some(&secret), None, None).is_err());
        assert!(scan(&root, None, Some(&link), None).is_err());

        let case_alias = dir.path().join("CONTROL");
        if case_alias.exists() {
            assert!(scan(&root, Some(&outside), Some(&case_alias), None).is_err());
        }

        let hard = dir.path().join("hard");
        fs::hard_link(&outside, &hard).unwrap();
        assert!(scan(&root, None, Some(&hard), None).is_err());
        assert_eq!(OPEN_ATTEMPTS.get(), 0);
    }
}
