use crate::Summary;
use crate::rules::{Rules, sensitive};

const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_COMMITS: usize = 8192;
const MAX_FILES: usize = 16_384;
const MAX_HUNKS: usize = 32_768;
const MAX_LINES: usize = 262_144;
const MAX_TEXT: usize = 512 * 1024;
const LABEL: &str = "<git-history>";
const NO_NEWLINE: &str = r"\ No newline at end of file";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Edit,
    Add,
    Delete,
    NoHunks,
}

fn mode(value: &str) -> bool {
    matches!(value, "100644" | "100755" | "120000")
}

fn object_id(value: &str) -> bool {
    (4..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn empty_blob(id: &str) -> bool {
    // Git can omit the entire hunk for an added or deleted empty file.
    "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391".starts_with(id)
        || "473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813".starts_with(id)
}

fn headers(text: &str) -> Option<Change> {
    let mut lines = text.split('\n');
    let (path, other) = lines.next()?.strip_prefix("a/")?.split_once(" b/")?;
    if path != other
        || path.len() > 4096
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
        || path.split('/').any(|part| matches!(part, "" | "." | ".."))
        || sensitive(path.rsplit('/').next()?)
    {
        return None;
    }

    let mut line = lines.next()?;
    let mut change = Change::Edit;
    let mut explicit_mode = false;
    if let Some(value) = line.strip_prefix("new file mode ") {
        mode(value).then_some(())?;
        change = Change::Add;
        explicit_mode = true;
        line = lines.next()?;
    } else if let Some(value) = line.strip_prefix("deleted file mode ") {
        mode(value).then_some(())?;
        change = Change::Delete;
        explicit_mode = true;
        line = lines.next()?;
    } else if let Some(old) = line.strip_prefix("old mode ") {
        let new = lines.next()?.strip_prefix("new mode ")?;
        (mode(old) && mode(new) && old != new).then_some(())?;
        explicit_mode = true;
        let Some(next) = lines.next() else {
            return Some(Change::NoHunks);
        };
        line = next;
    }

    let index = line.strip_prefix("index ")?;
    let ids = if explicit_mode {
        index
    } else {
        let (ids, value) = index.split_once(' ')?;
        mode(value).then_some(())?;
        ids
    };
    let (old, new) = ids.split_once("..")?;
    if !object_id(old) || !object_id(new) || old == new {
        return None;
    }
    let zero = |id: &str| id.bytes().all(|b| b == b'0');
    if zero(old) != (change == Change::Add) || zero(new) != (change == Change::Delete) {
        return None;
    }

    let Some(before) = lines.next() else {
        return match change {
            Change::Add if empty_blob(new) => Some(Change::NoHunks),
            Change::Delete if empty_blob(old) => Some(Change::NoHunks),
            _ => None,
        };
    };
    let after = lines.next()?;
    let before_ok = if change == Change::Add {
        before == "--- /dev/null"
    } else {
        before.strip_prefix("--- a/") == Some(path)
    };
    let after_ok = if change == Change::Delete {
        after == "+++ /dev/null"
    } else {
        after.strip_prefix("+++ b/") == Some(path)
    };
    (before_ok && after_ok && lines.next().is_none()).then_some(change)
}

fn number(text: &str) -> Option<usize> {
    if text.is_empty()
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

// Convert Git's one-based nonempty ranges and zero-width insertion
// positions to a common zero-based offset and a line count.
fn range(text: &str) -> Option<(usize, usize)> {
    let (start, count) = match text.split_once(',') {
        Some((start, count)) => (number(start)?, number(count)?),
        None => (number(text)?, 1),
    };
    let offset = if count == 0 {
        start
    } else {
        start.checked_sub(1)?
    };
    offset.checked_add(count)?;
    Some((offset, count))
}

fn check_hunk(section: &str, change: Change, previous: &mut Option<[usize; 2]>) -> Option<()> {
    let mut lines = section.split('\n').peekable();
    let (ranges, heading) = lines.next()?.strip_prefix(" -")?.split_once(" @@")?;
    if !heading.is_empty() && !heading.starts_with(' ') {
        return None;
    }
    let (old, new) = ranges.split_once(" +")?;
    let (a, removed) = range(old)?;
    let (b, added) = range(new)?;
    let last = (*previous)?;
    if a.checked_sub(last[0])? != b.checked_sub(last[1])?
        || (removed == 0 && added == 0)
        || (change == Change::Add && (a != 0 || removed != 0))
        || (change == Change::Delete && (b != 0 || added != 0))
        || change == Change::NoHunks
    {
        return None;
    }

    let mut left = [removed, added];
    let mut changed = false;
    let mut final_line = false;
    while let Some(line) = lines.next() {
        let sides = match line.as_bytes().first()? {
            b'-' => [true, false],
            b'+' => [false, true],
            b' ' => [true, true],
            _ => return None,
        };
        changed |= sides[0] != sides[1];
        let marker = lines.next_if(|next| *next == NO_NEWLINE).is_some();
        for side in 0..2 {
            if sides[side] {
                left[side] = left[side].checked_sub(1)?;
                if marker && left[side] != 0 {
                    return None;
                }
            }
        }
        final_line |= marker;
    }
    if !changed || left != [0, 0] {
        return None;
    }

    *previous = if final_line {
        None
    } else {
        Some([a.checked_add(removed)?, b.checked_add(added)?])
    };
    Some(())
}

struct History<'a> {
    rules: &'a Rules,
    summary: &'a mut Summary,
    files_left: usize,
    hunks_left: usize,
    payload: String,
}

impl History<'_> {
    fn file(&mut self, block: &str) -> Option<()> {
        self.files_left = self.files_left.checked_sub(1)?;
        let mut sections = block.split("\n@@").peekable();
        let change = headers(sections.next()?);
        let mut valid = match change {
            Some(Change::NoHunks) => sections.peek().is_none(),
            Some(_) => sections.peek().is_some(),
            None => false,
        };
        let mut previous = Some([0, 0]);

        for section in sections {
            self.hunks_left = self.hunks_left.checked_sub(1)?;
            if section.len() > MAX_TEXT {
                self.summary.unchecked += 1;
                continue;
            }
            if check_hunk(section, change.unwrap_or(Change::Edit), &mut previous).is_none() {
                valid = false;
            }

            // Keep scanning recognizable payload even when validation failed.
            // A deletion beginning "--- " is data once inside a hunk.
            self.payload.clear();
            self.payload.try_reserve(section.len()).ok()?;
            for line in section.split('\n').skip(1) {
                if let Some(content) = line.strip_prefix(['+', '-', ' ']) {
                    self.payload.push_str(content);
                    self.payload.push('\n');
                }
            }
            if !self.payload.is_empty() {
                self.rules
                    .scan(LABEL, self.payload.as_bytes(), self.summary);
            }
        }
        if !valid {
            self.summary.unchecked += 1;
        }
        Some(())
    }

    fn patch(&mut self, text: &str) -> Option<()> {
        if !text.is_empty() && !text.ends_with('\n') {
            self.summary.unchecked += 1;
        }
        let text = text.trim_matches('\n');
        if text.is_empty() {
            return Some(());
        }

        let mut blocks = text.split("\ndiff --git ");
        let first = blocks.next()?;
        if let Some(block) = first.strip_prefix("diff --git ") {
            self.file(block)?;
        } else {
            self.summary.unchecked += 1;
        }
        for block in blocks {
            self.file(block)?;
        }
        Some(())
    }

    fn read(&mut self, bytes: &[u8]) -> Option<()> {
        if bytes.is_empty()
            || bytes.len() > MAX_BYTES
            || bytes
                .split(|&b| b == b'\n' || b == 0)
                .enumerate()
                .any(|(index, line)| index >= MAX_LINES || line.len() > MAX_TEXT)
        {
            return None;
        }

        let mut parts = bytes.split(|&b| b == 0);
        let prefix = parts.next()?;
        if prefix.len() == bytes.len() {
            return None;
        }
        if !prefix.iter().all(u8::is_ascii_whitespace) {
            self.summary.unchecked += 1;
        }

        let mut commits_left = MAX_COMMITS;
        while let Some(meta) = parts.next() {
            commits_left = commits_left.checked_sub(1)?;
            if meta.len() > MAX_TEXT || std::str::from_utf8(meta).is_err() {
                self.summary.unchecked += 1;
            } else {
                if meta.iter().filter(|&&b| b == b'\n').take(4).count() != 4 {
                    self.summary.unchecked += 1;
                }
                self.rules.scan(LABEL, meta, self.summary);
            }

            let patch = parts.next()?;
            match std::str::from_utf8(patch) {
                Ok(text) => self.patch(text)?,
                Err(_) => self.summary.unchecked += 1,
            }
        }
        Some(())
    }
}

// The caller supplies history-only rules constructed without allow lists.
// Framing cannot establish which refs or merge comparisons were exported.
pub(crate) fn scan(bytes: &[u8], rules: &Rules, summary: &mut Summary) {
    let mut history = History {
        rules,
        summary,
        files_left: MAX_FILES,
        hunks_left: MAX_HUNKS,
        payload: String::new(),
    };
    if history.read(bytes).is_none() {
        history.summary.unchecked += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const META: &str = "\0writer\nsender\neditor\ncontact\nmessage\n\0\n\n";
    const EDIT: &str = "diff --git a/data b/data\n\
                        index 1234567..abcdef0 100644\n\
                        --- a/data\n\
                        +++ b/data\n";
    const ADD: &str = "diff --git a/data b/data\n\
                       new file mode 100644\n\
                       index 0000000..abcdef0\n\
                       --- /dev/null\n\
                       +++ b/data\n";
    const DELETE: &str = "diff --git a/data b/data\n\
                          deleted file mode 100644\n\
                          index 1234567..0000000\n\
                          --- a/data\n\
                          +++ /dev/null\n";

    fn run(bytes: impl AsRef<[u8]>) -> Summary {
        let rules = Rules::new(Some("quartz-marker\n"), None, None).unwrap();
        let mut summary = Summary::default();
        scan(bytes.as_ref(), &rules, &mut summary);
        summary
    }

    #[test]
    fn metadata_and_multiple_commits() {
        let meta = "\0quartz-marker\nsender\neditor\ncontact\nquartz-marker\n\0";
        let result = run(format!(
            "{meta}\n\n{ADD}@@ -0,0 +1 @@\n+quartz-marker\n\n\
             {META}{DELETE}@@ -1 +0,0 @@\n-quartz-marker\n"
        ));
        assert_eq!(result.unchecked, 0);
        assert_eq!(result.counts, [0, 0, 0, 0, 0, 0, 0, 0, 0, 4]);
    }

    #[test]
    fn separate_merge_comparisons_count_each_occurrence() {
        let comparison = format!("{META}{EDIT}@@ -1 +1 @@\n-parent\n+quartz-marker\n");
        let result = run(format!("{comparison}\n{comparison}"));
        assert_eq!(result.unchecked, 0);
        assert_eq!(result.counts[9], 2);
    }

    #[test]
    fn optional_counts_on_either_side_and_explicit_zero() {
        for body in [
            "@@ -1 +1,2 @@\n-old\n+quartz-marker\n+extra\n",
            "@@ -1,2 +1 @@\n-old\n-extra\n+quartz-marker\n",
            "@@ -1,1 +1,1 @@\n-old\n+quartz-marker\n",
            "@@ -0,0 +1 @@\n+quartz-marker\n",
            "@@ -1 +0,0 @@\n-quartz-marker\n",
            "@@ -1 +1 @@ fn sample\n-old\n+quartz-marker\n",
        ] {
            let result = run(format!("{META}{EDIT}{body}"));
            assert_eq!(result.unchecked, 0);
            assert_eq!(result.counts[9], 1);
        }
    }

    #[test]
    fn header_like_payload_context_and_newline_markers() {
        let body = concat!(
            "@@ -1,2 +1,2 @@\n",
            " quartz-marker\n",
            "--- quartz-marker\n",
            "\\ No newline at end of file\n",
            "+++ quartz-marker\n",
            "\\ No newline at end of file\n",
        );
        let result = run(format!("{META}{EDIT}{body}"));
        assert_eq!(result.unchecked, 0);
        assert_eq!(result.counts[9], 3);
    }

    #[test]
    fn multiple_hunks_and_files() {
        let result = run(format!(
            "{META}{EDIT}@@ -1 +1,2 @@\n-old\n+first\n+quartz-marker\n\
             @@ -4 +5 @@\n-quartz-marker\n+last\n\
             {ADD}@@ -0,0 +1 @@\n+quartz-marker\n"
        ));
        assert_eq!(result.unchecked, 0);
        assert_eq!(result.counts[9], 3);
    }

    #[test]
    fn malformed_hunks_are_unchecked() {
        for body in [
            "",
            "@@ -1 +1 @@\n-old\n",
            "@@ -1 +1 @@\n-old\n+new\n+extra\n",
            "@@ -1 +1 @@\n-old\n+new",
            "@@ -1 +1 @@\n-old\n+new\nunknown\n",
            "@@ -1 +1 @@\n-old\n+new\n\\ unexpected\n",
            "@@ -1 +1 @@\n\\ No newline at end of file\n-old\n+new\n",
            "@@ -1,2 +1 @@\n-old\n\\ No newline at end of file\n-more\n+new\n",
            "@@ -1 +1 @@\n-old\n+new\n\\ No newline at end of file\n\\ No newline at end of file\n",
            "@@ -1 +1 @@\n-old\n+new\n@@ -1 +1 @@\n-again\n+again\n",
            "@@ -1, +1 @@\n-old\n+new\n",
            "@@ -0 +1 @@\n-old\n+new\n",
            "@@ -0,0 +0,0 @@\n",
            "@@ -18446744073709551616 +1 @@\n-old\n+new\n",
            "@@ -1 +1 @@bad\n-old\n+new\n",
            "@@@ -1 -1 +1 @@@\n-old\n+new\n",
        ] {
            assert!(run(format!("{META}{EDIT}{body}")).unchecked > 0);
        }

        let result = run(format!("{META}{EDIT}@@ -1 +1,2 @@\n-old\n+quartz-marker\n"));
        assert!(result.unchecked > 0);
        assert_eq!(result.counts[9], 1);
    }

    #[test]
    fn binary_unknown_and_incomplete_headers_are_unchecked() {
        for patch in [
            "diff --git a/data b/data\n",
            "diff --git a/data b/data\nindex 1234567..abcdef0 100644\n",
            "diff --git a/data b/data\nBinary files a/data and b/data differ\n",
            "diff --git a/data b/data\nGIT binary patch\nliteral 3\nabc\n",
            "diff --git a/data b/other\nrename from data\nrename to other\n",
            "diff --git a/data b/data\nold mode 100644\n",
            "diff --git a/data b/data\nnew file mode 100644\nindex 0000000..abcdef0\n",
            "diff --git a/data b/data\nindex invalid 100644\n--- a/data\n+++ b/data\n@@ -1 +1 @@\n-a\n+b\n",
            "diff --git a/data b/data\nindex 1234567..abcdef0 100644\n--- a/other\n+++ b/data\n@@ -1 +1 @@\n-a\n+b\n",
            "unexpected preamble\n",
        ] {
            assert!(run(format!("{META}{patch}")).unchecked > 0);
        }
    }

    #[test]
    fn sensitive_basename_is_unchecked_without_filename_hit() {
        let name = ["sample", "pem"].join(".");
        let header = EDIT.replace("data", &format!("folder/{name}"));
        let result = run(format!("{META}{header}@@ -1 +1 @@\n-old\n+quartz-marker\n"));
        assert!(result.unchecked > 0);
        assert_eq!(result.counts[8], 0);
        assert_eq!(result.counts[9], 1);
    }

    #[test]
    fn framing_and_utf8_fail_closed() {
        for bytes in [
            &b""[..],
            b"unframed",
            b"\0",
            b"\0writer\nsender\neditor\ncontact\nmessage",
            b"\0too\nshort\n\0\n",
            b"unexpected\0a\nb\nc\nd\n\0\n",
            b"\0a\nb\nc\nd\n\xff\0\n",
            b"\0a\nb\nc\nd\n\0\xff\n",
            b"\0a\nb\nc\nd\n\0\n\0partial",
        ] {
            assert!(run(bytes).unchecked > 0);
        }
        assert_eq!(run(META).unchecked, 0);
    }

    #[test]
    fn mode_only_and_empty_file_changes() {
        for patch in [
            "diff --git a/data b/data\nold mode 100644\nnew mode 100755\n",
            "diff --git a/data b/data\nnew file mode 100644\nindex 0000000..e69de29\n",
            "diff --git a/data b/data\ndeleted file mode 100644\nindex e69de29..0000000\n",
        ] {
            assert_eq!(run(format!("{META}{patch}")).unchecked, 0);
        }
    }

    #[test]
    fn limits_reject_excessive_input_and_empty_frames() {
        assert!(run(vec![0; MAX_COMMITS * 2 + 2]).unchecked > 0);
        assert!(run(vec![b'\n'; MAX_LINES + 1]).unchecked > 0);
        assert!(run(vec![b'x'; MAX_TEXT + 1]).unchecked > 0);

        let rules = Rules::new(None, None, None).unwrap();
        let mut summary = Summary::default();
        let mut history = History {
            rules: &rules,
            summary: &mut summary,
            files_left: 1,
            hunks_left: 1,
            payload: String::new(),
        };
        let input = format!("{META}{EDIT}@@ -1 +1 @@\n-a\n+b\n@@ -3 +3 @@\n-c\n+d\n");
        assert!(history.read(input.as_bytes()).is_none());
        assert_eq!(history.hunks_left, 0);
        assert!(history.read(format!("{META}{EDIT}").as_bytes()).is_none());
    }
}
