use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

pub(crate) const NAMES: [&str; 10] = [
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

const MAX_TERMS: usize = 128;
const MAX_HITS: usize = 100_000;

// The boolean selects Python-style word boundaries at both ends.
const PATTERNS: [(&str, bool); 8] = [
    (r"100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+", true),
    (
        r"(?:10\.\d+|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+",
        true,
    ),
    (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", false),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", false),
    (
        r#""format"[\s\x1c-\x1f]*:[\s\x1c-\x1f]*"ai-work-ledger-key""#,
        false,
    ),
    (
        r"(?i:pr[iİı]v(?:ate)?[_ ]?key|secret|passphrase|password)[^\p{L}\p{N}_]{0,20}[0-9a-fA-F]{64}",
        false,
    ),
    (
        r#"(?:/(?:Users|Volumes)/[^\s\x1c-\x1f"'<>]+|[A-Z]:\\Users\\[^\s\x1c-\x1f"'<>]+)"#,
        false,
    ),
    (r"[a-z][a-z0-9_-]{1,31}@(?:\d{1,3}\.){3}\d{1,3}", true),
];

fn decode_utf32(bytes: &[u8], read: fn([u8; 4]) -> u32) -> Result<String, ()> {
    let units = bytes.chunks_exact(4);
    if !units.remainder().is_empty() {
        return Err(());
    }
    units
        .map(|unit| char::from_u32(read([unit[0], unit[1], unit[2], unit[3]])).ok_or(()))
        .collect()
}

fn decode_utf16(bytes: &[u8], read: fn([u8; 2]) -> u16) -> Result<String, ()> {
    let units = bytes.chunks_exact(2);
    if !units.remainder().is_empty() {
        return Err(());
    }
    char::decode_utf16(units.map(|unit| read([unit[0], unit[1]])))
        .collect::<Result<String, _>>()
        .map_err(|_| ())
}

pub(crate) fn decode(bytes: &[u8]) -> Result<String, ()> {
    match bytes {
        [0xff, 0xfe, 0x00, 0x00, body @ ..] => decode_utf32(body, u32::from_le_bytes),
        [0x00, 0x00, 0xfe, 0xff, body @ ..] => decode_utf32(body, u32::from_be_bytes),
        [0xff, 0xfe, body @ ..] => decode_utf16(body, u16::from_le_bytes),
        [0xfe, 0xff, body @ ..] => decode_utf16(body, u16::from_be_bytes),
        [0xef, 0xbb, 0xbf, body @ ..] => String::from_utf8(body.to_vec()).map_err(|_| ()),
        _ if bytes.contains(&0) => Err(()),
        _ => String::from_utf8(bytes.to_vec()).map_err(|_| ()),
    }
}

pub(crate) fn sensitive(name: &str) -> bool {
    let folded = name.to_lowercase().replace('ß', "ss").replace('ſ', "s");

    if folded == "auth.json"
        || folded.starts_with("id_rsa")
        || folded.starts_with(".env")
        || [".pem", ".key", ".pass", ".p12", ".plist"]
            .iter()
            .any(|suffix| folded.ends_with(suffix))
    {
        return true;
    }

    // Only resolve known Hangul in the ambiguity checks. Keep labels unchanged.
    let folded = folded.replace(
        |c: char| matches!(c, '\u{ac00}'..='\u{d7a3}' | '\u{1100}'..='\u{11ff}'),
        "!",
    );

    if folded
        .rsplit_once('.')
        .is_some_and(|(_, suffix)| !suffix.is_ascii())
    {
        return true;
    }

    // Stop at the first unresolved character in a possible sensitive prefix.
    if let Some((head, _)) = folded.split_once(|c: char| !c.is_ascii()) {
        return "id_rsa".starts_with(head) || ".env".starts_with(head);
    }
    false
}

fn nonempty_lines(text: &str) -> impl Iterator<Item = &str> {
    // All three control formats discard empty lines, including the empty
    // segment between CR and LF when splitting a CRLF pair.
    text.split([
        '\n', '\r', '\u{000b}', '\u{000c}', '\u{001c}', '\u{001d}', '\u{001e}', '\u{0085}',
        '\u{2028}', '\u{2029}',
    ])
    .filter(|line| !line.is_empty())
}

type AllowedValues = [HashSet<String>; NAMES.len()];

pub(crate) struct Rules {
    patterns: Vec<(Regex, bool)>,
    word: Regex,
    terms: Vec<String>,
    allowed: HashMap<String, AllowedValues>,
    binaries: HashMap<String, String>,
}

impl Rules {
    pub(crate) fn new(
        terms: Option<&str>,
        allow: Option<&str>,
        binary: Option<&str>,
    ) -> Result<Self, ()> {
        let mut literals = Vec::new();
        for line in nonempty_lines(terms.unwrap_or_default()) {
            if line.starts_with('#') {
                continue;
            }
            if literals.len() == MAX_TERMS {
                return Err(());
            }
            literals.push(line.to_owned());
        }

        let mut allowed: HashMap<String, AllowedValues> = HashMap::new();
        for line in nonempty_lines(allow.unwrap_or_default()) {
            if line.starts_with('#') {
                return Err(());
            }
            let (label, rest) = line.split_once('\t').ok_or(())?;
            let (name, value) = rest.split_once('\t').ok_or(())?;
            if label.is_empty() || value.is_empty() || value.contains('\t') {
                return Err(());
            }
            let index = NAMES.iter().position(|&rule| rule == name).ok_or(())?;
            allowed.entry(label.to_owned()).or_default()[index].insert(value.to_owned());
        }

        let mut binaries = HashMap::new();
        for line in nonempty_lines(binary.unwrap_or_default()) {
            if line.starts_with('#') {
                return Err(());
            }
            let (label, digest) = line.split_once('\t').ok_or(())?;
            if label.is_empty()
                || digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(());
            }
            if binaries
                .insert(label.to_owned(), digest.to_owned())
                .is_some()
            {
                return Err(());
            }
        }

        let patterns = PATTERNS
            .iter()
            .map(|&(source, bounded)| Regex::new(source).map(|regex| (regex, bounded)))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ())?;
        let word = Regex::new(r"[\p{L}\p{N}_]").map_err(|_| ())?;

        Ok(Self {
            patterns,
            word,
            terms: literals,
            allowed,
            binaries,
        })
    }

    fn is_word(&self, c: char) -> bool {
        if c.is_ascii() {
            return c.is_ascii_alphanumeric() || c == '_';
        }
        self.word.is_match(c.encode_utf8(&mut [0; 4]))
    }

    pub(crate) fn scan(&self, label: &str, bytes: &[u8], summary: &mut crate::Summary) {
        if let Some(expected) = self.binaries.get(label) {
            if format!("{:x}", Sha256::digest(bytes)) == *expected {
                return;
            }
        }

        let Ok(text) = decode(bytes) else {
            summary.unchecked += 1;
            return;
        };

        let allowed = self.allowed.get(label);
        let mut hits = 0;
        let mut record = |index: usize, value: &str| {
            if hits == MAX_HITS {
                summary.unchecked += 1;
                return false;
            }
            hits += 1;
            if !allowed.is_some_and(|values| values[index].contains(value)) {
                summary.counts[index] += 1;
            }
            true
        };

        for (index, (pattern, bounded)) in self.patterns.iter().enumerate() {
            let mut start = 0;
            while let Some(found) = pattern.find_at(&text, start) {
                if *bounded
                    && (text[..found.start()]
                        .chars()
                        .next_back()
                        .is_some_and(|c| self.is_word(c))
                        || text[found.end()..]
                            .chars()
                            .next()
                            .is_some_and(|c| self.is_word(c)))
                {
                    // Every bounded pattern starts with an ASCII character.
                    // A rejected candidate can contain a valid later start.
                    start = found.start() + 1;
                    continue;
                }
                if !record(index, found.as_str()) {
                    return;
                }
                start = found.end();
            }
        }

        for term in &self.terms {
            for (_, value) in text.match_indices(term.as_str()) {
                if !record(9, value) {
                    return;
                }
            }
        }
    }
}

// Some filesystems refuse unassigned characters before a file can be created.
#[test]
fn hangul_syllable_boundaries_without_filesystem_normalization() {
    assert!(sensitive("before.\u{abff}"));
    assert!(!sensitive("first.\u{ac00}"));
    assert!(!sensitive("last.\u{d7a3}"));
    assert!(sensitive("after.\u{d7a4}"));
}
