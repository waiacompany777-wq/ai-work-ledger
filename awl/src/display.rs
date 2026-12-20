//! Terminal presentation only. Ledger values and wire bytes remain unchanged.

mod table;

use self::table::properties;
use serde_json::Value;
use std::fmt::Write as _;

const PRINTABLE: u8 = 1;
const ZERO_WIDTH: u8 = 2;
const WIDE: u8 = 4;
const BIDI_ISOLATION: u8 = 8;
const CP949_ROUND_TRIP: u8 = 16;

const FORMAT_ERROR: &str = "<형식 오류>";
const REPLACEMENT: char = '\u{fffd}';
const ELLIPSIS: char = '\u{2026}';
const FSI: char = '\u{2068}';
const PDI: char = '\u{2069}';

fn char_width(ch: char, flags: u8) -> usize {
    if flags & ZERO_WIDTH != 0 || matches!(ch, FSI | PDI) {
        0
    } else if flags & WIDE != 0 {
        2
    } else {
        1
    }
}

/// Counts cells using the reference Python Unicode properties.
///
/// This measures the supplied string without sanitizing it. Non-string
/// values have width zero. Generated direction isolates occupy no cells.
pub fn cell_width(value: &Value) -> usize {
    let Some(text) = value.as_str() else {
        return 0;
    };

    text.chars().map(|ch| char_width(ch, properties(ch))).sum()
}

/// Replaces nonprintable characters, clips to the requested cell budget,
/// and isolates retained right-to-left text before output encoding.
///
/// Raw direction controls, including FSI and PDI, are replaced. Only this
/// function's own isolation markers may surround the sanitized result.
pub fn sanitize_text(value: &Value, max_cells: i64) -> String {
    let Some(raw) = value.as_str() else {
        return FORMAT_ERROR.to_owned();
    };
    if max_cells <= 0 {
        return String::new();
    }

    let mut text = String::new();
    let mut remaining = max_cells;
    let mut ellipsis_boundary = 0usize;

    // Keep the longest prefix that leaves one cell for an ellipsis.
    // Apply that boundary only if the complete text actually overflows.
    // Byte offsets are recorded after complete UTF-8 characters, including
    // zero-width marks that belong to the retained prefix.
    for original in raw.chars() {
        let original_flags = properties(original);
        let (ch, flags) = if original_flags & PRINTABLE != 0 {
            (original, original_flags)
        } else {
            (REPLACEMENT, properties(REPLACEMENT))
        };

        let width = char_width(ch, flags) as i64;
        if width > remaining {
            text.truncate(ellipsis_boundary);
            text.push(ELLIPSIS);
            break;
        }

        text.push(ch);
        remaining -= width;
        if remaining >= 1 {
            ellipsis_boundary = text.len();
        }
    }

    // Characters discarded during clipping must not trigger isolation.
    if text.chars().any(|ch| properties(ch) & BIDI_ISOLATION != 0) {
        format!("{FSI}{text}{PDI}")
    } else {
        text
    }
}

fn push_backslash_escape(output: &mut String, ch: char) {
    let code = ch as u32;
    match code {
        0..=0xff => write!(output, "\\x{code:02x}"),
        0x100..=0xffff => write!(output, "\\u{code:04x}"),
        _ => write!(output, "\\U{code:08x}"),
    }
    .expect("formatting into a String cannot fail");
}

/// Returns the text as represented after the reference stdout round trip.
///
/// Empty encoding selects UTF-8. ASCII, Latin-1 and CP949 substitute an unsupported
/// em dash before escaping other unrepresentable characters. An unknown
/// codec falls back directly to ASCII backslash replacement.
///
/// This stage deliberately preserves existing controls, isolation markers,
/// and text length. Untrusted input must pass through `sanitize_text` first.
pub fn encode_for_stdout(text: &str, encoding: &str) -> String {
    if encoding.is_empty() || encoding.eq_ignore_ascii_case("utf-8") || text.is_ascii() {
        return text.to_owned();
    }

    #[derive(Clone, Copy)]
    enum Codec {
        Ascii,
        Cp949,
        Latin1,
        Unknown,
    }

    let name = normalize_encoding(encoding);
    let codec = match name.as_str() {
        "utf_8" | "u8" | "utf" | "utf8" | "utf8_ucs2" | "utf8_ucs4" | "cp65001" => {
            return text.to_owned();
        }
        "ascii" | "646" | "ansi_x3.4_1968" | "ansi_x3_4_1968" | "ansi_x3.4_1986" | "cp367"
        | "csascii" | "ibm367" | "iso646_us" | "iso_646.irv_1991" | "iso_ir_6" | "us"
        | "us_ascii" => Codec::Ascii,
        "cp949" | "949" | "ms949" | "uhc" => Codec::Cp949,
        "latin_1" | "8859" | "cp819" | "csisolatin1" | "ibm819" | "iso8859" | "iso8859_1"
        | "iso_8859_1" | "iso_8859_1_1987" | "iso_ir_100" | "l1" | "latin" | "latin1" => {
            Codec::Latin1
        }
        // Python retries only alias keys, preserving repeated separators.
        _ if name.contains('.') => match name.replace('.', "_").as_str() {
            "ansi_x3_4_1968" | "iso646_us" | "iso_ir_6" | "us_ascii" => Codec::Ascii,
            "iso8859_1" | "iso_8859_1" | "iso_8859_1_1987" | "iso_ir_100" => Codec::Latin1,
            "utf8_ucs2" | "utf8_ucs4" => return text.to_owned(),
            _ => Codec::Unknown,
        },
        _ => Codec::Unknown,
    };

    let mut output = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_ascii() {
            output.push(ch);
            continue;
        }

        match (codec, ch) {
            (Codec::Cp949, '\u{2014}') => output.push('\u{2015}'),
            (Codec::Ascii | Codec::Latin1, '\u{2014}') => output.push('-'),
            (Codec::Latin1, '\u{80}'..='\u{ff}') => output.push(ch),
            (Codec::Cp949, _) if properties(ch) & CP949_ROUND_TRIP != 0 => output.push(ch),
            _ => push_backslash_escape(&mut output, ch),
        }
    }

    output
}

fn normalize_encoding(encoding: &str) -> String {
    let mut name = String::with_capacity(encoding.len());
    let mut separator = false;

    for byte in encoding.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'.' {
            if separator && !name.is_empty() {
                name.push('_');
            }
            name.push(byte.to_ascii_lowercase() as char);
            separator = false;
        } else {
            separator = true;
        }
    }

    name
}

/// Produces a terminal display string without modifying the original value.
///
/// Format errors take precedence over the cell limit and bypass encoding.
/// The cell limit applies before encoding expands characters into escapes.
pub fn display_text(value: &Value, max_cells: i64, encoding: &str) -> String {
    if !value.is_string() {
        return FORMAT_ERROR.to_owned();
    }
    if max_cells <= 0 {
        return String::new();
    }

    encode_for_stdout(&sanitize_text(value, max_cells), encoding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ENCODINGS: &[&str] = &["", "utf-8", "ascii", "cp949", "synthetic-unknown-codec"];

    fn width(text: &str) -> usize {
        cell_width(&Value::String(text.to_owned()))
    }

    fn sanitize(text: &str, limit: i64) -> String {
        sanitize_text(&Value::String(text.to_owned()), limit)
    }

    fn display(text: &str, limit: i64, encoding: &str) -> String {
        display_text(&Value::String(text.to_owned()), limit, encoding)
    }

    #[test]
    fn non_strings_return_format_error_before_limit_or_encoding() {
        for value in [
            Value::Null,
            json!(false),
            json!(true),
            json!(7),
            json!(-42),
            json!(1.5),
            json!([]),
            json!(["text"]),
            json!({"a": 1}),
        ] {
            assert_eq!(cell_width(&value), 0);
            for limit in [i64::MIN, -1, 0, 1, 32, i64::MAX] {
                assert_eq!(sanitize_text(&value, limit), "<형식 오류>");
                for encoding in ENCODINGS {
                    assert_eq!(
                        display_text(&value, limit, encoding),
                        "<형식 오류>",
                        "value={value:?}, limit={limit}, encoding={encoding:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn empty_and_nonpositive_limits_return_empty_strings() {
        for encoding in ENCODINGS {
            for limit in [i64::MIN, -1, 0] {
                for text in ["", "abc", "가", "שלום", "\u{301}", "\n"] {
                    assert_eq!(sanitize(text, limit), "");
                    assert_eq!(display(text, limit, encoding), "");
                }
            }

            assert_eq!(display("", 32, encoding), "");
            assert_eq!(display("", i64::MAX, encoding), "");
        }
        assert_eq!(sanitize("가🙂e\u{301}", i64::MAX), "가🙂e\u{301}");
    }

    #[test]
    fn widths_follow_python_character_properties() {
        for (text, expected) in [
            ("", 0),
            ("abc", 3),
            (" ", 1),
            ("가나다라마바사아", 16),
            ("Ａ", 2),
            ("漢", 2),
            ("🙂", 2),
            ("e\u{301}", 1),
            ("\u{301}", 0),
            ("\u{20dd}", 0),
            ("\u{fe0f}", 0),
            ("\u{e0100}", 0),
            ("\u{2068}", 0),
            ("\u{2069}", 0),
            ("\u{2068}אopus\u{2069}", 5),
            ("\u{1161}\u{11a8}", 2),
            ("\u{200d}", 1),
            ("\n", 1),
            ("—", 1),
            ("…", 1),
            ("�", 1),
        ] {
            assert_eq!(width(text), expected, "text={text:?}");
        }
    }

    #[test]
    fn controls_separators_and_private_use_are_replaced() {
        assert_eq!(sanitize("a\x1b\nb\u{202e}", 32), "a��b�");
        assert_eq!(sanitize("a\nb\tc\u{202e}d", 32), "a�b�c�d");
        assert_eq!(sanitize("a\u{a0}b", 32), "a�b");
        assert_eq!(sanitize("a b", 32), "a b");

        for ch in [
            '\0',
            '\r',
            '\x7f',
            '\u{85}',
            '\u{ad}',
            '\u{200b}',
            '\u{200d}',
            '\u{200e}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202a}',
            '\u{202b}',
            '\u{202c}',
            '\u{202d}',
            '\u{202e}',
            '\u{2066}',
            '\u{2067}',
            '\u{2068}',
            '\u{2069}',
            '\u{e000}',
            '\u{feff}',
            '\u{f0000}',
        ] {
            let raw = format!("a{ch}b");
            assert_eq!(sanitize(&raw, 32), "a�b", "character={ch:?}");
        }
    }

    #[test]
    fn raw_isolates_are_rejected_and_generated_isolates_are_preserved() {
        assert_eq!(width("\u{2068}x\u{2069}"), 1);
        assert_eq!(sanitize("\u{2068}x", 32), "�x");
        assert_eq!(sanitize("x\u{2069}", 32), "x�");
        assert_eq!(sanitize("\u{2068}x\u{2069}", 32), "�x�");
        assert_eq!(sanitize("א", 32), "\u{2068}א\u{2069}");

        let once = sanitize("א", 32);
        assert_eq!(sanitize(&once, 32), "\u{2068}�א�\u{2069}");
        assert_eq!(encode_for_stdout(&once, "utf-8"), once);
    }

    #[test]
    fn bidi_isolation_covers_r_al_and_an() {
        for text in ["שלום", "مرحبا", "١٢٣", "abcא", "אopus", "x١y"] {
            let expected = format!("\u{2068}{text}\u{2069}");
            assert_eq!(sanitize(text, 32), expected);
            assert_eq!(display(text, 32, "utf-8"), expected);
            assert_eq!(width(&expected), width(text));
        }

        assert_eq!(sanitize("123", 32), "123");
        assert_eq!(sanitize("한글", 32), "한글");
        assert_eq!(sanitize("e\u{301}", 32), "e\u{301}");
        assert_eq!(sanitize("\u{202e}abc", 32), "�abc");
    }

    #[test]
    fn clipping_reserves_ellipsis_only_for_actual_overflow() {
        for (text, limit, expected) in [
            ("a", 1, "a"),
            ("abc", 1, "…"),
            ("abc", 2, "a…"),
            ("abc", 3, "abc"),
            ("가", 1, "…"),
            ("가", 2, "가"),
            ("가나", 2, "…"),
            ("가나", 3, "가…"),
            ("가나", 4, "가나"),
            ("a가", 2, "a…"),
            ("a가", 3, "a가"),
            ("가a나", 4, "가a…"),
            ("가—나", 3, "가…"),
            ("가—🙂나", 6, "가—🙂…"),
            ("a\nb", 2, "a…"),
            ("\u{2068}a", 1, "…"),
            ("\u{2068}a", 2, "�a"),
        ] {
            let actual = sanitize(text, limit);
            assert_eq!(actual, expected, "text={text:?}, limit={limit}");
            assert!(width(&actual) <= limit as usize);
        }

        assert_eq!(
            sanitize(&"x".repeat(40), 32),
            format!("{}…", "x".repeat(31))
        );
        assert_eq!(sanitize(&"한".repeat(16), 32), "한".repeat(16));
        assert_eq!(
            sanitize(&"한".repeat(17), 32),
            format!("{}…", "한".repeat(15))
        );
        assert_eq!(
            sanitize(&format!("{}x", "a".repeat(32)), 32),
            format!("{}…", "a".repeat(31))
        );
    }

    #[test]
    fn zero_width_marks_follow_the_retained_prefix() {
        assert_eq!(sanitize("e\u{301}", 1), "e\u{301}");
        assert_eq!(sanitize("e\u{301}x", 1), "…");
        assert_eq!(sanitize("e\u{301}xy", 2), "e\u{301}…");
        assert_eq!(sanitize("\u{301}ab", 1), "\u{301}…");
        assert_eq!(sanitize("\u{301}\u{fe0f}", 1), "\u{301}\u{fe0f}");
        assert_eq!(sanitize("a\u{fe0f}bc", 2), "a\u{fe0f}…");
        assert_eq!(sanitize("ab\u{301}", 2), "ab\u{301}");
        assert_eq!(sanitize("ab\u{301}c", 2), "a…");
        assert_eq!(
            sanitize(&format!("{}x", "e\u{301}".repeat(32)), 32),
            format!("{}…", "e\u{301}".repeat(31))
        );
    }

    #[test]
    fn clipping_precedes_bidi_isolation() {
        assert_eq!(sanitize("abא", 2), "a…");
        assert_eq!(sanitize("aאb", 2), "a…");
        assert_eq!(sanitize("אab", 2), "\u{2068}א…\u{2069}");
        assert_eq!(sanitize("א—나", 3), "\u{2068}א—…\u{2069}");
        assert_eq!(sanitize("אa", 1), "…");
        assert_eq!(sanitize("א", 1), "\u{2068}א\u{2069}");
        assert_eq!(
            sanitize(&format!("{}א", "a".repeat(32)), 32),
            format!("{}…", "a".repeat(31))
        );
    }

    #[test]
    fn utf8_and_empty_encoding_preserve_all_scalars() {
        let raw = "한글—🙂–―\x1b\n\u{2068}א\u{2069}\u{301}";
        for encoding in ["", "utf-8", "UTF-8", "Utf-8"] {
            assert_eq!(encode_for_stdout(raw, encoding), raw);
            assert_eq!(
                display(raw, 32, encoding),
                "\u{2068}한글—🙂–―���א�\u{301}\u{2069}"
            );
        }
    }

    #[test]
    fn ascii_escapes_use_python_backslashreplace_widths() {
        assert_eq!(encode_for_stdout("한글", "ascii"), r"\ud55c\uae00");
        assert_eq!(
            encode_for_stdout("\u{80}éÿĀ\u{ffff}\u{10000}\u{10ffff}", "ascii"),
            r"\x80\xe9\xff\u0100\uffff\U00010000\U0010ffff"
        );
        assert_eq!(
            encode_for_stdout("A\\B\n\t\x7f🙂", "ASCII"),
            "A\\B\n\t\x7f\\U0001f642"
        );
        assert_eq!(encode_for_stdout(r"\uac00", "ascii"), r"\uac00");
    }

    #[test]
    fn dotted_encoding_names_retry_only_python_aliases() {
        for (encoding, expected) in [
            ("us.ascii", r"\xe9-"),
            ("iso8859.1", "é-"),
            ("iso646.us", r"\xe9-"),
            ("ansi.x3.4.1968", r"\xe9-"),
            ("iso.ir.6", r"\xe9-"),
            ("iso.8859.1", "é-"),
            ("iso.8859.1.1987", "é-"),
            ("iso.ir.100", "é-"),
            ("utf8.ucs2", "é—"),
            ("utf8.ucs4", "é—"),
            ("ansi_x3.4_1968", r"\xe9-"),
            ("ansi_x3.4_1986", r"\xe9-"),
            ("iso_646.irv_1991", r"\xe9-"),
            ("utf.8", r"\xe9\u2014"),
            ("latin.1", r"\xe9\u2014"),
            ("cp.949", r"\xe9\u2014"),
            ("ansi.x3.4.1986", r"\xe9\u2014"),
            ("iso.646.irv.1991", r"\xe9\u2014"),
            ("utf..8", r"\xe9\u2014"),
            ("us..ascii", r"\xe9\u2014"),
            ("foo.bar", r"\xe9\u2014"),
        ] {
            assert_eq!(
                encode_for_stdout("é—", encoding),
                expected,
                "encoding={encoding:?}"
            );
        }
    }

    #[test]
    fn python_reference_aliases_and_latin1() {
        for alias in ["utf8", "utf_8", "U8", "CP65001"] {
            assert_eq!(display("é—나", 32, alias), "é—나");
        }
        for alias in ["us-ascii", "ASCII", "ANSI_X3.4-1968"] {
            assert_eq!(display("é—나", 32, alias), r"\xe9-\ub098");
        }
        for alias in ["Latin-1", "iso-8859-1", "CP819", "latin1"] {
            assert_eq!(display("é—나", 32, alias), r"é-\ub098");
        }
        for alias in ["MS949", "949", "uhc"] {
            assert_eq!(display("é—나", 32, alias), r"\xe9―나");
        }
    }

    #[test]
    fn unknown_codec_uses_ascii_without_dash_substitution() {
        for encoding in [
            "synthetic-unknown-codec",
            "unknown",
            "cp-949",
            "utf.8",
            "u-t-f-8",
        ] {
            assert_eq!(encode_for_stdout("가—나", encoding), r"\uac00\u2014\ub098");
            assert_eq!(
                encode_for_stdout("é—―🙂", encoding),
                r"\xe9\u2014\u2015\U0001f642"
            );
            assert_eq!(
                display("א—나", 32, encoding),
                r"\u2068\u05d0\u2014\ub098\u2069"
            );
        }
    }

    #[test]
    fn cp949_preserves_round_trips_and_escapes_other_characters() {
        assert_eq!(encode_for_stdout("한글", "cp949"), "한글");
        assert_eq!(encode_for_stdout("가나다", "CP949"), "가나다");
        assert_eq!(encode_for_stdout("가―나…", "cp949"), "가―나…");
        assert_eq!(
            display("שלום", 32, "cp949"),
            r"\u2068\u05e9\u05dc\u05d5\u05dd\u2069"
        );
        assert_eq!(
            display("a\x1b\nb\u{202e}", 32, "cp949"),
            r"a\ufffd\ufffdb\ufffd"
        );
        assert_eq!(
            encode_for_stdout("🙂\u{2068}א\u{2069}", "cp949"),
            r"\U0001f642\u2068\u05d0\u2069"
        );
    }

    #[test]
    fn em_dash_substitution_preserves_other_escapes() {
        for (encoding, simple, mixed, bidi, controls) in [
            (
                "utf-8",
                "가—나",
                "가——나🙂–―",
                "\u{2068}א—나\u{2069}",
                "가�—나",
            ),
            (
                "cp949",
                "가―나",
                r"가――나\U0001f642\u2013―",
                r"\u2068\u05d0―나\u2069",
                r"가\ufffd―나",
            ),
            (
                "ascii",
                r"\uac00-\ub098",
                r"\uac00--\ub098\U0001f642\u2013\u2015",
                r"\u2068\u05d0-\ub098\u2069",
                r"\uac00\ufffd-\ub098",
            ),
        ] {
            assert_eq!(display("가—나", 32, encoding), simple);
            assert_eq!(display("가——나🙂–―", 32, encoding), mixed);
            assert_eq!(display("א—나", 32, encoding), bidi);
            assert_eq!(display("가\u{202e}—나", 32, encoding), controls);
        }
    }

    #[test]
    fn clipping_and_isolation_precede_encoding_expansion() {
        for (encoding, expected, clipped, bidi) in [
            ("utf-8", "가—🙂…", "가…", "\u{2068}א—…\u{2069}"),
            ("cp949", r"가―\U0001f642…", "가…", r"\u2068\u05d0―…\u2069"),
            (
                "ascii",
                r"\uac00-\U0001f642\u2026",
                r"\uac00\u2026",
                r"\u2068\u05d0-\u2026\u2069",
            ),
            (
                "synthetic-unknown-codec",
                r"\uac00\u2014\U0001f642\u2026",
                r"\uac00\u2026",
                r"\u2068\u05d0\u2014\u2026\u2069",
            ),
        ] {
            assert_eq!(display("가—🙂나", 6, encoding), expected);
            assert_eq!(display("가—나", 3, encoding), clipped);
            assert_eq!(display("א—나", 3, encoding), bidi);
        }

        assert_eq!(display("abc", 1, "ascii"), r"\u2026");
        assert_eq!(display("abc", 1, "cp949"), "…");
    }

    #[test]
    fn encoding_is_idempotent_and_does_not_sanitize_or_clip() {
        let long = "x".repeat(20_000);

        for encoding in ENCODINGS {
            assert_eq!(encode_for_stdout(&long, encoding), long);
            assert_eq!(encode_for_stdout("\x1b\n\t", encoding), "\x1b\n\t");

            for raw in [
                long.as_str(),
                "\u{2068}x",
                "가——나🙂–―",
                "א—나",
                "é\u{301}",
                "\u{2068}אopus\u{2069}",
                r"\u2068\u05d0opus\u2069",
                "\0\x1b\n",
            ] {
                let once = encode_for_stdout(raw, encoding);
                assert_eq!(
                    encode_for_stdout(&once, encoding),
                    once,
                    "raw={raw:?}, encoding={encoding:?}"
                );
            }
        }

        assert_eq!(encode_for_stdout("\u{2068}x", "utf-8"), "\u{2068}x");
        assert_eq!(encode_for_stdout("\u{2068}x", "ascii"), r"\u2068x");
        assert_eq!(encode_for_stdout("\u{2068}x", "cp949"), r"\u2068x");
        assert_eq!(encode_for_stdout("א", "utf-8"), "א");
    }

    #[test]
    fn encoding_preserves_generated_isolation_exactly_once() {
        for (encoding, expected) in [
            ("utf-8", "\u{2068}אopus\u{2069}"),
            ("cp949", r"\u2068\u05d0opus\u2069"),
            ("ascii", r"\u2068\u05d0opus\u2069"),
        ] {
            let text = display("אopus", 32, encoding);
            assert_eq!(text, expected);
            assert_eq!(encode_for_stdout(&text, encoding), expected);
            assert_eq!(text.matches(FSI).count(), usize::from(encoding == "utf-8"));
            assert_eq!(text.matches(PDI).count(), usize::from(encoding == "utf-8"));
            assert!(!text.contains(REPLACEMENT));
            assert!(!text.contains(r"\ufffd"));
        }
    }

    #[test]
    fn valid_inputs_compose_in_reference_order() {
        let long_ascii = "x".repeat(40);
        let long_korean = "가".repeat(40);

        for raw in [
            "",
            "가나다라마바사아",
            "e\u{301}",
            "\u{fe0f}",
            "שלום",
            "مرحبا",
            "١٢٣",
            "a\x1b\nb\u{202e}",
            long_ascii.as_str(),
            long_korean.as_str(),
            "한글",
            "가—나",
            "가——나🙂–―",
            "א—나",
            "가\u{202e}—나",
            "가—🙂나",
            "\u{2068}x\u{2069}",
        ] {
            let value = Value::String(raw.to_owned());

            for limit in [-1, 0, 1, 2, 3, 6, 31, 32, 33, i64::MAX] {
                let sanitized = sanitize_text(&value, limit);
                if limit > 0 {
                    assert!((width(&sanitized) as u64) <= limit as u64);
                }

                for encoding in ENCODINGS {
                    assert_eq!(
                        display_text(&value, limit, encoding),
                        encode_for_stdout(&sanitized, encoding),
                        "raw={raw:?}, limit={limit}, encoding={encoding:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn presentation_keeps_original_json_and_serialized_bytes_unchanged() {
        let document = json!({
            "body": {
                "payload": {
                    "name": "א\u{202e}—가🙂\n",
                    "model_label": "e\u{301}",
                    "task_ref": "\u{2068}x\u{2069}"
                }
            }
        });
        let original = document.clone();
        let bytes = serde_json::to_vec(&document).expect("serialize fixture");

        for key in ["name", "model_label", "task_ref"] {
            let value = &document["body"]["payload"][key];
            for encoding in ENCODINGS {
                let _ = cell_width(value);
                let _ = sanitize_text(value, 32);
                let _ = display_text(value, 3, encoding);
                let _ = encode_for_stdout(value.as_str().expect("string fixture"), encoding);
            }
        }

        assert_eq!(document, original);
        assert_eq!(
            serde_json::to_vec(&document).expect("serialize after presentation"),
            bytes
        );
    }
}
