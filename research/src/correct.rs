use super::*;

// Narrow script heuristic for the v6 task set. Every non-neutral character
// must belong to the same candidate. Do not normalize or discard input.
fn candidate(text: &str) -> Option<&'static str> {
    let mut script = None;
    let mut letters = 0usize;

    for ch in text.chars() {
        let (language, counted) = match ch {
            ' ' | '0'..='9' | '.' | ',' | '!' | '?' | '、' | '。' | '！' | '？' => continue,
            '\u{AC00}'..='\u{D7A3}' => ("ko", true),
            '\u{3041}'..='\u{3096}' | '\u{30A1}'..='\u{30FA}' => ("ja", true),
            '\u{30FC}' | '\u{4E00}'..='\u{9FFF}' => ("ja", false),
            _ => return None,
        };

        if script.is_some_and(|previous| previous != language) {
            return None;
        }
        script = Some(language);
        letters += usize::from(counted);
    }

    script.filter(|_| letters >= 2)
}

pub(super) fn assess(text: &str, raw: &str) -> Result<Value> {
    ensure!(
        matches!(raw, "ko" | "ja" | "en" | "fr"),
        "invalid raw label"
    );

    let Some(label) = candidate(text) else {
        return Ok(json!({"decision":"review","label":null}));
    };
    let decision = if raw == label {
        "confirmed"
    } else {
        "corrected"
    };
    Ok(json!({"decision":decision,"label":label}))
}

pub(super) fn run(c: &Value) -> Result<Value> {
    fields(c, &["op", "text_hex", "raw"])?;
    ensure!(c["op"] == "v6_rule", "wrong operation");
    let Some(raw) = c["raw"].as_str() else {
        bail!("expected raw label")
    };
    let bytes = hex::decode(hex_text(&c["text_hex"], 0, LIMIT)?)?;
    assess(std::str::from_utf8(&bytes)?, raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUESSES: [&str; 4] = ["ko", "ja", "en", "fr"];

    fn check_review(text: &str) -> Result<()> {
        for raw in GUESSES {
            assert_eq!(
                assess(text, raw)?,
                json!({"decision":"review","label":null}),
                "text={text:?}, raw={raw}"
            );
        }
        Ok(())
    }

    fn check_label(text: &str, label: &str) -> Result<()> {
        for raw in GUESSES {
            let decision = if raw == label {
                "confirmed"
            } else {
                "corrected"
            };
            assert_eq!(
                assess(text, raw)?,
                json!({"decision":decision,"label":label}),
                "text={text:?}, raw={raw}"
            );
        }
        Ok(())
    }

    #[test]
    fn sufficient_single_candidate_cues() -> Result<()> {
        for text in [
            "창문을 열어 주세요.",
            "가 나",
            "가0123456789 .,!?、。！？나",
            "\u{AC00}\u{D7A3}",
        ] {
            check_label(text, "ko")?;
        }
        for text in [
            "窓を開けてください。",
            "コーヒー",
            "あイ",
            "あ0123456789 .,!?、。！？い",
            "\u{3041}\u{3096}",
            "\u{30A1}\u{30FA}",
            "\u{4E00}あ\u{30FC}イ\u{9FFF}",
        ] {
            check_label(text, "ja")?;
        }
        Ok(())
    }

    #[test]
    fn mixed_scripts_and_quoted_japanese_in_korean_abstain() -> Result<()> {
        for text in [
            "안녕 Привет",
            "Привет 안녕",
            "こんにちは Мир",
            "안녕 hello",
            "東京です Paris",
            "한글漢字",
            "漢字한글",
            "한글ー",
            "ー한글",
            "안녕こんにちは",
            "こんにちは안녕",
            "그는 \"こんにちは\"라고 말했다.",
            "그는 「ありがとう」라고 말했다.",
            "그는 ありがとう라고 말했다.",
            "안녕あ",
            "あい한",
        ] {
            check_review(text)?;
        }
        Ok(())
    }

    #[test]
    fn uncertainty_never_promotes_a_raw_guess() -> Result<()> {
        for text in [
            "",
            " ",
            "123 .,!?、。！？",
            "Hello, world!",
            "Bonjour tout le monde.",
            "Café",
            "東京大学",
            "가",
            "가 123!",
            "あ",
            "東京へ",
            "アーー",
            "ーー",
            "漢字あー漢字",
            "Привет",
        ] {
            check_review(text)?;
        }
        Ok(())
    }

    #[test]
    fn unsupported_codepoints_disqualify_even_strong_cues() -> Result<()> {
        for ch in [
            '\0', '\t', '\n', '\r', '\u{00A0}', '\u{200B}', '\u{200D}', '\u{202E}', '\u{3000}',
            '\u{FEFF}', '\u{FE0F}', '\u{0301}', '\u{1100}', '\u{3131}', '\u{ABFF}', '\u{D7A4}',
            '\u{3040}', '\u{3097}', '\u{3099}', '\u{309D}', '\u{30A0}', '\u{30FB}', '\u{30FD}',
            '\u{4DFF}', '\u{A000}', '\u{FF11}', '\u{FF76}', 'A', 'я', '🙂', '-', ':', '"', '\'',
        ] {
            for text in [
                format!("안녕{ch}"),
                format!("{ch}안녕"),
                format!("あ{ch}い"),
                format!("あい{ch}"),
            ] {
                check_review(&text)?;
            }
        }
        Ok(())
    }

    #[test]
    fn rule_decodes_utf8_and_returns_exact_assessment() -> Result<()> {
        for text in ["안녕하세요", "明日です。", "안녕 Привет", "Hello", ""] {
            for raw in GUESSES {
                let c = json!({
                    "op":"v6_rule",
                    "text_hex":hex::encode(text.as_bytes()),
                    "raw":raw
                });
                assert_eq!(run(&decode(&canonical(&c)?)?)?, assess(text, raw)?);
            }
        }
        Ok(())
    }

    #[test]
    fn malformed_requests_and_invalid_guesses_fail() {
        for raw in ["", "KO", "ja ", "zh", "unknown", "ko\0"] {
            assert!(assess("안녕", raw).is_err());
            assert!(assess("Hello", raw).is_err());
            assert!(run(&json!({"op":"v6_rule","text_hex":"61","raw":raw})).is_err());
        }

        for encoded in [
            "0", "gg", "FF", "4A", "61 62", "ff", "c080", "eda080", "e381",
        ] {
            assert!(run(&json!({"op":"v6_rule","text_hex":encoded,"raw":"ko"})).is_err());
        }

        for c in [
            json!(null),
            json!([]),
            json!({"op":"v6_rule","raw":"ko"}),
            json!({"op":"v6_rule","text_hex":"61"}),
            json!({"op":"v5_rule","text_hex":"61","raw":"ko"}),
            json!({"op":"v6_rule","text_hex":61,"raw":"ko"}),
            json!({"op":"v6_rule","text_hex":"61","raw":null}),
            json!({"op":"v6_rule","text_hex":"61","raw":["ko"]}),
            json!({"op":"v6_rule","text_hex":"61","raw":"ko","label":"ja"}),
            json!({"op":"v6_rule","text_hex":"00".repeat(LIMIT / 2 + 1),"raw":"ko"}),
        ] {
            assert!(run(&c).is_err());
        }
    }
}
