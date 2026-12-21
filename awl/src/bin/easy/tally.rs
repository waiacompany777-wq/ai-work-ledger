const MAX_BYTES: usize = 1024;
const MAX_SKU_BYTES: usize = 32;
const MAX_COUNT: i64 = 32;
const MAX_DELTA: i64 = 1_000_000_000;

fn decimal(token: &str) -> Option<i64> {
    if token == "0" {
        return Some(0);
    }

    let digits = token.strip_prefix('-').unwrap_or(token);
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    token.parse::<i64>().ok()
}

/// Validates a tally-v1 snapshot without the sender's estimate.
pub fn check(snapshot: &str) -> Option<i64> {
    if snapshot.len() > MAX_BYTES {
        return None;
    }

    let mut fields = snapshot.split(' ');
    let sku = fields.next()?;
    if !(1..=MAX_SKU_BYTES).contains(&sku.len())
        || !sku
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }

    let unit = fields.next()?;
    if !matches!(unit, "개" | "g" | "byte") {
        return None;
    }

    let count = decimal(fields.next()?)?;
    if !(1..=MAX_COUNT).contains(&count) {
        return None;
    }

    let mut total = 0_i64;
    for expected_id in 1..=count {
        let (id, value) = fields.next()?.split_once(':')?;
        if decimal(id)? != expected_id {
            return None;
        }

        let delta = decimal(value)?;
        if !(-MAX_DELTA..=MAX_DELTA).contains(&delta) || (unit == "byte" && delta < 0) {
            return None;
        }

        total = total.checked_add(delta)?;
    }

    if fields.next().is_some() {
        return None;
    }

    Some(total)
}

/// Parses signed tally-v1 text and returns (sender estimate, exact sum).
/// A differing estimate remains visible to the caller.
pub fn parse(text: &str) -> Option<(i64, i64)> {
    if text.len() > MAX_BYTES {
        return None;
    }

    let (guess, snapshot) = text.split_once('|')?;
    Some((decimal(guess)?, check(snapshot)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(sku: &str, unit: &str, values: &[i64]) -> String {
        let mut result = format!("{} {} {}", sku, unit, values.len());
        for (index, value) in values.iter().enumerate() {
            result.push_str(&format!(" {}:{}", index + 1, value));
        }
        result
    }

    #[test]
    fn valid_snapshots_and_estimates() {
        assert_eq!(check("beans g 3 1:102 2:-40 3:8"), Some(70));
        assert_eq!(check("A_9-x byte 2 1:0 2:42"), Some(42));
        assert_eq!(check("boxes 개 2 1:7 2:-2"), Some(5));
        assert_eq!(check("_ g 1 1:0"), Some(0));
        assert_eq!(check("- g 1 1:-1"), Some(-1));
        assert_eq!(parse("70|beans g 3 1:102 2:-40 3:8"), Some((70, 70)));
        assert_eq!(parse("-9|beans g 3 1:102 2:-40 3:8"), Some((-9, 70)));
        assert_eq!(parse("0|a byte 1 1:0"), Some((0, 0)));
    }

    #[test]
    fn sender_estimate_is_separate_from_snapshot() {
        let original = "beans g 3 1:102 2:-40 3:8";
        for guess in [i64::MIN, -70, 0, 70, 71, i64::MAX] {
            let text = format!("{}|{}", guess, original);
            assert_eq!(parse(&text), Some((guess, 70)));
            assert_eq!(check(&text), None);
            assert_eq!(check(text.split_once('|').unwrap().1), Some(70));
        }
        assert_eq!(parse(original), None);
    }

    #[test]
    fn sku_boundaries_and_alphabet() {
        let maximum = "a".repeat(32);
        assert_eq!(check(&snapshot(&maximum, "g", &[1])), Some(1));

        let oversized = "a".repeat(33);
        for sku in [
            "",
            oversized.as_str(),
            "a.b",
            "a/b",
            "a:b",
            "a|b",
            "a b",
            "é",
            "원두",
            "a\0b",
        ] {
            assert_eq!(check(&snapshot(sku, "g", &[1])), None, "{sku:?}");
        }

        for byte in 0_u8..=127 {
            let sku = char::from(byte).to_string();
            let expected = if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
                Some(1)
            } else {
                None
            };
            assert_eq!(check(&snapshot(&sku, "g", &[1])), expected, "{byte}");
        }
    }

    #[test]
    fn count_boundaries() {
        assert_eq!(check("a g 0"), None);
        assert_eq!(check("a g -1 1:1"), None);
        assert_eq!(check("a g 1 1:1"), Some(1));
        assert_eq!(check(&snapshot("a", "g", &[1; 32])), Some(32));
        assert_eq!(check(&snapshot("a", "g", &[1; 33])), None);

        for count in 1..=32 {
            let values = vec![7; count];
            assert_eq!(check(&snapshot("a", "g", &values)), Some(7 * count as i64));
        }
    }

    #[test]
    fn minimum_and_maximum_deltas_and_totals() {
        assert_eq!(check("a g 1 1:-1000000000"), Some(-1_000_000_000));
        assert_eq!(check("a g 1 1:1000000000"), Some(1_000_000_000));
        assert_eq!(check("a g 1 1:-1000000001"), None);
        assert_eq!(check("a g 1 1:1000000001"), None);
        assert_eq!(check("a g 1 1:-9223372036854775808"), None);
        assert_eq!(check("a g 1 1:9223372036854775807"), None);

        let minimum = snapshot("a", "g", &[-1_000_000_000; 32]);
        let maximum = snapshot("a", "byte", &[1_000_000_000; 32]);
        assert_eq!(check(&minimum), Some(-32_000_000_000));
        assert_eq!(check(&maximum), Some(32_000_000_000));
        assert_eq!(
            parse(&format!("-32000000000|{}", minimum)),
            Some((-32_000_000_000, -32_000_000_000))
        );
        assert_eq!(
            parse(&format!("32000000000|{}", maximum)),
            Some((32_000_000_000, 32_000_000_000))
        );
        assert_eq!(check("a g 2 1:-1000000000 2:1000000000"), Some(0));
    }

    #[test]
    fn estimate_i64_boundaries() {
        assert_eq!(parse("-9223372036854775808|a g 1 1:0"), Some((i64::MIN, 0)));
        assert_eq!(parse("9223372036854775807|a g 1 1:0"), Some((i64::MAX, 0)));
        assert_eq!(parse("-9223372036854775809|a g 1 1:0"), None);
        assert_eq!(parse("9223372036854775808|a g 1 1:0"), None);
    }

    #[test]
    fn units_and_negative_values() {
        for unit in ["개", "g"] {
            assert_eq!(check(&snapshot("x", unit, &[-5, 2])), Some(-3));
        }

        assert_eq!(check("x byte 1 1:0"), Some(0));
        assert_eq!(check("x byte 1 1:1000000000"), Some(1_000_000_000));
        assert_eq!(check("x byte 1 1:-1"), None);
        assert_eq!(check("x byte 2 1:10 2:-1"), None);

        for unit in ["", "G", "kg", "bytes", "Byte", "BYTE", "ea", "개수"] {
            assert_eq!(check(&snapshot("x", unit, &[1])), None, "{unit:?}");
        }
    }

    #[test]
    fn noncanonical_numbers_are_rejected_in_every_position() {
        for token in [
            "",
            "+",
            "-",
            "+0",
            "+1",
            "-0",
            "00",
            "01",
            "-01",
            "--1",
            "1.0",
            "1e0",
            "0x1",
            "1_0",
            "１",
            "−1",
            "1\n",
            "\t1",
            "9223372036854775808",
            "-9223372036854775809",
        ] {
            assert_eq!(parse(&format!("{}|a g 1 1:1", token)), None, "{token:?}");
            assert_eq!(check(&format!("a g {} 1:1", token)), None, "{token:?}");
            assert_eq!(check(&format!("a g 1 {}:1", token)), None, "{token:?}");
            assert_eq!(check(&format!("a g 1 1:{}", token)), None, "{token:?}");
        }
    }

    #[test]
    fn corrupt_and_incomplete_snapshots() {
        for invalid in [
            "",
            "a",
            "a g",
            "a g 1",
            "a g 2 1:1",
            "a g 1 1:1 2:2",
            "a g 2 1:1 1:2",
            "a g 2 2:1 1:2",
            "a g 2 1:1 3:2",
            "a g 1 0:1",
            "a g 1 -1:1",
            "a g 1 :1",
            "a g 1 1:",
            "a g 1 1",
            "a g 1 1::1",
            "a g 1 1:1:2",
            "a g 1 1=1",
            "a g 1 1:1|2",
            "a g 1 1:1\0",
            "a g 1 1:1\n",
            "a g 1 1:1\r\n",
            " a g 1 1:1",
            "a g 1 1:1 ",
            "a  g 1 1:1",
            "a g  1 1:1",
            "a g 1  1:1",
            "a g 1 1: 1",
            "a\tg 1 1:1",
            "a g\t1 1:1",
            "a g 1\n1:1",
            "a g 1\u{00a0}1:1",
        ] {
            assert_eq!(check(invalid), None, "{invalid:?}");
            assert_eq!(parse(&format!("1|{}", invalid)), None, "{invalid:?}");
        }
    }

    #[test]
    fn corrupt_estimate_delimiters() {
        for invalid in [
            "",
            "|",
            "1",
            "1|",
            "|a g 1 1:1",
            " 1|a g 1 1:1",
            "1 |a g 1 1:1",
            "1| a g 1 1:1",
            "1||a g 1 1:1",
            "1|2|a g 1 1:1",
            "1|a g 1 1:1|",
            "1｜a g 1 1:1",
            "1:a g 1 1:1",
        ] {
            assert_eq!(parse(invalid), None, "{invalid:?}");
        }
    }

    #[test]
    fn changing_ids_across_the_full_range_is_rejected() {
        let values = [7; 32];
        let original = snapshot("x", "g", &values);
        assert_eq!(check(&original), Some(224));

        for position in 1..=32 {
            for replacement in 0..=33 {
                let mut changed = String::from("x g 32");
                for id in 1..=32 {
                    let actual = if id == position { replacement } else { id };
                    changed.push_str(&format!(" {}:7", actual));
                }

                let expected = if replacement == position {
                    Some(224)
                } else {
                    None
                };
                assert_eq!(
                    check(&changed),
                    expected,
                    "position={position}, replacement={replacement}"
                );
            }
        }
    }

    #[test]
    fn multiplying_all_values_scales_the_exact_total() {
        for count in 1..=32 {
            let values: Vec<i64> = (1..=count)
                .map(|i| if i % 2 == 0 { -3 * i } else { 5 * i })
                .collect();
            let original = snapshot("beans", "g", &values);
            let total = check(&original).unwrap();
            assert_eq!(total, values.iter().sum::<i64>());

            for factor in [-1000_i64, -7, -1, 0, 1, 2, 19, 1000] {
                let scaled: Vec<i64> = values.iter().map(|v| v * factor).collect();
                let changed = snapshot("beans", "g", &scaled);
                assert_eq!(check(&changed), Some(total * factor));
                assert_eq!(
                    parse(&format!("{}|{}", total, changed)),
                    Some((total, total * factor))
                );
            }
        }
    }

    #[test]
    fn multiplication_must_still_respect_delta_limits() {
        assert_eq!(
            check(&snapshot("x", "g", &[500_000_000 * 2])),
            Some(1_000_000_000)
        );
        assert_eq!(check(&snapshot("x", "g", &[500_000_001 * 2])), None);
        assert_eq!(check(&snapshot("x", "byte", &[7 * -1])), None);
    }

    #[test]
    fn longest_valid_grammar_and_byte_limit() {
        let sku = "Z".repeat(32);
        let longest = snapshot(&sku, "개", &[-1_000_000_000; 32]);
        let text = format!("{}|{}", i64::MIN, longest);

        assert_eq!(longest.len(), 510);
        assert_eq!(text.len(), 531);
        assert_eq!(check(&longest), Some(-32_000_000_000));
        assert_eq!(parse(&text), Some((i64::MIN, -32_000_000_000)));

        // The valid grammar cannot fill the entire event byte budget.
        for size in [1023_usize, 1024, 1025, 2048] {
            let padded_snapshot = format!("{}{}", longest, " ".repeat(size - longest.len()));
            let padded_text = format!("{}{}", text, " ".repeat(size - text.len()));
            assert_eq!(padded_snapshot.len(), size);
            assert_eq!(padded_text.len(), size);
            assert_eq!(check(&padded_snapshot), None);
            assert_eq!(parse(&padded_text), None);
        }

        let oversized_guess = "9".repeat(1025);
        assert_eq!(parse(&format!("{}|a g 1 1:1", oversized_guess)), None);
        assert_eq!(check(&format!("a g 1 1:{}", oversized_guess)), None);
    }
}
