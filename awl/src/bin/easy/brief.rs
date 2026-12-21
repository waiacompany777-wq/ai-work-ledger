use std::collections::BTreeMap;

const IDS: [&str; 8] = ["A", "B", "C", "D", "E", "F", "G", "H"];

struct Brief<'a> {
    draft: [&'a str; 2],
    children: BTreeMap<&'a str, Vec<&'a str>>,
}

impl<'a> Brief<'a> {
    fn tip(&self, mut id: &'a str) -> Option<&'a str> {
        while let Some(children) = self.children.get(id) {
            let [child] = children.as_slice() else {
                return None;
            };
            id = *child;
        }
        Some(id)
    }
}

fn pair(t: &str) -> Option<[&str; 2]> {
    (t.len() == 2 && t.bytes().all(|b| (b'A'..=b'H').contains(&b))).then(|| [&t[..1], &t[1..]])
}

fn visible(s: &str) -> bool {
    !s.is_empty()
        && s.trim() == s
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
        && s.chars().any(|c| {
            !c.is_whitespace()
                && !matches!(c,
            '\u{00ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
}

fn parse(text: &str) -> Option<Brief<'_>> {
    if text.len() > 1024 {
        return None;
    }
    let mut fields = text.split('|');
    let draft = pair(fields.next()?)?;
    let count = match fields.next()?.as_bytes() {
        &[n @ b'3'..=b'8'] => usize::from(n - b'0'),
        _ => return None,
    };
    if draft[0] == draft[1]
        || !draft.iter().all(|id| IDS[..count].contains(id))
        || !visible(fields.next()?)
    {
        return None;
    }
    let mut children = BTreeMap::<&str, Vec<&str>>::new();
    let mut seen = Vec::new();
    for (i, row) in fields.enumerate() {
        let mut parts = row.splitn(3, ':');
        let id = parts.next()?;
        let parent = parts.next()?;
        let body = parts.next()?;
        if id != *IDS.get(i)? || !visible(body) || seen.contains(&body) {
            return None;
        }
        if parent != "-" {
            if i < count || !IDS[..i].contains(&parent) {
                return None;
            }
            children.entry(parent).or_default().push(id);
        }
        seen.push(body);
    }
    (seen.len() >= count).then_some(Brief { draft, children })
}

pub fn valid(text: &str) -> bool {
    parse(text).is_some()
}

pub fn answer(t: &str) -> bool {
    t == "HOLD" || pair(t).is_some()
}

pub fn final_text(t: &str) -> bool {
    t.strip_prefix("final-").and_then(pair).is_some()
}

pub fn truth(text: &str, answer: &str) -> Option<(String, String)> {
    let brief = parse(text)?;
    let [a, b] = brief.draft;
    let [x, y] = [brief.tip(a)?, brief.tip(b)?];
    let proposed = pair(answer)?;
    if x == y || (proposed != [x, y] && proposed != [y, x]) {
        return None;
    }
    let expected = if [x, y] == [a, b] {
        answer.to_owned()
    } else {
        format!("final-{answer}")
    };
    Some((format!("brief-v1 {a}->{x} {b}->{y}"), expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "AB|3|인수인계|A:-:첫 단계|B:-:둘째 단계|C:-:참고";
    fn expected(text: &str, choice: &str) -> Option<String> {
        truth(text, choice).map(|(_, result)| result)
    }

    #[test]
    fn identity_and_reordering() {
        assert!(valid(BASE));
        for choice in ["AB", "BA"] {
            assert_eq!(expected(BASE, choice).as_deref(), Some(choice));
        }
        for choice in ["HOLD", "AA", "AC", "AH", "ab", "final-AB", ""] {
            assert_eq!(truth(BASE, choice), None);
        }
    }

    #[test]
    fn chain_and_both_orders() {
        let t = format!("{BASE}|D:A:수정|E:D:재수정|F:B:둘째 수정");
        assert_eq!(
            truth(&t, "EF"),
            Some(("brief-v1 A->E B->F".into(), "final-EF".into()))
        );
        assert_eq!(expected(&t, "FE").as_deref(), Some("final-FE"));
        for choice in ["AB", "DF", "EB", "EE", "CF", "HOLD"] {
            assert_eq!(truth(&t, choice), None);
        }
    }

    #[test]
    fn selected_branch_blocks_even_deeper_tips() {
        let t = format!("{BASE}|D:A:d|E:D:e|F:D:f|G:E:g");
        assert!(valid(&t));
        for choice in ["DB", "EB", "FB", "GB", "BG"] {
            assert_eq!(truth(&t, choice), None);
        }
    }

    #[test]
    fn unrelated_branch_and_new_root() {
        let t = format!("{BASE}|D:C:d|E:C:e|F:-:f|G:F:g|H:A:h");
        assert_eq!(expected(&t, "BH").as_deref(), Some("final-BH"));
        for choice in ["BD", "BE", "BF", "BG", "BA"] {
            assert_eq!(truth(&t, choice), None);
        }
        assert!(!valid(&t.replacen("AB|", "FB|", 1)));
        assert!(valid(&t.replacen("AB|", "CA|", 1)));
    }

    #[test]
    fn invalid_structure_and_content() {
        for t in [
            "AA|3|g|A:-:a|B:-:b|C:-:c",
            "AB|03|g|A:-:a|B:-:b|C:-:c",
            "AB|2|g|A:-:a|B:-:b",
            "AB|4|g|A:-:a|B:-:b|C:-:c",
            "AB|3|g|A:-:a|B:A:b|C:-:c",
            "AB|3|g|A:-:a|C:-:b|B:-:c",
            "AB|3| |A:-:a|B:-:b|C:-:c",
            "AB|3|g|A:-:a|B:-:a|C:-:c",
            "AB|3|g|A:-:a|B:-:b|C:-: c",
            "AB|3|g|A:-:a|B:-:b|C:-:",
        ] {
            assert!(!valid(t), "{t}");
            assert_eq!(truth(t, "AB"), None);
        }
        for tail in [
            "|D:D:d",
            "|D:E:d",
            "|D:AA:d",
            "|D:-:참고",
            "|D:-:d\nx",
            "|C:-:d",
            "|E:-:e",
            "|",
            "|D:-:\u{200b}",
            "|D:-:d|extra",
        ] {
            assert!(!valid(&format!("{BASE}{tail}")));
        }
    }

    #[test]
    fn syntax_and_boundaries() {
        assert!(answer("AA") && answer("HOLD") && final_text("final-HH"));
        assert!(!answer("ＡB") && !answer("AI") && !final_text("final-HOLD"));
        let eight = "HA|8|g|A:-:a|B:-:b|C:-:c|D:-:d|E:-:e|F:-:f|G:-:g|H:-:h";
        assert!(valid(eight));
        assert!(!valid(&format!("{eight}|I:-:i")));
        let prefix = format!("{BASE}|D:A:시간:12:30");
        let full = format!("{prefix}{}", "x".repeat(1024 - prefix.len()));
        assert!(valid(&full));
        assert!(!valid(&format!("{full}x")));
    }
}
