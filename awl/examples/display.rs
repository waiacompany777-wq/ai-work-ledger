use awl::display::{cell_width, display_text, encode_for_stdout, sanitize_text};
use serde_json::Value;
use std::io::{self, BufWriter, Read, Write};

const MAX_BYTES: usize = 1 << 20;
const MAX_ROWS: usize = 4096;

fn main() -> Result<(), &'static str> {
    let mut input = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut input)
        .map_err(|_| "input error")?;
    if input.len() > MAX_BYTES {
        return Err("input too large");
    }

    let rows: Vec<[Value; 3]> = serde_json::from_slice(&input).map_err(|_| "invalid input")?;
    if rows.len() > MAX_ROWS {
        return Err("too many rows");
    }

    let results: Vec<_> = rows
        .iter()
        .map(|[value, limit, encoding]| {
            let max_cells = cell_limit(limit);
            let encoding = encoding.as_str().unwrap_or("");
            (
                cell_width(value),
                sanitize_text(value, max_cells),
                encode_for_stdout(value.as_str().unwrap_or(""), encoding),
                display_text(value, max_cells, encoding),
            )
        })
        .collect();

    let json = serde_json::to_string(&results).map_err(|_| "serialization error")?;
    let mut out = BufWriter::new(io::stdout().lock());
    for unit in json.encode_utf16() {
        if (0x20..=0x7e).contains(&unit) {
            out.write_all(&[unit as u8])
        } else {
            write!(out, "\\u{unit:04x}")
        }
        .map_err(|_| "output error")?;
    }
    out.flush().map_err(|_| "output error")
}

fn cell_limit(limit: &Value) -> i64 {
    match limit.as_i64() {
        Some(n) => n,
        // A 1 MiB input cannot produce enough display cells to reach i64::MAX.
        None if limit.is_u64() => i64::MAX,
        None => 0,
    }
}

#[test]
fn cell_limit_saturates_only_unsigned_integers_above_i64_max() {
    for (limit, expected) in [
        (serde_json::json!(i64::MIN), i64::MIN),
        (serde_json::json!(-1), -1),
        (serde_json::json!(0), 0),
        (serde_json::json!(32), 32),
        (serde_json::json!(i64::MAX), i64::MAX),
        (serde_json::json!(1_u64 << 63), i64::MAX),
        (serde_json::json!(u64::MAX), i64::MAX),
        (serde_json::json!(true), 0),
        (serde_json::json!(false), 0),
        (serde_json::json!(null), 0),
        (serde_json::json!("32"), 0),
        (serde_json::json!(32.0), 0),
        (serde_json::json!(1.5), 0),
        (serde_json::json!(1e20), 0),
    ] {
        assert_eq!(cell_limit(&limit), expected, "limit = {limit}");
    }
}
