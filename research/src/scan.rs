use super::*;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::time::UNIX_EPOCH;

// O_NOFOLLOW | O_NONBLOCK. A substituted FIFO must not block the scanner.
#[cfg(target_os = "macos")]
const READ_FLAGS: i32 = 0x0100 | 0x0004;
#[cfg(target_os = "linux")]
const READ_FLAGS: i32 = 0o400000 | 0o4000;

type Stamp = (Value, Value);

fn stamp(m: &fs::Metadata) -> Result<Stamp> {
    let mut id = vec![json!(m.dev()), json!(m.ino())];
    match m.created() {
        Ok(t) => {
            let ns = match t.duration_since(UNIX_EPOCH) {
                Ok(d) => d.as_nanos() as i128,
                Err(e) => -(e.duration().as_nanos() as i128),
            };
            id.push(serde_json::to_value(ns)?);
        }
        Err(e) if e.kind() == io::ErrorKind::Unsupported => {}
        Err(e) => return Err(e.into()),
    }
    Ok((
        Value::Array(id),
        json!([
            m.ctime(),
            m.ctime_nsec(),
            m.mtime(),
            m.mtime_nsec(),
            m.len()
        ]),
    ))
}

fn regular(m: &fs::Metadata) -> Result<Stamp> {
    ensure!(
        m.is_file() && m.nlink() == 1,
        "expected private regular file"
    );
    stamp(m)
}

fn boundary() -> Result<[Stamp; 2]> {
    let parent = fs::symlink_metadata("..")?;
    let dir = fs::symlink_metadata("../file")?;
    ensure!(parent.is_dir() && dir.is_dir(), "invalid store directory");
    for suffix in ["-wal", "-shm", "-journal"] {
        match fs::symlink_metadata(format!("../store.db{suffix}")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
            Ok(_) => bail!("SQLite sidecar present"),
        }
    }
    Ok([stamp(&parent)?, stamp(&dir)?])
}

fn measure() -> Result<(Vec<Value>, Value)> {
    let dirs = boundary()?;
    let mut opened = Vec::with_capacity(13);
    let mut read = |path: String, limit: u64| -> Result<Value> {
        let before = regular(&fs::symlink_metadata(&path)?)?;
        let fd = OpenOptions::new()
            .read(true)
            .custom_flags(READ_FLAGS)
            .open(&path)?;
        let m = fd.metadata()?;
        ensure!(
            regular(&m)? == before && m.len() <= limit,
            "unstable or oversized file"
        );
        let mut bytes = Vec::with_capacity(m.len() as usize);
        (&fd).take(limit + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == m.len() && regular(&fd.metadata()?)? == before,
            "file changed during read"
        );
        if path == "../store.db" && bytes.starts_with(b"SQLite format 3\0") {
            ensure!(
                bytes.get(18) != Some(&2) && bytes.get(19) != Some(&2),
                "SQLite WAL mode"
            );
        }
        let fp = json!({
            "id": digest(&before.0)?,
            "meta": digest(&before.1)?,
            "hash": hex::encode(sha256(&bytes))
        });
        opened.push((path, fd, before));
        Ok(fp)
    };

    let file = (0..12)
        .map(|j| read(format!("../file/r{j}.json"), LIMIT as u64))
        .collect::<Result<Vec<_>>>()?;
    let sql = read("../store.db".into(), 16 * 1024 * 1024)?;

    // Keep all descriptors alive through the final pathname checks.
    for (path, fd, before) in &opened {
        ensure!(
            regular(&fd.metadata()?)? == *before
                && regular(&fs::symlink_metadata(path)?)? == *before,
            "store changed during scan"
        );
    }
    ensure!(boundary()? == dirs, "store directory changed");
    Ok((file, sql))
}

fn check_ask(ask: &Value, role: usize, pair: &Value, pubs: &Keys, root: &str) -> Result<String> {
    let b = verify(ask, &pubs[role])?;
    fields(b, &["scope", "role", "pair", "root", "nonce"])?;
    ensure!(
        b["scope"] == "ask.v6"
            && number(&b["role"], 0, 1)? == role as u64
            && &b["pair"] == pair
            && b["root"] == root,
        "wrong challenge context"
    );
    hex_text(&b["nonce"], 64, 64)?;
    digest(ask)
}

fn check_report<'a>(
    report: &'a Value,
    ask: &Value,
    role: usize,
    pair: &Value,
    pubs: &Keys,
    root: &str,
) -> Result<&'a Value> {
    let reference = check_ask(ask, role, pair, pubs, root)?;
    let b = verify(report, &pubs[1 - role])?;
    fields(b, &["scope", "role", "pair", "root", "ask", "file", "sql"])?;
    ensure!(
        b["scope"] == "scan.v6"
            && number(&b["role"], 0, 1)? == (1 - role) as u64
            && &b["pair"] == pair
            && b["root"] == root
            && b["ask"] == reference,
        "wrong scan context"
    );
    let Some(files) = b["file"].as_array() else {
        bail!("expected file fingerprints")
    };
    ensure!(files.len() == 12, "wrong fingerprint count");
    for fp in files.iter().chain(std::iter::once(&b["sql"])) {
        fields(fp, &["id", "meta", "hash"])?;
        for name in ["id", "meta", "hash"] {
            hex_text(&fp[name], 64, 64)?;
        }
    }
    Ok(b)
}

fn difference(a: &Value, b: &Value) -> &'static str {
    if a["hash"] != b["hash"] {
        "content"
    } else if a["id"] != b["id"] {
        "replaced"
    } else if a["meta"] != b["meta"] {
        "touched"
    } else {
        "indistinguishable"
    }
}

fn with_identity(c: &Value, key: &PKey<Private>, role: usize, pair: &Value) -> Result<Value> {
    let pubs = keys(pair)?;
    ensure!(
        role < 2 && pair[role] == vault::public(key)?,
        "wrong local key"
    );
    let root = hex_text(&c["root"], 64, 64)?;
    match c["op"].as_str() {
        Some("v6_ask") => {
            fields(c, &["op", "root"])?;
            let mut nonce = [0u8; 32];
            openssl::rand::rand_bytes(&mut nonce)?;
            sign(
                key,
                json!({
                    "scope": "ask.v6", "role": role, "pair": pair,
                    "root": root, "nonce": hex::encode(nonce)
                }),
            )
        }
        Some("v6_scan") => {
            fields(c, &["op", "root", "ask"])?;
            let reference = check_ask(&c["ask"], 1 - role, pair, &pubs, root)?;
            let (file, sql) = measure()?;
            sign(
                key,
                json!({
                    "scope": "scan.v6", "role": role, "pair": pair,
                    "root": root, "ask": reference, "file": file, "sql": sql
                }),
            )
        }
        Some("v6_compare") => {
            fields(c, &["op", "root", "first_ask", "first", "ask", "report"])?;
            let first = check_report(&c["first"], &c["first_ask"], role, pair, &pubs, root)?;
            let last = check_report(&c["report"], &c["ask"], role, pair, &pubs, root)?;
            ensure!(
                c["first_ask"]["body"]["nonce"] != c["ask"]["body"]["nonce"],
                "reused challenge nonce"
            );
            let file: Vec<_> = (0..12)
                .map(|j| difference(&first["file"][j], &last["file"][j]))
                .collect();
            Ok(json!({
                "file": file, "sql": difference(&first["sql"], &last["sql"]),
                "continuous": "unknown", "source": "unknown"
            }))
        }
        _ => bail!("unknown scan operation"),
    }
}

pub(super) fn run(c: &Value) -> Result<Value> {
    let (key, role, pair) = vault::ready()?;
    with_identity(c, &key, role, &pair)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;

    struct Lab {
        k: [PKey<Private>; 2],
        pair: Value,
        c: Value,
    }

    impl Lab {
        fn new() -> Result<Self> {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
            let make = || PKey::from_ec_key(EcKey::generate(&group)?);
            let k = [make()?, make()?];
            let pair = json!([vault::public(&k[0])?, vault::public(&k[1])?]);
            let root = digest(&json!({"fixture": "scan.v6"}))?;
            let ask = || with_identity(&json!({"op":"v6_ask","root":root}), &k[0], 0, &pair);
            let first_ask = ask()?;
            let fresh = ask()?;
            let fp = json!({"id":"11".repeat(32),"meta":"22".repeat(32),"hash":"33".repeat(32)});
            let body = json!({
                "scope":"scan.v6","role":1,"pair":pair,"root":root,
                "ask":digest(&first_ask)?,"file":vec![fp.clone();12],"sql":fp
            });
            let first = sign(&k[1], body.clone())?;
            // Only the test signer can rebind arbitrary old measurements.
            let mut rebound = body;
            rebound["ask"] = json!(digest(&fresh)?);
            let report = sign(&k[1], rebound)?;
            let c = json!({
                "op":"v6_compare","root":root,"first_ask":first_ask,
                "first":first,"ask":fresh,"report":report
            });
            Ok(Self { k, pair, c })
        }

        fn compare(&self, c: &Value) -> Result<Value> {
            with_identity(&decode(&canonical(c)?)?, &self.k[0], 0, &self.pair)
        }
    }

    #[test]
    fn fresh_signature_cannot_distinguish_rollback_or_dishonest_signer() -> Result<()> {
        let l = Lab::new()?;
        let wire = canonical(&l.c)?;
        let original = &l.c["first"]["body"];
        let fresh = &l.c["report"]["body"];
        assert_ne!(original["ask"], fresh["ask"]);
        assert_eq!(original["file"], fresh["file"]);
        assert_eq!(original["sql"], fresh["sql"]);
        let expected = json!({
            "file":vec!["indistinguishable";12],"sql":"indistinguishable",
            "continuous":"unknown","source":"unknown"
        });

        // Identical endpoint evidence after no change, perfect restoration,
        // or complete loss hidden by a signer retaining the old samples.
        let intact = json!([original["file"], original["sql"]]);
        let lost = Value::Null;
        for (history, dishonest) in [
            (vec![&intact, &intact], false),
            (vec![&intact, &lost, &intact], false),
            (vec![&intact, &lost], true),
        ] {
            let actual = *history.last().unwrap();
            let claimed = if dishonest { &intact } else { actual };
            let received = decode(&wire)?;
            let b = &received["report"]["body"];
            assert_eq!(json!([b["file"], b["sql"]]), *claimed);
            assert_eq!(actual != claimed, dishonest);
            assert_eq!(l.compare(&received)?, expected);
        }

        let mut replay = l.c.clone();
        replay["report"] = replay["first"].clone();
        assert!(l.compare(&replay).is_err());

        // Rolling back the verifier's own pins as well restores a valid old transcript.
        let mut newer = l.c.clone();
        newer["ask"] = with_identity(
            &json!({"op":"v6_ask","root":l.c["root"]}),
            &l.k[0],
            0,
            &l.pair,
        )?;
        assert!(l.compare(&newer).is_err());
        assert_eq!(l.compare(&decode(&wire)?)?, expected);
        Ok(())
    }

    #[test]
    fn endpoint_changes_preserve_priority_and_granularity() -> Result<()> {
        let l = Lab::new()?;
        let mut c = l.c.clone();
        let mut b = c["report"]["body"].clone();
        for j in [0, 5, 11] {
            b["file"][j]["meta"] = json!("44".repeat(32));
        }
        for j in [0, 5] {
            b["file"][j]["id"] = json!("55".repeat(32));
        }
        b["file"][0]["hash"] = json!("66".repeat(32));
        b["sql"]["meta"] = json!("77".repeat(32));
        c["report"] = sign(&l.k[1], b)?;
        let mut states = vec!["indistinguishable"; 12];
        states[0] = "content";
        states[5] = "replaced";
        states[11] = "touched";
        assert_eq!(
            l.compare(&c)?,
            json!({
                "file":states,"sql":"touched","continuous":"unknown","source":"unknown"
            })
        );
        Ok(())
    }

    #[test]
    fn malformed_signed_reports_and_wrong_pins_fail_closed() -> Result<()> {
        let l = Lab::new()?;
        for name in ["first", "report"] {
            for (pointer, bad) in [
                ("/file", json!([])),
                ("/file", json!(vec![l.c[name]["body"]["sql"].clone(); 13])),
                ("/file/11/hash", json!("AA".repeat(32))),
                ("/file/0/meta", json!("ab".repeat(31))),
                ("/sql/id", Value::Null),
                ("/sql", json!([])),
                ("/scope", json!("scan.v5")),
                ("/role", json!(0)),
                ("/pair", json!([l.pair[1], l.pair[0]])),
                ("/root", json!("00".repeat(32))),
                ("/ask", json!("ff".repeat(32))),
            ] {
                let mut c = l.c.clone();
                let mut b = c[name]["body"].clone();
                *b.pointer_mut(pointer).unwrap() = bad;
                c[name] = sign(&l.k[1], b)?;
                assert!(l.compare(&c).is_err(), "{name} {pointer}");
            }
            let mut c = l.c.clone();
            let mut b = c[name]["body"].clone();
            b["sql"]["extra"] = json!(true);
            c[name] = sign(&l.k[1], b)?;
            assert!(l.compare(&c).is_err());
            c[name] = sign(&l.k[0], l.c[name]["body"].clone())?;
            assert!(l.compare(&c).is_err());
        }
        let mut c = l.c.clone();
        c["ask"] = sign(&l.k[0], c["first_ask"]["body"].clone())?;
        let mut b = c["report"]["body"].clone();
        b["ask"] = json!(digest(&c["ask"])?);
        c["report"] = sign(&l.k[1], b)?;
        assert!(l.compare(&c).is_err());

        let injected = json!({
            "op":"v6_scan","root":l.c["root"],"ask":l.c["ask"],
            "samples":l.c["first"]["body"]
        });
        assert!(with_identity(&injected, &l.k[1], 1, &l.pair).is_err());
        Ok(())
    }
}
