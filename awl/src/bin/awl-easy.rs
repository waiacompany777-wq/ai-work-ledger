#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[path = "easy/bank.rs"]
mod bank;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[path = "easy/brief.rs"]
mod brief;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[path = "easy/cash.rs"]
mod cash;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[path = "easy/coin.rs"]
mod coin;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[path = "easy/corelogic.rs"]
mod corelogic;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[path = "easy/crypto.rs"]
mod crypto;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[path = "easy/probe.rs"]
mod probe;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[path = "easy/storage.rs"]
mod storage;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[path = "easy/tally.rs"]
mod tally;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use anyhow::{Context, Result, ensure};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use serde_json::Value;
use std::process::ExitCode;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use std::{
    env,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
};

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const MAX_REQUEST: usize = 16 * 1024;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn read_request(reader: impl Read) -> Result<Value> {
    use serde::de::{Deserializer, Error, MapAccess, Visitor};

    // Detect chat before duplicate keys are lost. A second "op" must not
    // turn a chat request into a LAN op. Preserve legacy parsing otherwise.
    struct Request;
    impl<'de> Visitor<'de> for Request {
        type Value = Value;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a request object")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Value, M::Error> {
            let mut fields = serde_json::Map::new();
            let mut chat = false;
            let mut duplicate = false;
            while let Some((key, value)) = map.next_entry::<String, Value>()? {
                chat |= key == "op" && value == "chat";
                duplicate |= fields.insert(key, value).is_some();
            }
            if chat && duplicate {
                return Err(M::Error::custom("duplicate chat request field"));
            }
            Ok(Value::Object(fields))
        }
    }

    let mut bytes = Vec::new();
    reader
        .take((MAX_REQUEST + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_REQUEST, "request too large");
    let mut decoder = serde_json::Deserializer::from_slice(&bytes);
    let request = decoder.deserialize_map(Request)?;
    decoder.end()?;
    Ok(request)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn check_root(root: &Path, request: &Value) -> Result<()> {
    ensure!(root.is_absolute(), "absolute profile path required");
    ensure!(
        !root.components().any(|c| c == Component::ParentDir),
        "invalid profile path"
    );
    ensure!(root.file_name().is_some(), "invalid profile root");
    ensure!(
        root.parent().is_some_and(Path::is_dir),
        "missing profile parent"
    );

    if let Some(folder) = request.get("folder") {
        let folder = Path::new(folder.as_str().context("invalid folder")?);
        ensure!(folder.is_absolute(), "absolute shared path required");
        ensure!(
            !folder.components().any(|c| c == Component::ParentDir),
            "invalid shared path"
        );
        ensure!(
            !root.starts_with(folder) && !folder.starts_with(root),
            "overlapping directories"
        );
    }
    Ok(())
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn execute() -> Result<Vec<u8>> {
    let mut args = env::args_os().skip(1);
    let root = PathBuf::from(args.next().context("missing profile path")?);
    ensure!(args.next().is_none(), "unexpected argument");
    let request = read_request(io::stdin().lock())?;
    check_root(&root, &request)?;
    let response = storage::run(&root, &request)?;
    Ok(serde_json::to_vec(&response)?)
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn main() -> ExitCode {
    println!(r#"{{"error":"unsupported platform: requires macOS arm64"}}"#);
    ExitCode::FAILURE
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn main() -> ExitCode {
    let (mut bytes, status) = match execute() {
        Ok(bytes) => (bytes, ExitCode::SUCCESS),
        Err(_) => (br#"{"error":"request failed"}"#.to_vec(), ExitCode::FAILURE),
    };
    bytes.push(b'\n');
    let mut stdout = io::stdout().lock();
    if stdout
        .write_all(&bytes)
        .and_then(|_| stdout.flush())
        .is_err()
    {
        return ExitCode::FAILURE;
    }
    status
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod tests {
    use super::*;
    use crate::corelogic::{Body, Event, id};
    use crate::crypto::Keys;
    use serde_json::json;
    use std::fs;
    use tempfile::TempDir;

    struct Device {
        root: PathBuf,
        folder: PathBuf,
        me: String,
    }

    impl Device {
        fn new(base: &Path, name: &str) -> Result<Self> {
            let root = base.join(format!("{name}-private"));
            let folder = base.join(format!("{name}-shared"));
            fs::create_dir(&folder)?;
            let info = storage::run(&root, &json!({"op": "info"}))?;
            let me = string(&info, "me")?.to_owned();
            assert_eq!(me.len(), 128);
            assert_eq!(info["peer"], "");
            assert_eq!(info["pair"], "");
            Ok(Self { root, folder, me })
        }

        fn call(&self, mut request: Value) -> Result<Value> {
            if matches!(request["op"].as_str(), Some("sync" | "send" | "answer")) {
                request["folder"] = json!(self.folder);
            }
            storage::run(&self.root, &request)
        }

        fn sync(&self) -> Result<Value> {
            self.call(json!({"op": "sync"}))
        }

        fn send(&self, kind: &str, text: &str) -> Result<Value> {
            self.call(json!({"op": "send", "kind": kind, "text": text}))
        }

        fn answer(&self, request_id: &str, answer: &str) -> Result<Value> {
            self.call(json!({
                "op": "answer",
                "id": request_id,
                "answer": answer
            }))
        }

        fn pin(&self, peer: &str) -> Result<String> {
            let preview = self.call(json!({"op": "preview", "peer": peer}))?;
            let fingerprint = string(&preview, "pair")?.to_owned();
            assert_eq!(fingerprint, crypto::pair(&self.me, peer)?);
            let info = self.call(json!({"op": "info"}))?;
            assert_eq!(info["peer"], "");
            let reply = self.call(json!({
                "op": "pair",
                "peer": peer,
                "pair": fingerprint
            }))?;
            assert_eq!(reply["peer"], peer);
            assert_eq!(reply["pair"], fingerprint);
            Ok(fingerprint)
        }

        fn packet(&self, event_id: &str) -> PathBuf {
            self.folder.join(format!("{event_id}.awl"))
        }

        fn packets(&self) -> Result<Vec<PathBuf>> {
            let mut paths = Vec::new();
            for entry in fs::read_dir(&self.folder)? {
                let path = entry?.path();
                if path.extension().is_some_and(|ext| ext == "awl") {
                    paths.push(path);
                }
            }
            paths.sort();
            Ok(paths)
        }

        fn receive(&self, source: &Path) -> Result<()> {
            let name = source.file_name().context("missing packet name")?;
            let destination = self.folder.join(name);
            if destination.exists() {
                assert_eq!(fs::read(source)?, fs::read(destination)?);
            } else {
                fs::copy(source, destination)?;
            }
            Ok(())
        }

        fn inject(&self, keys: &Keys, body: Body) -> Result<Event> {
            let event = keys.sign(&self.me, body)?;
            let event_id = id(&event.body)?;
            let packet = keys.seal(&self.me, &event)?;
            let path = self.packet(&event_id);
            assert!(!path.exists());
            fs::write(path, packet)?;
            Ok(event)
        }

        fn open_as_peer(&self, keys: &Keys, event_id: &str) -> Result<Event> {
            let packet = fs::read(self.packet(event_id))?;
            let event = keys.open(&self.me, &packet)?;
            assert_eq!(id(&event.body)?, event_id);
            crypto::verify(&self.me, &keys.contact()?, &event)?;
            Ok(event)
        }
    }

    fn string<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
        value[field].as_str().context("missing string field")
    }

    fn jobs(value: &Value) -> Result<&[Value]> {
        Ok(value["jobs"].as_array().context("missing jobs")?)
    }

    fn job<'a>(value: &'a Value, request_id: &str) -> Result<&'a Value> {
        jobs(value)?
            .iter()
            .find(|item| item["id"] == request_id)
            .context("missing job")
    }

    fn only_id(value: &Value) -> Result<String> {
        let items = jobs(value)?;
        assert_eq!(items.len(), 1);
        Ok(string(&items[0], "id")?.to_owned())
    }

    fn pair_devices(a: &Device, b: &Device) -> Result<()> {
        assert_eq!(a.pin(&b.me)?, b.pin(&a.me)?);
        Ok(())
    }

    fn assert_clean(value: &Value, events: u64) {
        assert_eq!(value["events"], events);
        assert_eq!(value["pending"], 0);
        assert_eq!(value["rejected"], 0);
        assert_eq!(value["unsent"], 0);
    }

    fn assert_converged(a: &Value, b: &Value) -> Result<()> {
        assert_eq!(string(a, "digest")?, string(b, "digest")?);
        assert_eq!(a["events"], b["events"]);
        assert_eq!(a["pending"], b["pending"]);
        let mut expected = jobs(a)?.to_vec();
        for item in &mut expected {
            let mine = item["mine"].as_bool().context("missing ownership")?;
            item["mine"] = json!(!mine);
        }
        assert_eq!(expected.as_slice(), jobs(b)?);
        Ok(())
    }

    #[test]
    fn bounded_single_json_request() -> Result<()> {
        let mut input = br#"{"op":"info"}"#.to_vec();
        input.resize(MAX_REQUEST, b' ');
        assert_eq!(read_request(&input[..])?, json!({"op": "info"}));
        input.push(b' ');
        assert!(read_request(&input[..]).is_err());
        assert!(read_request(&b"{}{}"[..]).is_err());
        assert!(read_request(&br#"{"op":"chat","op":"info"}"#[..]).is_err());
        assert!(read_request(&br#"{"op":"info","op":"chat"}"#[..]).is_err());
        assert!(read_request(&br#"{"op":"chat","slot":"x","sl\u006ft":"y"}"#[..]).is_err());
        assert_eq!(
            read_request(&br#"{"op":"info","op":"volume-open"}"#[..])?,
            json!({"op":"volume-open"})
        );
        assert!(read_request(&b"[]"[..]).is_err());
        assert!(read_request(&b""[..]).is_err());
        Ok(())
    }

    #[test]
    fn private_and_shared_directories_cannot_overlap() -> Result<()> {
        let temp = TempDir::new()?;
        let base = temp.path().canonicalize()?;
        let root = base.join("private");
        let request = |path: &Path| json!({"op": "sync", "folder": path});
        assert!(check_root(&root, &request(&base)).is_err());
        assert!(check_root(&root, &request(&root)).is_err());
        assert!(check_root(&root, &request(&root.join("shared"))).is_err());
        assert!(check_root(Path::new("relative"), &json!({"op": "info"})).is_err());
        check_root(&root, &request(&base.join("shared")))?;
        Ok(())
    }

    #[test]
    fn offline_divergence_reverse_delivery_and_duplicate_resync() -> Result<()> {
        let temp = TempDir::new()?;
        let base = temp.path().canonicalize()?;
        let a = Device::new(&base, "a")?;
        let b = Device::new(&base, "b")?;
        pair_devices(&a, &b)?;

        // Neither device can see the other's folder during these sends.
        let left = a.send("sum", "13 + -2")?;
        let right = b.send("language", "A quiet morning by the bay.")?;
        assert_clean(&left, 1);
        assert_clean(&right, 1);
        let qa = only_id(&left)?;
        let qb = only_id(&right)?;
        assert_ne!(qa, qb);
        assert_eq!(job(&left, &qa)?["status"], "waiting");
        assert_eq!(job(&right, &qb)?["status"], "waiting");

        a.receive(&b.packet(&qb))?;
        let merged = a.sync()?;
        assert_clean(&merged, 2);
        assert_eq!(job(&merged, &qb)?["mine"], false);
        let answered = a.answer(&qb, "en")?;
        assert_clean(&answered, 3);
        assert_eq!(job(&answered, &qb)?["status"], "unverified");

        // Deliver the newer answer before the unrelated earlier request.
        let answer_b = a
            .packets()?
            .into_iter()
            .find(|p| *p != a.packet(&qa) && *p != a.packet(&qb))
            .context("missing language answer")?;
        b.receive(&answer_b)?;
        let partial = b.sync()?;
        assert_clean(&partial, 2);
        assert_eq!(job(&partial, &qb)?["answer"], "en");
        b.receive(&a.packet(&qa))?;
        let merged = b.sync()?;
        assert_clean(&merged, 3);
        assert_converged(&answered, &merged)?;

        let finished = b.answer(&qa, "")?;
        assert_clean(&finished, 4);
        assert_eq!(job(&finished, &qa)?["result"], "11");
        assert_eq!(job(&finished, &qa)?["status"], "verified");

        for packet in b.packets()?.iter().rev() {
            a.receive(packet)?;
        }
        let left = a.sync()?;
        let right = b.sync()?;
        assert_clean(&left, 4);
        assert_clean(&right, 4);
        assert_converged(&left, &right)?;

        // Replaying identical files must neither append nor answer again.
        for packet in a.packets()? {
            b.receive(&packet)?;
        }
        let replay = b.sync()?;
        assert_clean(&replay, 4);
        assert_eq!(replay["digest"], right["digest"]);
        assert_eq!(replay["jobs"], right["jobs"]);
        assert_eq!(b.packets()?.len(), 4);
        Ok(())
    }

    #[test]
    fn signed_wrong_answer_is_corrected_and_late_conflict_holds() -> Result<()> {
        let temp = TempDir::new()?;
        let base = temp.path().canonicalize()?;
        let a = Device::new(&base, "requester")?;
        let peer = crypto::generate()?;
        let contact = peer.contact()?;
        let pair = a.pin(&contact)?;
        let request_id = only_id(&a.send("sum", "13 + -2")?)?;
        let request = a.open_as_peer(&peer, &request_id)?;

        // Deliberately inject an authenticated but arithmetically wrong answer.
        let wrong = Body {
            pair,
            author: contact,
            slot: request.body.slot,
            parent: request_id.clone(),
            kind: "answer".into(),
            text: "10".into(),
        };
        let answer = a.inject(&peer, wrong.clone())?;
        let answer_id = id(&answer.body)?;
        let corrected = a.sync()?;
        assert_clean(&corrected, 3);
        let item = job(&corrected, &request_id)?;
        assert_eq!(item["answer"], "10");
        assert_eq!(item["result"], "11");
        assert_eq!(item["status"], "corrected");
        assert!(!string(item, "proof")?.is_empty());

        let correction_path = a
            .packets()?
            .into_iter()
            .find(|p| *p != a.packet(&request_id) && *p != a.packet(&answer_id))
            .context("missing correction packet")?;
        let correction_id = correction_path
            .file_stem()
            .and_then(|s| s.to_str())
            .context("invalid correction filename")?;
        let correction = a.open_as_peer(&peer, correction_id)?;
        assert_eq!(correction.body.author, a.me);
        assert_eq!(correction.body.kind, "correct");
        assert_eq!(correction.body.parent, answer_id);
        assert_eq!(correction.body.slot, wrong.slot);
        assert_eq!(correction.body.text, "11");

        let again = a.sync()?;
        assert_clean(&again, 3);
        assert_eq!(again["digest"], corrected["digest"]);

        a.inject(
            &peer,
            Body {
                text: "9".into(),
                ..wrong
            },
        )?;
        let conflict = a.sync()?;
        assert_eq!(conflict["events"], 4);
        assert_eq!(job(&conflict, &request_id)?["status"], "conflict");
        assert_eq!(a.sync()?["digest"], conflict["digest"]);
        assert!(a.packet(&answer_id).is_file());
        assert!(correction_path.is_file());
        Ok(())
    }

    #[test]
    fn dishonest_signed_correction_cannot_override_exact_sum() -> Result<()> {
        let temp = TempDir::new()?;
        let base = temp.path().canonicalize()?;
        let device = Device::new(&base, "responder")?;
        let peer = crypto::generate()?;
        let contact = peer.contact()?;
        let pair = device.pin(&contact)?;
        let request = Body {
            pair: pair.clone(),
            author: contact.clone(),
            slot: "0123456789abcdef0123456789abcdef".into(),
            parent: String::new(),
            kind: "sum".into(),
            text: "13 + -2".into(),
        };
        let request_id = id(&request)?;
        device.inject(&peer, request.clone())?;
        assert_clean(&device.sync()?, 1);
        let answered = device.answer(&request_id, "")?;
        assert_clean(&answered, 2);
        assert_eq!(job(&answered, &request_id)?["result"], "11");

        let answer_path = device
            .packets()?
            .into_iter()
            .find(|p| *p != device.packet(&request_id))
            .context("missing sum answer")?;
        let answer_id = answer_path
            .file_stem()
            .and_then(|s| s.to_str())
            .context("invalid answer filename")?;
        let answer = device.open_as_peer(&peer, answer_id)?;
        assert_eq!(answer.body.text, "11");

        device.inject(
            &peer,
            Body {
                pair,
                author: contact,
                slot: request.slot,
                parent: answer_id.into(),
                kind: "correct".into(),
                text: "999".into(),
            },
        )?;
        let view = device.sync()?;
        let item = job(&view, &request_id)?;
        assert_ne!(item["status"], "corrected");
        assert_ne!(item["result"], "999");
        if item["status"] == "verified" {
            assert_eq!(item["result"], "11");
        }
        assert_eq!(device.sync()?["digest"], view["digest"]);
        Ok(())
    }

    #[test]
    fn wrong_pairing_and_foreign_packets_are_rejected() -> Result<()> {
        let temp = TempDir::new()?;
        let base = temp.path().canonicalize()?;
        let a = Device::new(&base, "a")?;
        let b = Device::new(&base, "b")?;
        let c = Device::new(&base, "c")?;
        assert!(a.sync().is_err());
        assert!(a.send("sum", "1 + 2").is_err());
        assert!(a.call(json!({"op": "preview", "peer": a.me})).is_err());

        let wrong = crypto::pair(&a.me, &c.me)?;
        assert!(
            a.call(json!({
                "op": "pair", "peer": b.me, "pair": wrong
            }))
            .is_err()
        );
        assert_eq!(a.call(json!({"op": "info"}))?["peer"], "");
        pair_devices(&a, &b)?;
        assert!(
            a.call(json!({
                "op": "pair", "peer": c.me, "pair": wrong
            }))
            .is_err()
        );
        assert_eq!(a.call(json!({"op": "info"}))?["peer"], b.me);

        c.pin(&a.me)?;
        let foreign = only_id(&c.send("sum", "1 + 2")?)?;
        a.receive(&c.packet(&foreign))?;
        let view = a.sync()?;
        assert_eq!(view["events"], 0);
        assert_eq!(view["rejected"], 1);
        assert!(jobs(&view)?.is_empty());
        Ok(())
    }

    #[test]
    fn corrupt_export_blocks_success_and_restart_restores_missing_file() -> Result<()> {
        let temp = TempDir::new()?;
        let base = temp.path().canonicalize()?;
        let a = Device::new(&base, "a")?;
        let b = Device::new(&base, "b")?;
        pair_devices(&a, &b)?;
        let sent = a.send("sum", "42 + -1")?;
        let request_id = only_id(&sent)?;
        let path = a.packet(&request_id);
        let mut corrupt = fs::read(&path)?;
        let last = corrupt.last_mut().context("empty encrypted packet")?;
        *last ^= 1;
        fs::write(&path, &corrupt)?;

        let blocked = a.sync()?;
        assert_eq!(blocked["events"], 1);
        assert_eq!(blocked["digest"], sent["digest"]);
        assert_eq!(blocked["unsent"], 1);
        assert_eq!(fs::read(&path)?, corrupt);

        b.receive(&path)?;
        let rejected = b.sync()?;
        assert_eq!(rejected["rejected"], 1);
        assert_eq!(rejected["events"], 0);

        // Simulate removing the damaged shared copies while both apps are closed.
        fs::remove_file(&path)?;
        fs::remove_file(b.packet(&request_id))?;
        let info = storage::run(&a.root, &json!({"op": "info"}))?;
        assert_eq!(info["me"], a.me);
        assert_eq!(info["peer"], b.me);
        let restored = a.sync()?;
        assert_clean(&restored, 1);
        assert_eq!(restored["digest"], sent["digest"]);
        assert!(path.is_file());
        b.receive(&path)?;
        let received = b.sync()?;
        assert_clean(&received, 1);
        assert_converged(&restored, &received)?;
        Ok(())
    }

    #[test]
    fn invalid_input_is_not_saved_and_wide_sum_is_exact() -> Result<()> {
        let temp = TempDir::new()?;
        let base = temp.path().canonicalize()?;
        let a = Device::new(&base, "a")?;
        let b = Device::new(&base, "b")?;
        pair_devices(&a, &b)?;
        assert!(a.send("sum", "9223372036854775808 + 1").is_err());
        assert!(a.send("sum", "1 + 2 + 3").is_err());
        assert!(a.send("execute", "ignored").is_err());
        assert_clean(&a.sync()?, 0);
        assert!(a.packets()?.is_empty());

        let sent = a.send("sum", "9223372036854775807 + 9223372036854775807")?;
        let request_id = only_id(&sent)?;
        b.receive(&a.packet(&request_id))?;
        assert_clean(&b.sync()?, 1);
        let answer = b.answer(&request_id, "")?;
        assert_clean(&answer, 2);
        let item = job(&answer, &request_id)?;
        assert_eq!(item["result"], "18446744073709551614");
        assert_eq!(item["status"], "verified");
        Ok(())
    }
}
