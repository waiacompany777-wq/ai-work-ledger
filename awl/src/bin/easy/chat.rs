//! Private, already-paired work volumes only. No shared folder, wallet
//! processing, delivery acknowledgements or identity creation on this path.
use super::{
    Mode, State, atomic, checked, encode, field, lan_hex, lan_wrap, open_peer_event, profile,
};
use crate::corelogic::{self, Event};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::path::Path;

fn allowed(event: &Event) -> bool {
    matches!(
        event.body.kind.as_str(),
        "sum" | "tally-v1" | "brief-v1" | "answer" | "correct"
    )
}

fn history(state: &State, me: &str) -> Result<Value> {
    let mut view = corelogic::history(&state.log, me)?;
    let jobs = view["jobs"].as_array_mut().context("invalid history")?;
    for job in jobs.iter_mut() {
        let event = state.log.get(field(job, "id")?).context("missing event")?;
        job["slot"] = json!(event.body.slot);
    }
    // All locally authored events, including repairs. This is not a
    // statement about which packets have been sent or stored by the peer.
    let outbox: Vec<_> = state
        .log
        .iter()
        .filter(|(_, event)| event.body.author == me)
        .map(|(id, _)| id)
        .collect();
    Ok(json!({"jobs":jobs, "events":state.log.len(), "outbox":outbox}))
}

fn accept(state: &mut State, me: &str, packet: &str) -> Result<Value> {
    let (id, event) = open_peer_event(state, me, packet)?;
    ensure!(allowed(&event), "unsupported peer event");
    if let Some(saved) = state.log.get(&id) {
        ensure!(
            serde_json::to_vec(&saved.body)? == serde_json::to_vec(&event.body)?,
            "event id conflict"
        );
    } else {
        state.log.insert(id.clone(), event);
    }
    // Recompute from the authenticated union, even on duplicate or late
    // packets. Persist the event and any signed repairs in one replacement.
    corelogic::apply(
        &state.keys,
        &state.peer,
        &mut state.log,
        &json!({"op":"sync"}),
    )?;
    Ok(json!({"event":id}))
}

pub(super) fn run(root: &Path, req: &Value) -> Result<Value> {
    let me = lan_hex(req, "expectedMe", 128)?;
    let peer = lan_hex(req, "expectedPeer", 128)?;
    let action = field(req, "action")?;
    let extra: &[&str] = match action {
        "history" => &[],
        "post" => &["slot", "kind", "text"],
        "reply" => &["id", "answer"],
        "wrap" => &["id"],
        "accept" => &["packet"],
        _ => bail!("unknown chat action"),
    };
    ensure!(
        field(req, "op")? == "chat"
            && req
                .as_object()
                .is_some_and(|obj| obj.len() == 4 + extra.len()),
        "invalid chat request"
    );
    for key in extra {
        field(req, key)?;
    }

    let (dir, _lock, mut state) = profile(root, Mode::OpenExisting, None, Some(me))?;
    ensure!(state.peer == peer, "peer changed");
    ensure!(
        state.trial_secret.is_none() && state.log.values().all(allowed),
        "work-only profile required"
    );
    let count = state.log.len();
    let response = match action {
        "history" => return history(&state, me),
        "wrap" => return lan_wrap(&state, me, req),
        "post" | "reply" => corelogic::chat_write(&state.keys, peer, &mut state.log, req)?,
        "accept" => accept(&mut state, me, field(req, "packet")?)?,
        _ => bail!("unknown chat action"),
    };
    // The log is append-only. A lost response can be replayed from the
    // original body without rewriting the state or signing the event again.
    if state.log.len() != count {
        for (id, event) in &state.log {
            ensure!(allowed(event), "unsupported event");
            checked(me, peer, id, event)?;
        }
        atomic(&dir, "state", &encode(&state)?, true)?;
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto, read_request, storage};
    use std::fs;
    use std::path::PathBuf;
    use tempfile::TempDir;

    const SLOT: &str = "0123456789abcdef0123456789abcdef";
    const TALLY: &str = "9|bolt 개 2 1:7 2:-2";
    const BRIEF: &str = "AB|3|업무|A:-:이전|B:-:확인|C:-:참고|D:A:최신";

    struct Side {
        root: PathBuf,
        me: String,
        peer: String,
    }

    fn pair() -> Result<(TempDir, Side, Side)> {
        let temp = TempDir::new()?;
        let base = temp.path().canonicalize()?;
        let create = |name| -> Result<Side> {
            let root = base.join(name);
            let volume = storage::run(&root, &json!({"op":"volume-new"}))?;
            Ok(Side {
                root,
                me: field(&volume, "me")?.into(),
                peer: String::new(),
            })
        };
        let mut a = create("a")?;
        let mut b = create("b")?;
        a.peer = b.me.clone();
        b.peer = a.me.clone();
        let fingerprint = crypto::pair(&a.me, &b.me)?;
        for side in [&a, &b] {
            let preview = storage::run(
                &side.root,
                &json!({
                    "op":"preview","expectedMe":side.me,"peer":side.peer
                }),
            )?;
            assert_eq!(preview["pair"], fingerprint);
            storage::run(
                &side.root,
                &json!({
                    "op":"pair","expectedMe":side.me,"peer":side.peer,"pair":fingerprint
                }),
            )?;
        }
        Ok((temp, a, b))
    }

    impl Side {
        fn call(&self, mut req: Value) -> Result<Value> {
            req["op"] = json!("chat");
            req["expectedMe"] = json!(self.me);
            req["expectedPeer"] = json!(self.peer);
            let bytes = serde_json::to_vec(&req)?;
            storage::run(&self.root, &read_request(bytes.as_slice())?)
        }

        fn view(&self) -> Result<Value> {
            self.call(json!({"action":"history"}))
        }

        fn packet(&self, id: &Value) -> Result<Value> {
            let wrapped = self.call(json!({"action":"wrap","id":id}))?;
            assert_eq!(wrapped.as_object().unwrap().len(), 1);
            Ok(wrapped["packet"].clone())
        }

        fn deliver(&self, other: &Side, event: &Value) -> Result<()> {
            let packet = self.packet(event)?;
            let saved = other.call(json!({"action":"accept","packet":packet}))?;
            assert_eq!(saved, json!({"event":event}));
            Ok(())
        }

        fn bytes(&self) -> Result<Vec<u8>> {
            Ok(fs::read(self.root.join("state"))?)
        }

        // Synthetic peer only. Create a valid signed packet without placing
        // a contradictory answer in the peer's own profile.
        fn signed(&self, parent: &Value, kind: &str, text: &str) -> Result<Value> {
            let (_, _lock, state) = profile(&self.root, Mode::OpenExisting, None, Some(&self.me))?;
            let body = corelogic::Body {
                pair: crypto::pair(&self.me, &self.peer)?,
                author: self.me.clone(),
                slot: SLOT.into(),
                parent: parent.as_str().unwrap().into(),
                kind: kind.into(),
                text: text.into(),
            };
            let event = state.keys.sign(&self.peer, body)?;
            Ok(json!(openssl::base64::encode_block(
                &state.keys.seal(&self.peer, &event)?
            )))
        }
    }

    fn post(kind: &str, text: &str) -> Value {
        json!({"action":"post","slot":SLOT,"kind":kind,"text":text})
    }

    #[test]
    fn pinned_closed_schema_and_no_initialization() -> Result<()> {
        let (temp, a, b) = pair()?;
        let before = a.bytes()?;
        let req = json!({"op":"chat","expectedMe":a.me,"expectedPeer":b.me,"action":"history"});
        let missing = temp.path().canonicalize()?.join("missing");
        assert!(storage::run(&missing, &req).is_err());
        assert!(!missing.exists());
        for key in ["expectedMe", "expectedPeer"] {
            let mut invalid = req.clone();
            invalid.as_object_mut().unwrap().remove(key);
            assert!(storage::run(&a.root, &invalid).is_err());
            invalid[key] = json!("0".repeat(128));
            assert!(storage::run(&a.root, &invalid).is_err());
        }
        for invalid in [
            json!({"action":"history","folder":"."}),
            json!({"action":"trial","command":"payer"}),
            json!({"action":"post","kind":"sum","text":"1 + 2","slot":SLOT.to_uppercase()}),
            json!({"action":"post","kind":"sum","text":"1 + 2","slot":3}),
            json!({"action":"post","kind":"sum","text":"1 + 2","slot":SLOT,"ticket":"x"}),
            post("language", "test"),
            post("trial-v1", "payer"),
            post("sum", "x"),
            json!({"action":"reply","id":"0".repeat(64),"answer":""}),
            json!({"action":"accept","packet":"invalid"}),
        ] {
            assert!(a.call(invalid).is_err());
        }
        assert_eq!(a.view()?, json!({"events":0,"jobs":[],"outbox":[]}));
        assert_eq!(a.bytes()?, before);
        Ok(())
    }

    #[test]
    fn retry_after_reopen_returns_original_receipt_and_no_extra_event() -> Result<()> {
        let (_temp, a, b) = pair()?;
        let req = post("sum", "13 + -2");
        let first = a.call(req.clone())?;
        let id = &first["id"];
        assert_eq!(id.as_str().unwrap().len(), 64);
        assert_eq!(first, json!({"id":id,"event":id,"replayed":false}));
        let saved = a.bytes()?;
        assert_eq!(
            a.call(req.clone())?,
            json!({"id":id,"event":id,"replayed":true})
        );
        assert!(a.call(post("sum", "12 + -1")).is_err());
        assert!(a.call(post("brief-v1", BRIEF)).is_err());
        assert!(
            a.call(json!({"action":"reply","id":id,"answer":""}))
                .is_err()
        );
        let packet = a.packet(id)?;
        assert!(a.call(json!({"action":"accept","packet":packet})).is_err());
        assert_eq!(a.bytes()?, saved);
        assert_eq!(
            a.view()?,
            json!({"events":1,"outbox":[id],"jobs":[{
                "id":id,"mine":true,"kind":"sum","text":"13 + -2","slot":SLOT,
                "answer":"","result":"","proof":"","status":"waiting"
            }]})
        );
        a.deliver(&b, id)?;
        assert!(b.packet(id).is_err());
        assert!(b.call(req.clone()).is_err());
        assert!(
            b.call(json!({"action":"reply","id":id,"answer":"11"}))
                .is_err()
        );
        let reply = json!({"action":"reply","id":id,"answer":""});
        let receipt = b.call(reply.clone())?;
        let event = &receipt["event"];
        assert_ne!(id, event);
        assert_eq!(receipt, json!({"id":id,"event":event,"replayed":false}));
        let saved = b.bytes()?;
        a.deliver(&b, id)?;
        assert_eq!(
            b.call(reply)?,
            json!({"id":id,"event":event,"replayed":true})
        );
        assert_eq!(b.bytes()?, saved);
        b.deliver(&a, event)?;
        assert_eq!(a.view()?["jobs"][0]["result"], "11");
        assert_eq!(a.call(req.clone())?["event"], *id);
        let mut next = req;
        next["slot"] = json!("a".repeat(32));
        assert_ne!(a.call(next)?["id"], *id);
        assert_eq!(a.view()?["events"], 3);
        Ok(())
    }

    #[test]
    fn wrong_tally_atomic_repair_duplicate_and_late_conflict() -> Result<()> {
        let (_temp, a, b) = pair()?;
        let req = post("tally-v1", TALLY);
        let q = a.call(req.clone())?;
        let id = &q["event"];
        a.deliver(&b, id)?;
        let reply = |answer: &str| json!({"action":"reply","id":id,"answer":answer});
        assert!(b.call(reply("09")).is_err());
        let answer = b.call(reply("9"))?;
        assert!(b.call(reply("5")).is_err());
        assert_eq!(b.view()?["jobs"][0]["status"], "pending");
        b.deliver(&a, &answer["event"])?;
        let view = a.view()?;
        let job = &view["jobs"][0];
        assert_eq!(view["events"], 3);
        assert_eq!(job["status"], "corrected");
        assert_eq!(job["answer"], "9");
        assert_eq!(job["result"], "5");
        let repair = view["outbox"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| *e != id)
            .unwrap();
        assert!(field(job, "proof")?.contains(repair.as_str().unwrap()));
        let saved = a.bytes()?;
        b.deliver(&a, &answer["event"])?;
        assert_eq!(a.bytes()?, saved);
        a.deliver(&b, repair)?;
        assert_eq!(b.view()?["jobs"][0]["proof"], job["proof"]);
        assert_eq!(b.call(reply("9"))?["event"], answer["event"]);
        let fork = b.signed(id, "answer", "6")?;
        a.call(json!({"action":"accept","packet":fork}))?;
        let after = a.view()?;
        assert_eq!(after["events"], 4);
        assert_eq!(after["jobs"][0]["status"], "conflict");
        assert_eq!(after["jobs"][0]["proof"], "");
        assert_eq!(after["jobs"][0]["result"], "");
        assert!(a.call(req).is_err());
        Ok(())
    }

    #[test]
    fn brief_hold_unverified_and_out_of_order_repair() -> Result<()> {
        let (_temp, a, b) = pair()?;
        let first = a.call(post("brief-v1", BRIEF))?;
        let id = &first["id"];
        a.deliver(&b, id)?;
        let hold = json!({"action":"reply","id":id,"answer":"HOLD"});
        let answer = b.call(hold.clone())?;
        assert_eq!(b.call(hold)?["replayed"], true);
        assert!(
            b.call(json!({"action":"reply","id":id,"answer":"BD"}))
                .is_err()
        );
        b.deliver(&a, &answer["event"])?;
        let view = a.view()?;
        assert_eq!(view["events"], 2);
        assert_eq!(view["jobs"][0]["status"], "unverified");
        assert_eq!(view["jobs"][0]["answer"], "HOLD");
        assert_eq!(view["jobs"][0]["result"], "");

        let (_second, x, y) = pair()?;
        let job = x.call(post("brief-v1", BRIEF))?;
        let id = &job["id"];
        let future = corelogic::id(&corelogic::Body {
            pair: crypto::pair(&y.me, &x.me)?,
            author: y.me.clone(),
            slot: SLOT.into(),
            parent: id.as_str().unwrap().into(),
            kind: "answer".into(),
            text: "BD".into(),
        })?;
        let repair = x.signed(&json!(future), "correct", "final-BD")?;
        let import = json!({"action":"accept","packet":repair});
        let saved = y.call(import.clone())?;
        assert_eq!(y.call(import)?, saved);
        assert_eq!(y.view()?["jobs"][0]["status"], "pending");
        assert!(y.call(post("sum", "1 + 2")).is_err());
        x.deliver(&y, id)?;
        let answer = y.call(json!({"action":"reply","id":id,"answer":"BD"}))?;
        assert_eq!(answer["event"], future);
        let view = y.view()?;
        assert_eq!(view["events"], 3);
        assert_eq!(view["jobs"].as_array().unwrap().len(), 1);
        assert_eq!(view["jobs"][0]["status"], "corrected");
        assert_eq!(view["jobs"][0]["result"], "final-BD");
        Ok(())
    }

    #[test]
    fn mixed_profiles_and_wallet_packets_fail_without_rewriting() -> Result<()> {
        for command in [
            json!({"op":"trial","command":"payer"}),
            json!({"op":"post","kind":"language","text":"hello"}),
        ] {
            let (_temp, a, b) = pair()?;
            let other = storage::run(&a.root, &command)?;
            let id = &other["outbox"][0];
            let packet = storage::run(&a.root, &json!({"op":"wrap","id":id}))?;
            let original = a.bytes()?;
            let empty = b.bytes()?;
            assert!(a.view().is_err());
            assert!(a.packet(id).is_err());
            assert!(a.call(post("sum", "1 + 2")).is_err());
            assert!(
                b.call(json!({"action":"accept","packet":packet["packet"]}))
                    .is_err()
            );
            assert_eq!(a.bytes()?, original);
            assert_eq!(b.bytes()?, empty);
            // The same packet is still handled by the original LAN path.
            let accepted =
                storage::run(&b.root, &json!({"op":"accept","packet":packet["packet"]}))?;
            assert_eq!(accepted["rejected"], 0);
            assert!(b.view().is_err());
        }
        let (_temp, a, _b) = pair()?;
        {
            let (dir, _lock, mut state) = profile(&a.root, Mode::OpenExisting, None, Some(&a.me))?;
            state.trial_secret = Some("synthetic".into());
            atomic(&dir, "state", &encode(&state)?, true)?;
        }
        let saved = a.bytes()?;
        assert!(a.view().is_err());
        assert!(a.call(post("sum", "1 + 2")).is_err());
        assert_eq!(a.bytes()?, saved);
        Ok(())
    }

    #[test]
    fn concurrent_same_slot_creates_one_signed_event() -> Result<()> {
        let (_temp, a, _b) = pair()?;
        let barrier = std::sync::Barrier::new(2);
        let submit = || {
            barrier.wait();
            a.call(post("sum", "2 + 3"))
        };
        let attempts = std::thread::scope(|scope| {
            let one = scope.spawn(&submit);
            let two = submit();
            [one.join().unwrap(), two]
        });
        let replay = a.call(post("sum", "2 + 3"))?;
        assert_eq!(replay["replayed"], true);
        let mut first = 0;
        for result in attempts {
            let receipt = match result {
                Ok(receipt) => receipt,
                Err(error) if error.to_string() == "private profile busy" => continue,
                Err(error) => return Err(error),
            };
            assert_eq!(receipt["event"], replay["event"]);
            if receipt["replayed"] == false {
                first += 1;
            }
        }
        assert_eq!(first, 1);
        assert_eq!(a.view()?["events"], 1);
        Ok(())
    }
}
