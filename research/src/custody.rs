use super::*;

fn grade(sample: &Value) -> Result<Value> {
    fields(
        sample,
        &["watched", "events", "identity", "metadata", "content"],
    )?;
    let flag = |name: &str| {
        sample[name]
            .as_bool()
            .ok_or_else(|| anyhow::anyhow!("invalid observation flag"))
    };
    let watched = flag("watched")?;
    let events = flag("events")?;
    let identity = flag("identity")?;
    let metadata = flag("metadata")?;
    let content = flag("content")?;

    let state = if !content {
        "unavailable"
    } else if !watched {
        "gap"
    } else if !identity {
        "replaced"
    } else if events || !metadata {
        "changed"
    } else {
        "quiet"
    };
    Ok(json!({
        "state": state,
        "continuous": "unknown",
        "source": "unknown",
        "truth": "unknown"
    }))
}

fn grade_samples(samples: &Value) -> Result<Value> {
    fields(samples, &["file", "sql"])?;
    let arm = |name: &str| -> Result<Vec<Value>> {
        let Some(items) = samples[name].as_array() else {
            bail!("expected observation array")
        };
        ensure!(items.len() == 12, "invalid observation count");
        items.iter().map(grade).collect()
    };
    Ok(json!({"file": arm("file")?, "sql": arm("sql")?}))
}

fn check_ask(ask: &Value, role: usize, pair: &Value, pubs: &Keys, root: &str) -> Result<String> {
    let body = verify(ask, &pubs[role])?;
    fields(body, &["scope", "role", "pair", "root", "nonce"])?;
    ensure!(
        body["scope"] == "ask.v5"
            && number(&body["role"], 0, 1)? == role as u64
            && &body["pair"] == pair
            && body["root"] == root,
        "wrong challenge context"
    );
    hex_text(&body["nonce"], 64, 64)?;
    digest(ask)
}

fn with_identity(c: &Value, key: &PKey<Private>, role: usize, pair: &Value) -> Result<Value> {
    let pubs = keys(pair)?;
    ensure!(
        role < 2 && pair[role] == vault::public(key)?,
        "wrong local key"
    );
    let root = hex_text(&c["root"], 64, 64)?;
    match c["op"].as_str() {
        Some("v5_ask") => {
            fields(c, &["op", "root"])?;
            let mut nonce = [0u8; 32];
            openssl::rand::rand_bytes(&mut nonce)?;
            sign(
                key,
                json!({
                    "scope": "ask.v5",
                    "role": role,
                    "pair": pair,
                    "root": root,
                    "nonce": hex::encode(nonce)
                }),
            )
        }
        Some("v5_report") => {
            fields(c, &["op", "root", "ask", "samples"])?;
            let reference = check_ask(&c["ask"], 1 - role, pair, &pubs, root)?;
            grade_samples(&c["samples"])?;
            sign(
                key,
                json!({
                    "scope": "watch.v5",
                    "role": role,
                    "pair": pair,
                    "root": root,
                    "ask": reference,
                    "samples": c["samples"]
                }),
            )
        }
        Some("v5_verify") => {
            fields(c, &["op", "root", "ask", "report"])?;
            // The caller supplies its own pending challenge, never a peer-selected one.
            let reference = check_ask(&c["ask"], role, pair, &pubs, root)?;
            let body = verify(&c["report"], &pubs[1 - role])?;
            fields(body, &["scope", "role", "pair", "root", "ask", "samples"])?;
            ensure!(
                body["scope"] == "watch.v5"
                    && number(&body["role"], 0, 1)? == (1 - role) as u64
                    && &body["pair"] == pair
                    && body["root"] == root
                    && body["ask"] == reference,
                "wrong observation context"
            );
            grade_samples(&body["samples"])
        }
        _ => bail!("unknown custody operation"),
    }
}

pub(super) fn run(c: &Value) -> Result<Value> {
    match c["op"].as_str() {
        Some("v5_grade") => {
            fields(c, &["op", "sample"])?;
            grade(&c["sample"])
        }
        Some("v5_ask" | "v5_report" | "v5_verify") => {
            let (key, role, pair) = vault::ready()?;
            with_identity(c, &key, role, &pair)
        }
        _ => bail!("unknown custody operation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;

    struct Lab {
        k: [PKey<Private>; 2],
        pair: Value,
        root: String,
    }

    fn records() -> Value {
        Value::Array(
            (0..12)
                .map(|job| json!({"job": job, "fixture": "custody.v5"}))
                .collect(),
        )
    }

    fn sample(watched: bool, events: bool, identity: bool, metadata: bool, content: bool) -> Value {
        json!({
            "watched": watched,
            "events": events,
            "identity": identity,
            "metadata": metadata,
            "content": content
        })
    }

    fn quiet() -> Value {
        sample(true, false, true, true, true)
    }

    fn repeated(item: &Value) -> Value {
        let items = Value::Array(vec![item.clone(); 12]);
        json!({"file": items, "sql": items})
    }

    fn expected(state: &str) -> Value {
        json!({
            "state": state,
            "continuous": "unknown",
            "source": "unknown",
            "truth": "unknown"
        })
    }

    impl Lab {
        fn new() -> Result<Self> {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
            let make = || PKey::from_ec_key(EcKey::generate(&group)?);
            let k = [make()?, make()?];
            let pair = json!([vault::public(&k[0])?, vault::public(&k[1])?]);
            Ok(Self {
                k,
                pair,
                root: digest(&records())?,
            })
        }

        fn call(&self, role: usize, c: Value) -> Result<Value> {
            let decoded = decode(&canonical(&c)?)?;
            with_identity(&decoded, &self.k[role], role, &self.pair)
        }

        fn ask(&self, role: usize) -> Result<Value> {
            self.call(role, json!({"op": "v5_ask", "root": self.root}))
        }

        fn report(&self, role: usize, ask: &Value, samples: &Value) -> Result<Value> {
            self.call(
                role,
                json!({
                    "op": "v5_report",
                    "root": self.root,
                    "ask": ask,
                    "samples": samples
                }),
            )
        }

        fn check(&self, role: usize, ask: &Value, report: &Value) -> Result<Value> {
            self.call(
                role,
                json!({
                    "op": "v5_verify",
                    "root": self.root,
                    "ask": ask,
                    "report": report
                }),
            )
        }
    }

    struct Stores {
        file: Option<Value>,
        sql: Option<Value>,
    }

    impl Stores {
        fn present() -> Self {
            Self {
                file: Some(records()),
                sql: Some(records()),
            }
        }

        fn absent() -> Self {
            Self {
                file: None,
                sql: None,
            }
        }

        fn observe(&self, root: &str) -> Result<Value> {
            let arm = |store: &Option<Value>| -> Result<Value> {
                let matches = match store {
                    Some(data) => digest(data)? == root,
                    None => false,
                };
                let item = sample(true, false, matches, matches, matches);
                Ok(Value::Array(vec![item; 12]))
            };
            Ok(json!({"file": arm(&self.file)?, "sql": arm(&self.sql)?}))
        }
    }

    #[test]
    fn grade_counterexamples_and_precedence() -> Result<()> {
        let cases = [
            (quiet(), "quiet"),
            // Matching bytes after a missed interval cannot establish continuity.
            (sample(false, false, true, true, true), "gap"),
            (sample(false, true, false, false, true), "gap"),
            // Another file can have exactly the expected bytes.
            (sample(true, false, false, true, true), "replaced"),
            (sample(true, true, false, false, true), "replaced"),
            // A restored in-place write can leave only an event or metadata change.
            (sample(true, true, true, true, true), "changed"),
            (sample(true, false, true, false, true), "changed"),
            (sample(true, true, true, false, true), "changed"),
            (sample(true, false, true, true, false), "unavailable"),
            (sample(false, true, false, false, false), "unavailable"),
        ];
        for (observation, state) in cases {
            let c = json!({"op": "v5_grade", "sample": observation});
            assert_eq!(run(&c)?, expected(state));
        }
        Ok(())
    }

    #[test]
    fn grade_rejects_malformed_flags_even_when_content_is_missing() {
        for name in ["watched", "events", "identity", "metadata", "content"] {
            let mut s = sample(false, false, false, false, false);
            for bad in [json!(0), json!(1), json!("false"), Value::Null, json!([])] {
                s[name] = bad;
                assert!(run(&json!({"op": "v5_grade", "sample": s})).is_err());
            }
            s.as_object_mut().unwrap().remove(name);
            assert!(grade(&s).is_err());
        }
        let mut s = quiet();
        s["extra"] = json!(true);
        assert!(grade(&s).is_err());
        assert!(run(&json!({"op": "v5_grade", "sample": quiet(), "extra": 0})).is_err());
    }

    #[test]
    fn both_directions_preserve_backend_and_job_order() -> Result<()> {
        let l = Lab::new()?;
        let mut samples = repeated(&quiet());
        samples["file"][0]["identity"] = json!(false);
        samples["file"][11]["events"] = json!(true);
        samples["sql"][3]["watched"] = json!(false);
        samples["sql"][8]["content"] = json!(false);
        let mut grades = repeated(&expected("quiet"));
        grades["file"][0] = expected("replaced");
        grades["file"][11] = expected("changed");
        grades["sql"][3] = expected("gap");
        grades["sql"][8] = expected("unavailable");

        for role in 0..2 {
            let ask = l.ask(role)?;
            hex_text(&ask["body"]["nonce"], 64, 64)?;
            let report = l.report(1 - role, &ask, &samples)?;
            assert_eq!(report["body"]["ask"], digest(&ask)?);
            assert_eq!(report["body"]["samples"], samples);
            assert_eq!(l.check(role, &ask, &report)?, grades);
        }
        Ok(())
    }

    #[test]
    fn total_collusion_has_one_signed_transcript_for_opposite_storage_facts() -> Result<()> {
        let l = Lab::new()?;
        let ask = l.ask(0)?;
        let absent = Stores::absent();
        let fabricated = repeated(&quiet());
        let actual = absent.observe(&l.root)?;
        assert_ne!(actual, fabricated);
        assert_eq!(grade_samples(&actual)?, repeated(&expected("unavailable")));

        // All reporters can supply these claims without either store existing.
        let report = l.report(1, &ask, &fabricated)?;
        let wire = canonical(&json!({"ask": ask, "report": report}))?;

        // The identical signed bytes are also consistent with honest observation
        // of both intact stores. ECDSA is randomized, so do not sign twice.
        let present = Stores::present();
        let honest = present.observe(&l.root)?;
        assert_eq!(honest, fabricated);
        let mut outcomes = Vec::new();
        for (stores, colluding) in [(&present, false), (&absent, true)] {
            let observation = stores.observe(&l.root)?;
            let claims = if colluding {
                fabricated.clone()
            } else {
                observation.clone()
            };
            let received = decode(&wire)?;
            assert_eq!(received["report"]["body"]["samples"], claims);
            assert_eq!(claims != observation, colluding);
            assert_eq!(received["ask"], ask);
            let grades = l.check(0, &ask, &received["report"])?;
            assert_eq!(grades, repeated(&expected("quiet")));
            outcomes.push((canonical(&received)?, grades));
        }
        assert_eq!(outcomes[0], outcomes[1]);
        Ok(())
    }

    #[test]
    fn fresh_nonce_rejects_old_report_but_cannot_date_the_sample() -> Result<()> {
        let l = Lab::new()?;
        let mut stores = Stores::present();
        let first = l.ask(0)?;
        let stale = stores.observe(&l.root)?;
        let old_report = l.report(1, &first, &stale)?;
        assert_eq!(
            l.check(0, &first, &old_report)?,
            repeated(&expected("quiet"))
        );

        stores.file = None;
        stores.sql = None;
        let fresh = l.ask(0)?;
        assert_ne!(first["body"]["nonce"], fresh["body"]["nonce"]);
        assert!(l.check(0, &fresh, &old_report).is_err());

        let current = stores.observe(&l.root)?;
        let honest_report = l.report(1, &fresh, &current)?;
        assert_eq!(
            l.check(0, &fresh, &honest_report)?,
            repeated(&expected("unavailable"))
        );

        let rebound = l.report(1, &fresh, &stale)?;
        assert_ne!(old_report["body"]["ask"], rebound["body"]["ask"]);
        assert_eq!(rebound["body"]["samples"], old_report["body"]["samples"]);
        assert_eq!(l.check(0, &fresh, &rebound)?, repeated(&expected("quiet")));
        assert!(l.check(0, &first, &rebound).is_err());

        // A complete old transcript remains valid if the caller reuses its old ask.
        assert_eq!(
            l.check(0, &first, &old_report)?,
            repeated(&expected("quiet"))
        );
        Ok(())
    }

    #[test]
    fn honest_original_watch_cannot_identify_application_read_source() -> Result<()> {
        let l = Lab::new()?;
        let stores = Stores::present();
        let alternate = records();
        let original = stores.file.as_ref().unwrap();
        assert!(!std::ptr::eq(original, &alternate));
        assert_eq!(canonical(original)?, canonical(&alternate)?);

        let ask = l.ask(1)?;
        let observations = stores.observe(&l.root)?;
        let application_bytes = canonical(&alternate)?;
        assert_eq!(application_bytes, canonical(original)?);
        assert_eq!(stores.observe(&l.root)?, observations);
        let report = l.report(0, &ask, &observations)?;
        let grades = l.check(1, &ask, &report)?;
        assert_eq!(grades, repeated(&expected("quiet")));
        assert_eq!(grades["file"][0]["source"], "unknown");
        Ok(())
    }

    #[test]
    fn wrong_role_signer_pair_and_local_identity_are_rejected() -> Result<()> {
        let l = Lab::new()?;
        let other = Lab::new()?;
        let samples = repeated(&quiet());
        for role in 0..2 {
            let peer = 1 - role;
            let ask = l.ask(role)?;
            let report = l.report(peer, &ask, &samples)?;
            assert!(l.report(role, &ask, &samples).is_err());
            assert!(l.check(peer, &ask, &report).is_err());
            assert!(other.report(peer, &ask, &samples).is_err());
            assert!(other.check(role, &ask, &report).is_err());

            let wrong_ask = sign(&l.k[peer], ask["body"].clone())?;
            assert!(l.report(peer, &wrong_ask, &samples).is_err());
            let wrong_report = sign(&l.k[role], report["body"].clone())?;
            assert!(l.check(role, &ask, &wrong_report).is_err());

            let mut body = ask["body"].clone();
            body["role"] = json!(peer);
            let wrong_ask = sign(&l.k[role], body)?;
            assert!(l.report(peer, &wrong_ask, &samples).is_err());

            let mut body = report["body"].clone();
            body["role"] = json!(role);
            let wrong_report = sign(&l.k[peer], body)?;
            assert!(l.check(role, &ask, &wrong_report).is_err());

            let mut body = ask["body"].clone();
            body["pair"] = other.pair.clone();
            let wrong_ask = sign(&l.k[role], body)?;
            assert!(l.report(peer, &wrong_ask, &samples).is_err());

            let mut body = report["body"].clone();
            body["pair"] = other.pair.clone();
            let wrong_report = sign(&l.k[peer], body)?;
            assert!(l.check(role, &ask, &wrong_report).is_err());

            let c = json!({"op": "v5_ask", "root": l.root});
            assert!(with_identity(&c, &other.k[role], role, &l.pair).is_err());
            assert!(with_identity(&c, &l.k[role], peer, &l.pair).is_err());
            assert!(with_identity(&c, &l.k[role], 2, &l.pair).is_err());
        }
        Ok(())
    }

    #[test]
    fn independent_root_and_complete_signed_challenge_are_bound() -> Result<()> {
        let l = Lab::new()?;
        let ask = l.ask(0)?;
        let samples = repeated(&quiet());
        let report = l.report(1, &ask, &samples)?;
        let other_root = digest(&json!([]))?;
        assert_ne!(other_root, l.root);
        assert!(
            l.call(
                1,
                json!({
                    "op": "v5_report",
                    "root": other_root,
                    "ask": ask,
                    "samples": samples
                })
            )
            .is_err()
        );
        assert!(
            l.call(
                0,
                json!({
                    "op": "v5_verify",
                    "root": other_root,
                    "ask": ask,
                    "report": report
                })
            )
            .is_err()
        );

        let mut body = report["body"].clone();
        body["root"] = json!(other_root);
        let wrong = sign(&l.k[1], body)?;
        assert!(l.check(0, &ask, &wrong).is_err());

        let mut body = report["body"].clone();
        body["ask"] = json!(digest(&ask["body"])?);
        let body_only = sign(&l.k[1], body)?;
        assert!(l.check(0, &ask, &body_only).is_err());

        let resigned = sign(&l.k[0], ask["body"].clone())?;
        assert_eq!(resigned["body"], ask["body"]);
        assert_ne!(resigned["sig"], ask["sig"]);
        assert!(l.check(0, &resigned, &report).is_err());

        let mut tampered = report.clone();
        tampered["body"]["samples"]["file"][0]["events"] = json!(true);
        assert!(l.check(0, &ask, &tampered).is_err());

        let mut tampered = ask.clone();
        tampered["body"]["nonce"] = json!(other_root);
        assert!(l.report(1, &tampered, &samples).is_err());
        assert!(l.check(0, &tampered, &report).is_err());
        Ok(())
    }

    #[test]
    fn malformed_signed_contexts_and_unknown_fields_are_rejected() -> Result<()> {
        let l = Lab::new()?;
        let ask = l.ask(0)?;
        let samples = repeated(&quiet());
        let report = l.report(1, &ask, &samples)?;

        for bad in [
            json!("ab".repeat(31)),
            json!("ab".repeat(33)),
            json!("AB".repeat(32)),
            json!("gg".repeat(32)),
            json!(0),
            Value::Null,
        ] {
            assert!(l.call(0, json!({"op": "v5_ask", "root": bad})).is_err());
            let mut body = ask["body"].clone();
            body["nonce"] = bad;
            let malformed = sign(&l.k[0], body)?;
            assert!(l.report(1, &malformed, &samples).is_err());
        }

        for (name, value) in [
            ("scope", json!("ask.v4")),
            ("role", json!(0.0)),
            ("extra", json!(true)),
        ] {
            let mut body = ask["body"].clone();
            body[name] = value;
            let malformed = sign(&l.k[0], body)?;
            assert!(l.report(1, &malformed, &samples).is_err());
        }
        for (name, value) in [
            ("scope", json!("watch.v4")),
            ("role", json!(1.0)),
            ("extra", json!(true)),
        ] {
            let mut body = report["body"].clone();
            body[name] = value;
            let malformed = sign(&l.k[1], body)?;
            assert!(l.check(0, &ask, &malformed).is_err());
        }

        let mut extra_ask = ask.clone();
        extra_ask["extra"] = json!(false);
        assert!(l.report(1, &extra_ask, &samples).is_err());
        let mut extra_report = report.clone();
        extra_report["extra"] = json!(false);
        assert!(l.check(0, &ask, &extra_report).is_err());

        for (role, c) in [
            (0, json!({"op": "v5_ask", "root": l.root, "nonce": "00"})),
            (
                1,
                json!({
                    "op": "v5_report", "root": l.root, "ask": ask,
                    "samples": samples, "extra": null
                }),
            ),
            (
                0,
                json!({
                    "op": "v5_verify", "root": l.root, "ask": ask,
                    "report": report, "extra": null
                }),
            ),
        ] {
            assert!(l.call(role, c).is_err());
        }
        Ok(())
    }

    #[test]
    fn malformed_samples_rejected_before_signing_and_after_valid_signature() -> Result<()> {
        let l = Lab::new()?;
        let ask = l.ask(0)?;
        let samples = repeated(&quiet());
        let report = l.report(1, &ask, &samples)?;
        let mut invalid = Vec::new();

        for arm in ["file", "sql"] {
            for n in [0usize, 11, 13] {
                let mut bad = samples.clone();
                bad[arm] = Value::Array(vec![quiet(); n]);
                invalid.push(bad);
            }

            let mut bad = samples.clone();
            bad[arm] = json!({});
            invalid.push(bad);

            let mut bad = samples.clone();
            bad.as_object_mut().unwrap().remove(arm);
            invalid.push(bad);

            let mut bad = samples.clone();
            bad[arm][11]["watched"] = json!(1);
            invalid.push(bad);

            let mut bad = samples.clone();
            bad[arm][11]["extra"] = json!(false);
            invalid.push(bad);

            let mut bad = samples.clone();
            bad[arm][0] = Value::Null;
            invalid.push(bad);
        }
        let mut bad = samples.clone();
        bad["split"] = samples["sql"].clone();
        invalid.push(bad);

        for bad in invalid {
            assert!(l.report(1, &ask, &bad).is_err());
            let mut body = report["body"].clone();
            body["samples"] = bad;
            let signed = sign(&l.k[1], body)?;
            assert!(l.check(0, &ask, &signed).is_err());
        }
        Ok(())
    }
}
