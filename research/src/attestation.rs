use super::*;

const JOBS: usize = 12;

struct Context {
    pubs: Keys,
    texts: route7::Texts,
    reference: String,
}

impl Context {
    fn new(pair: &Value, plan: &Value) -> Result<Self> {
        let pubs = keys(pair)?;
        let texts = route7::texts()?;
        let reference = route7::validate_plan(plan, pair, &pubs, &texts)?;
        Ok(Self {
            pubs,
            texts,
            reference,
        })
    }

    fn checked_job(&self, record: &Value) -> Result<usize> {
        let job = number(&record["body"]["job"], 0, (JOBS - 1) as u64)? as usize;
        route7::validate_result(record, job, &self.reference, &self.pubs, &self.texts)?;
        Ok(job)
    }

    fn disposition(&self, record: &Value) -> Result<(usize, Value)> {
        // validate_result reconstructs the assessment from the embedded task
        // and the claimed raw label before either signing or accepting it.
        let job = self.checked_job(record)?;
        let label = &record["body"]["label"];
        let state = if label.is_null() { "hold" } else { "accept" };
        let body = json!({
            "scope": "receipt.v7",
            "job": job,
            "plan": self.reference,
            "role": job / 6,
            "prev": digest(&record["body"])?,
            "state": state,
            "label": label
        });
        Ok((job, body))
    }

    fn history(&self, chains: &Value) -> Result<Value> {
        let Some(chains) = chains.as_array() else {
            bail!("expected chains array")
        };
        ensure!(chains.len() <= JOBS, "too many chains");

        let mut previous: Option<usize> = None;
        let mut heads = Vec::with_capacity(chains.len());
        for chain in chains {
            let Some(events) = chain.as_array() else {
                bail!("expected event array")
            };
            ensure!(events.len() == 2, "invalid chain length");

            let (job, expected) = self.disposition(&events[0])?;
            ensure!(
                previous.is_none_or(|prior| prior < job),
                "duplicate or unordered job"
            );

            let receipt = verify(&events[1], &self.pubs[job / 6])?;
            ensure!(
                receipt == &expected,
                "invalid receipt context or disposition"
            );

            // Both links and heads commit to bodies, independent of randomized
            // ECDSA signatures. The caller retains the heads independently.
            heads.push(digest(receipt)?);
            previous = Some(job);
        }
        Ok(json!({"heads": heads}))
    }

    fn views(&self, left: &Value, right: &Value) -> Result<Value> {
        let left_job = self.checked_job(left)?;
        let right_job = self.checked_job(right)?;
        ensure!(left_job == right_job, "different jobs");

        // A conflict requires two independently authenticated, valid bodies
        // for the same solver, job and plan.
        Ok(json!({"conflict": left["body"] != right["body"]}))
    }
}

fn attest(
    record: &Value,
    key: &PKey<Private>,
    role: usize,
    pair: &Value,
    plan: &Value,
) -> Result<Value> {
    let context = Context::new(pair, plan)?;
    ensure!(
        role < 2 && pair[role] == vault::public(key)?,
        "wrong local key"
    );
    let (job, body) = context.disposition(record)?;
    ensure!(role == job / 6, "wrong requester");
    sign(key, body)
}

pub(super) fn run(c: &Value) -> Result<Value> {
    match c["op"].as_str() {
        Some("v7_attest") => {
            fields(c, &["op", "record"])?;
            let (key, role, pair) = route7::ready7()?;
            let plan = route7::read_roster()?;
            attest(&c["record"], &key, role, &pair, &plan)
        }
        Some("v7_history") => {
            fields(c, &["op", "pair", "plan", "chains"])?;
            Context::new(&c["pair"], &c["plan"])?.history(&c["chains"])
        }
        Some("v7_views") => {
            fields(c, &["op", "pair", "plan", "left", "right"])?;
            Context::new(&c["pair"], &c["plan"])?.views(&c["left"], &c["right"])
        }
        _ => bail!("unknown operation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;

    // Independent fixture expectations for the twelve embedded texts.
    // English and French have known fixture languages but no rule approval.
    const LANGUAGES: [&str; JOBS] = [
        "ko", "en", "ja", "fr", "ko", "en", "ja", "fr", "ko", "en", "ja", "fr",
    ];

    struct Lab {
        private: [PKey<Private>; 2],
        public: Keys,
        pair: Value,
        plan: Value,
        reference: String,
    }

    impl Lab {
        fn new() -> Result<Self> {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
            let make = || PKey::from_ec_key(EcKey::generate(&group)?);
            let private = [make()?, make()?];
            let pair = json!([vault::public(&private[0])?, vault::public(&private[1])?]);
            let public = keys(&pair)?;

            // Construct offers independently of the production offer builder.
            let texts: [String; JOBS] = serde_json::from_str(include_str!("../texts.json"))?;
            let tasks = texts
                .each_ref()
                .map(|text| hex::encode(sha256(text.as_bytes())));
            let rule = hex::encode(sha256(include_bytes!("correct.rs")));
            let mut offers = Vec::with_capacity(2);
            for role in 0..2 {
                let body = json!({
                    "scope": "offer.v7",
                    "role": role,
                    "pair": pair,
                    "tasks": tasks,
                    "rule": rule
                });
                let packet = sign(&private[role], body.clone())?;
                assert_eq!(verify(&packet, &public[role])?, &body);
                offers.push(packet);
            }

            let plan = Value::Array(offers);
            let reference = digest(&plan)?;
            Ok(Self {
                private,
                public,
                pair,
                plan,
                reference,
            })
        }

        // The adversary owns the indicated test key. Verify each deliberately
        // signed statement cryptographically before testing its semantics.
        fn signed(&self, role: usize, body: Value) -> Result<Value> {
            let packet = sign(&self.private[role], body.clone())?;
            assert_eq!(verify(&packet, &self.public[role])?, &body);
            Ok(packet)
        }

        fn record_body(&self, job: usize, raw: &str) -> Value {
            let language = LANGUAGES[job];
            let (decision, label) = match language {
                "ko" | "ja" => {
                    let decision = if raw == language {
                        "confirmed"
                    } else {
                        "corrected"
                    };
                    (decision, json!(language))
                }
                "en" | "fr" => ("review", Value::Null),
                _ => unreachable!(),
            };
            json!({
                "scope": "route.v7",
                "role": 1 - job / 6,
                "plan": self.reference,
                "job": job,
                "raw": raw,
                "decision": decision,
                "label": label
            })
        }

        fn record(&self, job: usize, raw: &str) -> Result<Value> {
            self.signed(1 - job / 6, self.record_body(job, raw))
        }

        // Deliberately bypass the trusted requester path. This fixture can
        // endorse an invalid result with a real requester signature.
        fn receipt_body(&self, job: usize, record: &Value) -> Result<Value> {
            let label = &record["body"]["label"];
            let state = if label.is_null() { "hold" } else { "accept" };
            Ok(json!({
                "scope": "receipt.v7",
                "job": job,
                "plan": self.reference,
                "role": job / 6,
                "prev": digest(&record["body"])?,
                "state": state,
                "label": label
            }))
        }

        fn endorse(&self, job: usize, record: &Value) -> Result<Value> {
            self.signed(job / 6, self.receipt_body(job, record)?)
        }

        fn chain(&self, job: usize, raw: &str) -> Result<Value> {
            let record = self.record(job, raw)?;
            let receipt = self.endorse(job, &record)?;
            Ok(json!([record, receipt]))
        }

        fn trusted_receipt(&self, job: usize, record: &Value) -> Result<Value> {
            let requester = job / 6;
            attest(
                record,
                &self.private[requester],
                requester,
                &self.pair,
                &self.plan,
            )
        }

        fn history(&self, chains: Value) -> Result<Value> {
            let command = json!({
                "op": "v7_history",
                "pair": self.pair,
                "plan": self.plan,
                "chains": chains
            });
            super::run(&decode(&canonical(&command)?)?)
        }

        fn views(&self, left: &Value, right: &Value) -> Result<Value> {
            let command = json!({
                "op": "v7_views",
                "pair": self.pair,
                "plan": self.plan,
                "left": left,
                "right": right
            });
            super::run(&decode(&canonical(&command)?)?)
        }

        fn check(&self, records: Value) -> Result<Value> {
            let command = json!({
                "op": "v7_check",
                "pair": self.pair,
                "plan": self.plan,
                "records": records
            });
            route7::run(&decode(&canonical(&command)?)?)
        }
    }

    #[test]
    fn all_fixed_jobs_have_authenticated_dispositions_and_ordered_heads() -> Result<()> {
        let lab = Lab::new()?;
        let mut chains = Vec::new();
        let mut records = Vec::new();
        let mut heads = Vec::new();
        let mut accepted = 0;
        let mut held = 0;
        let mut corrected = 0;

        for (job, language) in LANGUAGES.iter().copied().enumerate() {
            let record = lab.record(job, language)?;
            let receipt = lab.trusted_receipt(job, &record)?;
            let expected = lab.receipt_body(job, &record)?;
            assert_eq!(verify(&receipt, &lab.public[job / 6])?, &expected);
            assert_eq!(receipt["body"]["prev"], digest(&record["body"])?);
            assert_eq!(receipt["body"]["role"], json!(job / 6));

            match language {
                "ko" | "ja" => {
                    assert_eq!(record["body"]["decision"], "confirmed");
                    assert_eq!(receipt["body"]["state"], "accept");
                    assert_eq!(receipt["body"]["label"], language);
                    accepted += 1;

                    let alternate = lab.record(job, "fr")?;
                    assert_eq!(alternate["body"]["decision"], "corrected");
                    let approval = lab.trusted_receipt(job, &alternate)?;
                    assert_eq!(approval["body"]["state"], "accept");
                    assert_eq!(approval["body"]["label"], language);
                    assert_eq!(
                        lab.history(json!([[alternate, approval]]))?,
                        json!({"heads": [digest(&approval["body"])?]})
                    );
                    corrected += 1;
                }
                "en" | "fr" => {
                    assert_eq!(record["body"]["decision"], "review");
                    assert_eq!(receipt["body"]["state"], "hold");
                    assert!(receipt["body"]["label"].is_null());
                    held += 1;
                }
                _ => unreachable!(),
            }

            heads.push(digest(&receipt["body"])?);
            records.push(record.clone());
            chains.push(json!([record, receipt]));
        }

        assert_eq!(lab.check(json!(records))?, json!({"missing": []}));
        assert_eq!(lab.history(json!(chains))?, json!({"heads": heads}));
        assert_eq!(lab.history(json!([]))?, json!({"heads": []}));
        assert_eq!(
            lab.history(json!([chains[0], chains[5], chains[11]]))?,
            json!({"heads": [heads[0], heads[5], heads[11]]})
        );
        assert_eq!((accepted, held, corrected), (6, 6, 6));
        assert_eq!(heads.iter().collect::<BTreeSet<_>>().len(), JOBS);

        println!(
            "v7 fixed_jobs={} signed_events={} accepted={} held={} corrected_verified={}",
            chains.len(),
            chains.len() * 2,
            accepted,
            held,
            corrected
        );
        Ok(())
    }

    #[test]
    fn valid_signatures_cannot_override_recomputed_outcomes_even_in_collusion() -> Result<()> {
        let lab = Lab::new()?;
        let mut solver_rejected = 0;
        let mut trusted_refused = 0;
        let mut collusion_rejected = 0;
        let mut false_accept_rejected = 0;
        let mut receipt_only_rejected = 0;
        let mut decision_only_rejected = 0;

        for (job, language) in LANGUAGES.iter().copied().enumerate() {
            let solver = 1 - job / 6;
            let requester = job / 6;
            let wrong = if language == "ko" { "ja" } else { "ko" };
            let honest = lab.record(job, wrong)?;

            // The malicious solver claims that its raw guess was confirmed.
            // On held tasks this attempts to promote an unverified guess.
            let mut body = honest["body"].clone();
            body["decision"] = json!("confirmed");
            body["label"] = json!(wrong);
            let forged = lab.signed(solver, body)?;
            assert_ne!(forged["body"], honest["body"]);

            assert!(lab.check(json!([forged])).is_err());
            assert!(lab.views(&honest, &forged).is_err());
            assert!(lab.views(&forged, &honest).is_err());
            assert!(lab.views(&forged, &forged).is_err());
            solver_rejected += 1;

            assert!(lab.trusted_receipt(job, &forged).is_err());
            trusted_refused += 1;

            // Both signatures are genuine, the link is exact, and the two
            // parties agree. The independent task rule must still reject it.
            let colluding = lab.endorse(job, &forged)?;
            assert_eq!(colluding["body"]["prev"], digest(&forged["body"])?);
            assert_eq!(colluding["body"]["state"], "accept");
            assert_eq!(colluding["body"]["label"], wrong);
            assert!(lab.history(json!([[forged, colluding]])).is_err());
            collusion_rejected += 1;
            if matches!(language, "en" | "fr") {
                false_accept_rejected += 1;
            }

            // A dishonest requester alone cannot substitute its own outcome.
            let mut disposition = lab.receipt_body(job, &honest)?;
            disposition["label"] = json!(wrong);
            disposition["state"] = json!("accept");
            let false_receipt = lab.signed(requester, disposition)?;
            assert!(lab.history(json!([[honest, false_receipt]])).is_err());
            receipt_only_rejected += 1;

            // The final label alone is insufficient. The decision must also
            // match the rule applied to this particular raw claim.
            let mut decision = honest["body"].clone();
            decision["decision"] = json!("confirmed");
            let bad_decision = lab.signed(solver, decision)?;
            let endorsement = lab.endorse(job, &bad_decision)?;
            assert!(lab.check(json!([bad_decision])).is_err());
            assert!(lab.trusted_receipt(job, &bad_decision).is_err());
            assert!(lab.history(json!([[bad_decision, endorsement]])).is_err());
            decision_only_rejected += 1;
        }

        assert_eq!(solver_rejected, JOBS);
        assert_eq!(trusted_refused, JOBS);
        assert_eq!(collusion_rejected, JOBS);
        assert_eq!(false_accept_rejected, 6);
        assert_eq!(receipt_only_rejected, JOBS);
        assert_eq!(decision_only_rejected, JOBS);
        println!(
            "v7 wrong_outcome solver_rejected={} trusted_refused={} \
             colluding_pairs_rejected={} held_promotions_rejected={} \
             requester_substitutions_rejected={} decision_only_rejected={}",
            solver_rejected,
            trusted_refused,
            collusion_rejected,
            false_accept_rejected,
            receipt_only_rejected,
            decision_only_rejected
        );
        Ok(())
    }

    #[test]
    fn unseen_forks_pass_alone_and_conflict_when_compared() -> Result<()> {
        let lab = Lab::new()?;
        let mut isolated_valid = 0;
        let mut conflicts = 0;
        let mut distinct_heads = 0;
        let mut crossed_links_rejected = 0;
        let mut held_conflicts = 0;

        for (job, language) in LANGUAGES.iter().copied().enumerate() {
            // These variants preserve both the decision and final label.
            // Only the claimed raw value and its dependent link differ.
            let (raw_a, raw_b) = match language {
                "ko" | "ja" => ("en", "fr"),
                "en" | "fr" => ("ko", "ja"),
                _ => unreachable!(),
            };
            let left = lab.chain(job, raw_a)?;
            let right = lab.chain(job, raw_b)?;
            assert_ne!(left[0]["body"]["raw"], right[0]["body"]["raw"]);
            assert_eq!(left[0]["body"]["decision"], right[0]["body"]["decision"]);
            assert_eq!(left[0]["body"]["label"], right[0]["body"]["label"]);
            assert_eq!(left[1]["body"]["state"], right[1]["body"]["state"]);
            assert_eq!(left[1]["body"]["label"], right[1]["body"]["label"]);

            for chain in [&left, &right] {
                assert!(lab.check(json!([chain[0]])).is_ok());
                assert_eq!(
                    lab.history(json!([chain]))?,
                    json!({"heads": [digest(&chain[1]["body"])?]})
                );
                assert_eq!(lab.views(&chain[0], &chain[0])?, json!({"conflict": false}));
                isolated_valid += 1;
            }

            assert_eq!(lab.views(&left[0], &right[0])?, json!({"conflict": true}));
            assert_eq!(lab.views(&right[0], &left[0])?, json!({"conflict": true}));
            conflicts += 1;
            if left[1]["body"]["state"] == "hold" {
                held_conflicts += 1;
            }

            let head_a = lab.history(json!([left]))?;
            let head_b = lab.history(json!([right]))?;
            assert_ne!(head_a["heads"][0], head_b["heads"][0]);
            distinct_heads += 1;

            assert!(lab.history(json!([[left[0], right[1]]])).is_err());
            assert!(lab.history(json!([[right[0], left[1]]])).is_err());
            assert!(lab.history(json!([left, right])).is_err());
            crossed_links_rejected += 2;
        }

        assert_eq!(isolated_valid, 2 * JOBS);
        assert_eq!(conflicts, JOBS);
        assert_eq!(distinct_heads, JOBS);
        assert_eq!(crossed_links_rejected, 2 * JOBS);
        assert_eq!(held_conflicts, 6);
        println!(
            "v7 forks isolated_valid={} compared_conflicts={} distinct_heads={} \
             crossed_links_rejected={} held_conflicts={}",
            isolated_valid, conflicts, distinct_heads, crossed_links_rejected, held_conflicts
        );
        Ok(())
    }

    #[test]
    fn randomized_resigning_preserves_links_and_semantic_heads() -> Result<()> {
        let lab = Lab::new()?;
        let mut same_body = 0;
        let mut interchangeable = 0;
        let mut unchanged_heads = 0;

        for (job, language) in LANGUAGES.iter().copied().enumerate() {
            let first = lab.record(job, language)?;
            let second = lab.signed(1 - job / 6, first["body"].clone())?;
            assert_eq!(first["body"], second["body"]);
            assert_ne!(first["sig"], second["sig"]);
            assert_eq!(lab.views(&first, &second)?, json!({"conflict": false}));
            same_body += 1;

            let receipt_a = lab.trusted_receipt(job, &first)?;
            let receipt_b = lab.trusted_receipt(job, &second)?;
            assert_eq!(receipt_a["body"], receipt_b["body"]);
            assert_ne!(receipt_a["sig"], receipt_b["sig"]);
            assert_eq!(receipt_a["body"]["prev"], digest(&second["body"])?);

            let expected = json!({"heads": [digest(&receipt_a["body"])?]});
            for record in [&first, &second] {
                for receipt in [&receipt_a, &receipt_b] {
                    assert_eq!(lab.history(json!([[record, receipt]]))?, expected);
                    interchangeable += 1;
                }
            }
            unchanged_heads += 1;

            // Semantic identity does not permit duplicate jobs in a history.
            assert!(
                lab.history(json!([[first, receipt_a], [second, receipt_b]]))
                    .is_err()
            );
        }

        assert_eq!(same_body, JOBS);
        assert_eq!(interchangeable, 4 * JOBS);
        assert_eq!(unchanged_heads, JOBS);
        println!(
            "v7 resign same_body_nonconflicts={} interchangeable_chains={} \
             unchanged_heads={}",
            same_body, interchangeable, unchanged_heads
        );
        Ok(())
    }

    #[test]
    fn consistent_false_raw_claims_are_unobservable_even_when_held() -> Result<()> {
        let lab = Lab::new()?;
        let mut chains = Vec::new();
        let mut records = Vec::new();
        let mut expected_heads = Vec::new();
        let mut false_raw_accepted = 0;
        let mut held = 0;
        let mut corrected = 0;
        let mut by_requester = [0usize; 2];

        for (job, language) in LANGUAGES.iter().copied().enumerate() {
            // A scripted observation exists only in this test. Neither signer
            // invokes a worker. Both knowingly endorse a different raw claim.
            let observed_raw = language;
            let fabricated_raw = match language {
                "ko" => "ja",
                "ja" => "ko",
                "en" => "fr",
                "fr" => "en",
                _ => unreachable!(),
            };
            assert_ne!(observed_raw, fabricated_raw);

            let record = lab.record(job, fabricated_raw)?;
            let receipt = lab.endorse(job, &record)?;
            let trusted = lab.trusted_receipt(job, &record)?;

            // The requester can independently reproduce the rule outcome,
            // but has no independent observation of the model invocation.
            assert_eq!(trusted["body"], receipt["body"]);
            assert_eq!(record["body"]["raw"], fabricated_raw);
            assert_eq!(receipt["body"]["prev"], digest(&record["body"])?);
            assert_eq!(lab.views(&record, &record)?, json!({"conflict": false}));
            assert_eq!(
                lab.history(json!([[record, receipt]]))?,
                json!({"heads": [digest(&receipt["body"])?]})
            );

            match language {
                "ko" | "ja" => {
                    assert_eq!(record["body"]["decision"], "corrected");
                    assert_eq!(receipt["body"]["state"], "accept");
                    assert_eq!(receipt["body"]["label"], language);
                    corrected += 1;
                }
                "en" | "fr" => {
                    assert_eq!(record["body"]["decision"], "review");
                    assert_eq!(receipt["body"]["state"], "hold");
                    assert!(receipt["body"]["label"].is_null());
                    held += 1;
                }
                _ => unreachable!(),
            }

            false_raw_accepted += 1;
            by_requester[job / 6] += 1;
            expected_heads.push(digest(&receipt["body"])?);
            records.push(record.clone());
            chains.push(json!([record, receipt]));
        }

        assert_eq!(lab.check(json!(records))?, json!({"missing": []}));
        assert_eq!(
            lab.history(json!(chains))?,
            json!({"heads": expected_heads})
        );
        assert_eq!(false_raw_accepted, JOBS);
        assert_eq!((held, corrected), (6, 6));
        assert_eq!(by_requester, [6, 6]);
        println!(
            "v7 fabricated_raw_verified={} corrected={} held={} \
             requester0={} requester1={} actual_worker_invocations=0",
            false_raw_accepted, corrected, held, by_requester[0], by_requester[1]
        );
        Ok(())
    }

    #[test]
    fn signed_receipt_substitutions_and_untrusted_requesters_fail() -> Result<()> {
        let lab = Lab::new()?;
        let other = Lab::new()?;
        let mut substitutions = 0;
        let mut wrong_signers = 0;
        let mut local_refusals = 0;

        for (job, language) in LANGUAGES.iter().copied().enumerate() {
            let requester = job / 6;
            let solver = 1 - requester;
            let record = lab.record(job, language)?;
            let expected = lab.receipt_body(job, &record)?;
            let receipt = lab.signed(requester, expected.clone())?;
            assert!(lab.history(json!([[record, receipt]])).is_ok());

            let alternate_job = (job + 1) % JOBS;
            let alternate_record = lab.record(alternate_job, LANGUAGES[alternate_job])?;
            let alternate_receipt = lab.endorse(alternate_job, &alternate_record)?;

            assert!(lab.history(json!([[record, alternate_receipt]])).is_err());
            assert!(lab.history(json!([[alternate_record, receipt]])).is_err());
            assert!(lab.views(&record, &alternate_record).is_err());
            substitutions += 2;

            let alternate_state = if expected["state"] == "accept" {
                "hold"
            } else {
                "accept"
            };
            let alternate_label = if expected["label"].is_null() {
                json!("ko")
            } else {
                Value::Null
            };
            for (field, value) in [
                ("scope", json!("receipt.v6")),
                ("job", json!(alternate_job)),
                ("role", json!(solver)),
                ("plan", json!(other.reference)),
                ("prev", json!(digest(&alternate_record["body"])?)),
                ("prev", json!(digest(&record)?)),
                ("state", json!(alternate_state)),
                ("label", alternate_label),
                ("extra", json!(true)),
            ] {
                let mut changed = expected.clone();
                changed[field] = value;
                assert_ne!(changed, expected);
                let malicious = lab.signed(requester, changed)?;
                assert!(
                    lab.history(json!([[record, malicious]])).is_err(),
                    "job={job} field={field}"
                );
                substitutions += 1;
            }

            let mut missing = expected.clone();
            missing.as_object_mut().unwrap().remove("label");
            let incomplete = lab.signed(requester, missing)?;
            assert!(lab.history(json!([[record, incomplete]])).is_err());
            substitutions += 1;

            let solver_receipt = lab.signed(solver, expected.clone())?;
            let outsider_receipt = other.signed(requester, expected.clone())?;
            let requester_record = lab.signed(requester, record["body"].clone())?;
            let outsider_record = other.signed(solver, record["body"].clone())?;
            for invalid in [&solver_receipt, &outsider_receipt] {
                assert!(lab.history(json!([[record, invalid]])).is_err());
                wrong_signers += 1;
            }
            for invalid in [&requester_record, &outsider_record] {
                assert!(lab.check(json!([invalid])).is_err());
                assert!(lab.history(json!([[invalid, receipt]])).is_err());
                assert!(lab.views(&record, invalid).is_err());
                assert!(lab.views(invalid, &record).is_err());
                assert!(lab.trusted_receipt(job, invalid).is_err());
                wrong_signers += 1;
            }

            assert!(attest(&record, &lab.private[solver], solver, &lab.pair, &lab.plan).is_err());
            assert!(
                attest(
                    &record,
                    &other.private[requester],
                    requester,
                    &lab.pair,
                    &lab.plan
                )
                .is_err()
            );
            assert!(attest(&record, &lab.private[requester], 2, &lab.pair, &lab.plan).is_err());
            local_refusals += 3;
        }

        assert_eq!(substitutions, 12 * JOBS);
        assert_eq!(wrong_signers, 4 * JOBS);
        assert_eq!(local_refusals, 3 * JOBS);
        println!(
            "v7 receipt_substitutions_rejected={} wrong_signers_rejected={} \
             local_authority_refusals={}",
            substitutions, wrong_signers, local_refusals
        );
        Ok(())
    }

    #[test]
    fn signed_solver_context_substitutions_fail_in_every_verification_path() -> Result<()> {
        let lab = Lab::new()?;
        let other = Lab::new()?;
        let mut rejected = 0;

        for (job, language) in LANGUAGES.iter().copied().enumerate() {
            let solver = 1 - job / 6;
            let record = lab.record(job, language)?;
            let original = &record["body"];

            for (field, value) in [
                ("scope", json!("route.v6")),
                ("role", json!(job / 6)),
                ("plan", json!(other.reference)),
                ("job", json!(12)),
                ("job", json!(-1)),
                ("job", json!(job as f64)),
                ("raw", json!("de")),
                ("raw", Value::Null),
                ("decision", json!("accepted")),
                ("extra", json!(true)),
            ] {
                let mut changed = original.clone();
                changed[field] = value;
                assert_ne!(&changed, original);
                let malicious = lab.signed(solver, changed)?;
                let endorsement = lab.endorse(job, &malicious)?;

                assert!(lab.check(json!([malicious])).is_err());
                assert!(lab.trusted_receipt(job, &malicious).is_err());
                assert!(lab.history(json!([[malicious, endorsement]])).is_err());
                assert!(lab.views(&record, &malicious).is_err());
                assert!(lab.views(&malicious, &record).is_err());
                rejected += 1;
            }

            let mut missing = original.clone();
            missing.as_object_mut().unwrap().remove("label");
            let malformed = lab.signed(solver, missing)?;
            let endorsement = lab.endorse(job, &malformed)?;
            assert!(lab.check(json!([malformed])).is_err());
            assert!(lab.history(json!([[malformed, endorsement]])).is_err());
            assert!(lab.trusted_receipt(job, &malformed).is_err());
            rejected += 1;
        }

        assert_eq!(rejected, 11 * JOBS);
        println!("v7 signed_solver_context_substitutions_rejected={rejected}");
        Ok(())
    }

    #[test]
    fn plan_pair_and_signed_offer_substitution_cannot_rebind_evidence() -> Result<()> {
        let lab = Lab::new()?;
        let other = Lab::new()?;
        let chain = lab.chain(0, "ko")?;
        let record = &chain[0];
        let history = json!({
            "op": "v7_history",
            "pair": lab.pair,
            "plan": lab.plan,
            "chains": [chain]
        });
        let views = json!({
            "op": "v7_views",
            "pair": lab.pair,
            "plan": lab.plan,
            "left": record,
            "right": record
        });
        assert!(super::run(&history).is_ok());
        assert!(super::run(&views).is_ok());

        let mut invalid_plans = Vec::new();
        for role in 0..2 {
            for (field, value) in [
                ("scope", json!("offer.v6")),
                ("role", json!(1 - role)),
                ("pair", other.pair.clone()),
                ("rule", json!("00".repeat(32))),
                ("extra", json!(true)),
            ] {
                let mut body = lab.plan[role]["body"].clone();
                body[field] = value;
                let mut plan = lab.plan.clone();
                plan[role] = lab.signed(role, body)?;
                invalid_plans.push(plan);
            }

            let mut body = lab.plan[role]["body"].clone();
            body["tasks"][0] = json!("00".repeat(32));
            let mut plan = lab.plan.clone();
            plan[role] = lab.signed(role, body)?;
            invalid_plans.push(plan);

            let mut plan = lab.plan.clone();
            plan[role] = lab.signed(1 - role, lab.plan[role]["body"].clone())?;
            invalid_plans.push(plan);
        }

        invalid_plans.push(json!([lab.plan[1], lab.plan[0]]));
        invalid_plans.push(json!([lab.plan[0]]));
        invalid_plans.push(json!([lab.plan[0], lab.plan[1], lab.plan[0]]));
        invalid_plans.push(other.plan.clone());

        let mut rejected = 0;
        for plan in &invalid_plans {
            for command in [&history, &views] {
                let mut changed = command.clone();
                changed["plan"] = plan.clone();
                assert!(super::run(&changed).is_err());
            }
            assert!(attest(record, &lab.private[0], 0, &lab.pair, plan).is_err());
            rejected += 1;
        }

        for pair in [
            other.pair.clone(),
            json!([lab.pair[1], lab.pair[0]]),
            json!([lab.pair[0], lab.pair[0]]),
            json!([lab.pair[0], other.pair[1]]),
            json!([lab.pair[0]]),
        ] {
            for command in [&history, &views] {
                let mut changed = command.clone();
                changed["pair"] = pair.clone();
                assert!(super::run(&changed).is_err());
            }
        }

        // Plan identity is explicitly sha(plan), including offer signatures.
        // Re-signing an offer creates another valid plan, but old evidence
        // must not move to that plan without new signatures.
        let mut alternate = lab.plan.clone();
        alternate[0] = lab.signed(0, lab.plan[0]["body"].clone())?;
        assert_eq!(alternate[0]["body"], lab.plan[0]["body"]);
        assert_ne!(alternate[0]["sig"], lab.plan[0]["sig"]);
        let alternate_reference = digest(&alternate)?;
        assert_ne!(alternate_reference, lab.reference);

        let mut changed = history.clone();
        changed["plan"] = alternate.clone();
        assert!(super::run(&changed).is_err());
        changed["chains"] = json!([]);
        assert_eq!(super::run(&changed)?, json!({"heads": []}));

        let mut changed_views = views.clone();
        changed_views["plan"] = alternate.clone();
        assert!(super::run(&changed_views).is_err());
        assert!(attest(record, &lab.private[0], 0, &lab.pair, &alternate).is_err());

        let mut alternate_body = record["body"].clone();
        alternate_body["plan"] = json!(alternate_reference);
        let alternate_record = lab.signed(1, alternate_body)?;
        let alternate_receipt =
            attest(&alternate_record, &lab.private[0], 0, &lab.pair, &alternate)?;
        changed["chains"] = json!([[alternate_record, alternate_receipt]]);
        assert_eq!(
            super::run(&changed)?,
            json!({"heads": [digest(&alternate_receipt["body"])?]})
        );
        assert!(lab.history(changed["chains"].clone()).is_err());
        assert!(lab.views(record, &alternate_record).is_err());

        assert_eq!(rejected, 18);
        println!(
            "v7 invalid_plans_rejected={} invalid_pairs_rejected=5 \
             valid_plan_cross_replays_rejected=2",
            rejected
        );
        Ok(())
    }

    #[test]
    fn malformed_truncated_duplicate_and_reordered_histories_fail_closed() -> Result<()> {
        let lab = Lab::new()?;
        let mut chains = Vec::new();
        for (job, raw) in LANGUAGES.iter().copied().enumerate() {
            chains.push(lab.chain(job, raw)?);
        }
        let full = lab.history(json!(chains))?;
        assert_eq!(full["heads"].as_array().unwrap().len(), JOBS);

        let mut rejected = 0;
        for (job, chain) in chains.iter().enumerate() {
            let shape_errors = [
                json!(null),
                json!({}),
                json!([]),
                json!([chain[0]]),
                json!([chain[1]]),
                json!([chain[1], chain[0]]),
                json!([chain[0], chain[0]]),
                json!([chain[1], chain[1]]),
                json!([chain[0], chain[1], chain[1]]),
                json!([chain[0], null]),
            ];
            for malformed in shape_errors {
                let mut mixed = chains.clone();
                mixed[job] = malformed;
                assert!(lab.history(json!(mixed)).is_err());
                rejected += 1;
            }

            let mut duplicate = chains.clone();
            duplicate.insert(job, chain.clone());
            assert!(lab.history(json!(duplicate)).is_err());
            assert!(lab.history(json!([chain, chain])).is_err());
            rejected += 2;

            for event in 0..2 {
                let mut damaged = chain.clone();
                damaged[event]["sig"] = json!("00");
                let mut mixed = chains.clone();
                mixed[job] = damaged.clone();
                assert!(lab.history(json!(mixed)).is_err());

                if event == 0 {
                    assert!(lab.views(&damaged[0], &chain[0]).is_err());
                    assert!(lab.views(&chain[0], &damaged[0]).is_err());
                }

                let mut extra = chain.clone();
                extra[event]["extra"] = json!(true);
                assert!(lab.history(json!([extra])).is_err());

                let mut trailing = chain.clone();
                let signature = chain[event]["sig"].as_str().unwrap();
                trailing[event]["sig"] = json!(format!("{signature}00"));
                assert!(lab.history(json!([trailing])).is_err());

                let mut tampered = chain.clone();
                tampered[event]["body"]["job"] = json!((job + 1) % JOBS);
                assert!(lab.history(json!([tampered])).is_err());
                rejected += 4;
            }
        }

        for job in 1..JOBS {
            let mut reordered = chains.clone();
            reordered.swap(job - 1, job);
            assert!(lab.history(json!(reordered)).is_err());
            rejected += 1;
        }

        for malformed in [json!(null), json!({}), json!("chains"), json!(42)] {
            assert!(lab.history(malformed).is_err());
            rejected += 1;
        }

        // Partial histories are valid by contract. A missing whole job is
        // observable only against an independently retained job/head set.
        let mut missing_jobs_observed = 0;
        for job in 0..JOBS {
            let mut partial = chains.clone();
            partial.remove(job);
            let result = lab.history(json!(partial))?;
            let mut expected = full["heads"].as_array().unwrap().clone();
            expected.remove(job);
            assert_eq!(result, json!({"heads": expected}));
            assert_ne!(result, full);
            missing_jobs_observed += 1;
        }

        assert_eq!(rejected, JOBS * 20 + JOBS - 1 + 4);
        assert_eq!(missing_jobs_observed, JOBS);
        println!(
            "v7 malformed_histories_rejected={} \
             whole_job_omissions_detected_against_external_heads={}",
            rejected, missing_jobs_observed
        );
        Ok(())
    }

    #[test]
    fn command_boundaries_reject_extra_fields_and_unrecognized_operations() -> Result<()> {
        let lab = Lab::new()?;
        let chain = lab.chain(11, "fr")?;
        let history = json!({
            "op": "v7_history",
            "pair": lab.pair,
            "plan": lab.plan,
            "chains": [chain]
        });
        let views = json!({
            "op": "v7_views",
            "pair": lab.pair,
            "plan": lab.plan,
            "left": chain[0],
            "right": chain[0]
        });

        for command in [history, views] {
            assert!(super::run(&command).is_ok());
            for field in command.as_object().unwrap().keys() {
                let mut missing = command.clone();
                missing.as_object_mut().unwrap().remove(field);
                assert!(super::run(&missing).is_err());
            }
            for field in ["key", "verifier", "rule", "role", "reference"] {
                let mut injected = command.clone();
                injected[field] = json!(true);
                assert!(super::run(&injected).is_err());
            }
        }

        // Invalid attest envelopes fail before any vault or roster access.
        for malformed in [
            json!({"op": "v7_attest"}),
            json!({"op": "v7_attest", "record": chain[0], "plan": lab.plan}),
            json!({"op": "v7_attest", "record": chain[0], "pair": lab.pair}),
            json!({"op": "v7_attest", "record": chain[0], "role": 1}),
            json!({"op": "v7_attest", "record": chain[0], "label": "fr"}),
            json!({"op": "v7_sign", "body": chain[0]["body"]}),
            json!({"op": "v7_forge", "body": chain[1]["body"]}),
            json!({"op": "v6_history", "chains": []}),
            json!({}),
            Value::Null,
        ] {
            assert!(super::run(&malformed).is_err());
        }
        Ok(())
    }
}
