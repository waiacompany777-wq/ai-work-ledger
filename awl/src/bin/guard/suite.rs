use super::{data, delta, proof};
use serde_json::{Value, json};

fn fixture(bytes: &[u8]) -> Value {
    let mut doc: Value = serde_json::from_slice(bytes).unwrap();
    doc.as_object_mut().unwrap().remove("work_id");
    doc
}

fn history() -> Value {
    fixture(include_bytes!("../../../../fixtures-join/history.json"))
}

fn fork() -> Value {
    fixture(include_bytes!("../../../../fixtures-join/fork.json"))
}

fn height(doc: &Value) -> usize {
    doc["blocks"]
        .as_array()
        .unwrap()
        .len()
        .checked_sub(1)
        .unwrap()
}

fn prefix(doc: &Value, end: usize) -> Value {
    let blocks = doc["blocks"].as_array().unwrap();
    json!({
        "ledger": doc["ledger"],
        "blocks": &blocks[..=end],
    })
}

fn change_last_digit(value: &mut Value) {
    let mut text = value.as_str().unwrap().to_owned();
    let last = text.pop().unwrap();
    text.push(if last == '1' { '2' } else { '1' });
    *value = Value::String(text);
}

struct Witnesses {
    keys: [proof::Key; 3],
    public: [String; 3],
    now: u64,
}

impl Witnesses {
    fn new() -> Self {
        let keys: [proof::Key; 3] = std::array::from_fn(|_| proof::Key::new().unwrap());
        let public = keys.each_ref().map(|key| key.public().unwrap());
        Self {
            keys,
            public,
            now: data::now().unwrap(),
        }
    }

    fn request(&self, local: &Value) -> Value {
        let head = data::head(local, self.now).unwrap();
        proof::challenge(&data::pins(&head)).unwrap()
    }

    fn votes(&self, request: &Value, remote: &Value) -> [Value; 3] {
        std::array::from_fn(|slot| {
            proof::answer(&self.keys[slot], slot, request, remote, self.now).unwrap()
        })
    }

    fn assert_relation(&self, local: &Value, remote: &Value, expected: &str) {
        let request = self.request(local);
        let replies = self.votes(&request, remote);
        let (head, anchor) = proof::verify(&self.public, &request, &replies).unwrap();
        let expected_head = data::head(remote, self.now).unwrap();
        let expected_anchor = if height(remote) < height(local) {
            Value::Null
        } else {
            data::head(&prefix(remote, height(local)), self.now).unwrap()["tip"].clone()
        };

        assert_eq!(head, expected_head);
        assert_eq!(anchor, expected_anchor);

        for (slot, reply) in replies.iter().enumerate() {
            assert_eq!(
                reply["statement"],
                json!({
                    "domain": "awl-witness-head-v1",
                    "slot": slot,
                    "request": request,
                    "head": expected_head,
                    "anchor": expected_anchor,
                })
            );
            if slot == 0 && expected == "local_behind" {
                assert_eq!(reply["pages"], delta::pages(remote, height(local)).unwrap());
            } else {
                assert_eq!(reply.get("pages"), Some(&Value::Null));
            }
        }

        let original = local.clone();
        let (relation, candidate) =
            delta::classify(local, &head, &anchor, &replies[0]["pages"], self.now).unwrap();
        assert_eq!(relation, expected);
        assert_eq!(
            candidate.as_ref(),
            (expected == "local_behind").then_some(remote)
        );
        assert_eq!(local, &original);
    }
}

#[test]
fn matching_snapshots_and_verified_strict_extension() {
    let witnesses = Witnesses::new();
    let current = history();
    assert!(height(&current) >= 2);
    let old = prefix(&current, height(&current) - 1);

    witnesses.assert_relation(&current, &current, "snapshot_match");
    // All sources at the old snapshot are indistinguishable from an honest match.
    witnesses.assert_relation(&old, &old, "snapshot_match");
    witnesses.assert_relation(&old, &current, "local_behind");
    witnesses.assert_relation(&current, &old, "local_ahead");
}

#[test]
fn roster_requires_three_distinct_keys_and_ordered_slots() {
    let witnesses = Witnesses::new();
    let doc = prefix(&history(), 1);
    let request = witnesses.request(&doc);
    let replies = witnesses.votes(&request, &doc);
    proof::verify(&witnesses.public, &request, &replies).unwrap();

    assert!(proof::verify(&witnesses.public, &request, &replies[..2]).is_err());
    assert!(proof::verify(&witnesses.public[..2], &request, &replies).is_err());

    let mut extra = replies.to_vec();
    extra.push(replies[0].clone());
    assert!(proof::verify(&witnesses.public, &request, &extra).is_err());

    let mut duplicate_keys = witnesses.public.clone();
    duplicate_keys[1] = duplicate_keys[0].clone();
    let mut duplicate_votes = replies.clone();
    // Both signatures are genuine, but one key cannot occupy two slots.
    duplicate_votes[1] =
        proof::answer(&witnesses.keys[0], 1, &request, &doc, witnesses.now).unwrap();
    assert!(proof::verify(&duplicate_keys, &request, &duplicate_votes).is_err());

    let mut swapped_keys = witnesses.public.clone();
    swapped_keys.swap(0, 1);
    assert!(proof::verify(&swapped_keys, &request, &replies).is_err());

    let mut swapped_votes = replies.clone();
    swapped_votes.swap(0, 1);
    assert!(proof::verify(&witnesses.public, &request, &swapped_votes).is_err());
    // Swapping both preserves key/signature pairing but violates slot order.
    assert!(proof::verify(&swapped_keys, &request, &swapped_votes).is_err());

    let mut repeated = replies.clone();
    repeated[2] = replies[1].clone();
    assert!(proof::verify(&witnesses.public, &request, &repeated).is_err());

    let mut unrelated = witnesses.public.clone();
    unrelated[2] = proof::Key::new().unwrap().public().unwrap();
    assert!(proof::verify(&unrelated, &request, &replies).is_err());
}

#[test]
fn proof_binds_nonce_local_pins_signature_and_complete_statement() {
    let witnesses = Witnesses::new();
    let doc = prefix(&history(), 1);
    let request = witnesses.request(&doc);
    let replies = witnesses.votes(&request, &doc);
    proof::verify(&witnesses.public, &request, &replies).unwrap();

    let fresh = witnesses.request(&doc);
    assert_ne!(fresh["nonce"], request["nonce"]);
    assert!(proof::verify(&witnesses.public, &fresh, &replies).is_err());

    let mut wrong_pin = request.clone();
    change_last_digit(&mut wrong_pin["local"]["tip"]);
    data::validate_pins(&wrong_pin["local"]).unwrap();
    assert!(proof::verify(&witnesses.public, &wrong_pin, &replies).is_err());

    for replacement in [&fresh, &wrong_pin] {
        let mut rewritten = replies.clone();
        for reply in &mut rewritten {
            reply["statement"]["request"] = replacement.clone();
        }
        assert!(proof::verify(&witnesses.public, replacement, &rewritten).is_err());
    }

    let mut damaged = replies.clone();
    change_last_digit(&mut damaged[1]["sig"]);
    assert!(proof::verify(&witnesses.public, &request, &damaged).is_err());

    let mut changed_head = replies.clone();
    for reply in &mut changed_head {
        change_last_digit(&mut reply["statement"]["head"]["work"]);
    }
    assert!(proof::verify(&witnesses.public, &request, &changed_head).is_err());

    let mut changed_anchor = replies.clone();
    for reply in &mut changed_anchor {
        change_last_digit(&mut reply["statement"]["anchor"]);
    }
    assert!(proof::verify(&witnesses.public, &request, &changed_anchor).is_err());

    let mut wrong_domain = replies.clone();
    wrong_domain[2]["statement"]["domain"] = json!("awl-witness-head-v2");
    assert!(proof::verify(&witnesses.public, &request, &wrong_domain).is_err());

    let mut extra = replies.clone();
    extra[0]["public"] = json!(witnesses.public[0]);
    assert!(proof::verify(&witnesses.public, &request, &extra).is_err());

    let mut missing = replies.clone();
    missing[1].as_object_mut().unwrap().remove("pages");
    assert!(proof::verify(&witnesses.public, &request, &missing).is_err());
}

#[test]
fn witness_rejects_invalid_challenges_and_wrong_chain_identity() {
    let witnesses = Witnesses::new();
    let doc = prefix(&history(), 1);
    let request = witnesses.request(&doc);
    let answer = |req: &Value| proof::answer(&witnesses.keys[0], 0, req, &doc, witnesses.now);
    answer(&request).unwrap();

    for (name, invalid) in [
        ("v", json!(2)),
        ("v", json!(true)),
        ("op", json!("chain")),
        ("nonce", json!("00")),
        ("nonce", json!("g".repeat(64))),
        ("nonce", json!("A".repeat(64))),
        ("nonce", Value::Null),
        ("local", json!([])),
        ("extra", json!(0)),
    ] {
        let mut bad = request.clone();
        bad[name] = invalid;
        assert!(
            answer(&bad).is_err(),
            "accepted invalid request field {name}"
        );
    }

    for name in ["v", "op", "nonce", "local"] {
        let mut bad = request.clone();
        bad.as_object_mut().unwrap().remove(name);
        assert!(
            answer(&bad).is_err(),
            "accepted missing request field {name}"
        );
    }

    for invalid in [json!(true), json!(-1), json!("1"), json!(1025)] {
        let mut bad = request.clone();
        bad["local"]["height"] = invalid;
        assert!(answer(&bad).is_err());
    }

    let mut extra_pin = request.clone();
    extra_pin["local"]["work"] = json!("1");
    assert!(answer(&extra_pin).is_err());

    for name in ["chain_id", "genesis"] {
        let mut wrong = request.clone();
        change_last_digit(&mut wrong["local"][name]);
        assert!(answer(&wrong).is_err(), "accepted wrong {name}");
    }
}

#[test]
fn unanimous_signed_observations_are_required_even_with_a_majority() {
    let witnesses = Witnesses::new();
    let current = prefix(&history(), 2);
    let old = prefix(&current, 1);
    let request = witnesses.request(&old);
    let old_votes = witnesses.votes(&request, &old);
    let current_votes = witnesses.votes(&request, &current);

    proof::verify(&witnesses.public, &request, &old_votes).unwrap();
    proof::verify(&witnesses.public, &request, &current_votes).unwrap();

    for dissenting_slot in 0..3 {
        let mut two_old = old_votes.clone();
        two_old[dissenting_slot] = current_votes[dissenting_slot].clone();
        assert!(proof::verify(&witnesses.public, &request, &two_old).is_err());

        let mut two_current = current_votes.clone();
        two_current[dissenting_slot] = old_votes[dissenting_slot].clone();
        assert!(proof::verify(&witnesses.public, &request, &two_current).is_err());
    }
}

#[test]
fn pages_are_required_only_from_slot_zero_for_a_compatible_extension() {
    let witnesses = Witnesses::new();
    let current = prefix(&history(), 2);
    let old = prefix(&current, 1);
    let request = witnesses.request(&old);
    let replies = witnesses.votes(&request, &current);
    proof::verify(&witnesses.public, &request, &replies).unwrap();
    let pages = replies[0]["pages"].clone();
    assert!(pages.is_object());

    let mut absent = replies.clone();
    absent[0]["pages"] = Value::Null;
    assert!(proof::verify(&witnesses.public, &request, &absent).is_err());

    for slot in [1, 2] {
        let mut unexpected = replies.clone();
        unexpected[slot]["pages"] = pages.clone();
        assert!(proof::verify(&witnesses.public, &request, &unexpected).is_err());
    }

    let mut matching = witnesses.votes(&request, &old);
    matching[0]["pages"] = pages;
    assert!(proof::verify(&witnesses.public, &request, &matching).is_err());
}

#[test]
fn same_height_fork_and_incompatible_longer_history_are_refused() {
    let witnesses = Witnesses::new();
    let main = history();
    let alternative = fork();
    let split = main["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .zip(alternative["blocks"].as_array().unwrap())
        .position(|(left, right)| left != right)
        .expect("fork fixture must contain a competing block");
    assert!(split > 0, "fork fixture must share genesis");

    let left = prefix(&main, split);
    let right = prefix(&alternative, split);
    let common = prefix(&main, split - 1);
    assert_eq!(common, prefix(&alternative, split - 1));

    witnesses.assert_relation(&left, &right, "divergent");
    witnesses.assert_relation(&right, &left, "divergent");

    if height(&main) > split {
        witnesses.assert_relation(&right, &main, "divergent");
        witnesses.assert_relation(&main, &right, "divergent");
    }
    if height(&alternative) > split {
        witnesses.assert_relation(&left, &alternative, "divergent");
        witnesses.assert_relation(&alternative, &left, "divergent");
    }

    let request = witnesses.request(&common);
    let left_votes = witnesses.votes(&request, &left);
    let right_votes = witnesses.votes(&request, &right);
    let (left_head, anchor) = proof::verify(&witnesses.public, &request, &left_votes).unwrap();
    let (right_head, right_anchor) =
        proof::verify(&witnesses.public, &request, &right_votes).unwrap();
    assert_eq!(anchor, right_anchor);
    assert_eq!(left_head["height"], right_head["height"]);
    assert_ne!(left_head["tip"], right_head["tip"]);

    let mut mixed = left_votes.clone();
    mixed[2] = right_votes[2].clone();
    assert!(proof::verify(&witnesses.public, &request, &mixed).is_err());

    // Both suffixes replay independently. Only one reaches the agreed signed tip.
    assert_eq!(
        delta::classify(
            &common,
            &left_head,
            &anchor,
            &left_votes[0]["pages"],
            witnesses.now,
        )
        .unwrap(),
        ("local_behind", Some(left))
    );
    assert!(
        delta::classify(
            &common,
            &left_head,
            &anchor,
            &right_votes[0]["pages"],
            witnesses.now,
        )
        .is_err()
    );
}

#[test]
fn shorter_observation_requires_exact_prefix_tip_and_work() {
    let now = data::now().unwrap();
    let local = prefix(&history(), 2);
    let shorter = prefix(&local, 1);
    let head = data::head(&shorter, now).unwrap();

    assert_eq!(
        delta::classify(&local, &head, &Value::Null, &Value::Null, now).unwrap(),
        ("local_ahead", None)
    );

    for field in ["tip", "work"] {
        let mut inconsistent = head.clone();
        change_last_digit(&mut inconsistent[field]);
        assert_eq!(
            delta::classify(&local, &inconsistent, &Value::Null, &Value::Null, now).unwrap(),
            ("divergent", None),
            "accepted inconsistent prefix {field}"
        );
    }
}

#[test]
fn delta_consumes_every_header_and_block_and_rejects_malformed_pages() {
    let witnesses = Witnesses::new();
    let remote = prefix(&history(), 2);
    let local = prefix(&remote, 0);
    let request = witnesses.request(&local);
    let replies = witnesses.votes(&request, &remote);
    let (head, anchor) = proof::verify(&witnesses.public, &request, &replies).unwrap();
    let pages = &replies[0]["pages"];

    assert_eq!(pages["headers"][0]["from"], json!(1));
    assert_eq!(pages["chain"][0]["from"], json!(1));
    assert_eq!(pages["headers"][0]["headers"].as_array().unwrap().len(), 2);
    assert_eq!(pages["chain"][0]["blocks"].as_array().unwrap().len(), 2);
    assert_eq!(pages["chain"][0]["more"], json!(false));
    assert_eq!(
        delta::classify(&local, &head, &anchor, pages, witnesses.now).unwrap(),
        ("local_behind", Some(remote.clone()))
    );

    let reject = |bad: &Value, reason: &str| {
        assert!(
            delta::classify(&local, &head, &anchor, bad, witnesses.now).is_err(),
            "accepted {reason}"
        );
    };

    reject(&Value::Null, "absent transfer");
    reject(&json!({}), "empty transfer");

    let mut extra_field = pages.clone();
    extra_field["extra"] = json!(0);
    reject(&extra_field, "extra transfer field");

    for (section, items) in [("headers", "headers"), ("chain", "blocks")] {
        let mut missing = pages.clone();
        missing.as_object_mut().unwrap().remove(section);
        reject(&missing, "missing page section");

        let mut empty = pages.clone();
        empty[section] = json!([]);
        reject(&empty, "missing final page");

        let mut extra = pages.clone();
        let duplicate = extra[section][0].clone();
        extra[section].as_array_mut().unwrap().push(duplicate);
        reject(&extra, "unconsumed extra page");

        let mut unknown = pages.clone();
        unknown[section][0]["extra"] = json!(true);
        reject(&unknown, "unknown page field");

        for (field, invalid) in [
            ("from", json!(0)),
            ("from", json!(2)),
            ("from", json!(true)),
            ("height", json!(1)),
            ("height", json!(3)),
            ("height", json!("2")),
        ] {
            let mut bad = pages.clone();
            bad[section][0][field] = invalid;
            reject(&bad, "incorrect page echo or type");
        }

        let mut absent_items = pages.clone();
        absent_items[section][0]
            .as_object_mut()
            .unwrap()
            .remove(items);
        reject(&absent_items, "missing item array");

        let mut truncated = pages.clone();
        truncated[section][0][items].as_array_mut().unwrap().pop();
        reject(&truncated, "missing final item");

        let mut missing_first = pages.clone();
        missing_first[section][0][items]
            .as_array_mut()
            .unwrap()
            .remove(0);
        reject(&missing_first, "missing first item");

        let mut overlong = pages.clone();
        let duplicate = overlong[section][0][items][1].clone();
        overlong[section][0][items]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        reject(&overlong, "extra item");

        let mut reordered = pages.clone();
        reordered[section][0][items]
            .as_array_mut()
            .unwrap()
            .swap(0, 1);
        reject(&reordered, "reordered items");

        let mut wrong_index = pages.clone();
        wrong_index[section][0][items][1]["index"] = json!(1);
        reject(&wrong_index, "noncontiguous index");

        for index in 0..2 {
            let mut broken = pages.clone();
            change_last_digit(&mut broken[section][0][items][index]["prev_hash"]);
            reject(&broken, "broken predecessor linkage");
        }
    }

    let mut bad_hash = pages.clone();
    change_last_digit(&mut bad_hash["headers"][0]["headers"][1]["hash"]);
    reject(&bad_hash, "header hash different from block");

    let mut short_hash = pages.clone();
    short_hash["headers"][0]["headers"][0]["hash"] = json!("00");
    reject(&short_hash, "malformed header hash");

    let mut extra_header_field = pages.clone();
    extra_header_field["headers"][0]["headers"][0]["extra"] = json!(1);
    reject(&extra_header_field, "unknown header field");

    let mut corrupt_block = pages.clone();
    corrupt_block["chain"][0]["blocks"][0]["transactions"] = Value::Null;
    reject(&corrupt_block, "corrupt block body with unchanged headers");

    for invalid in [json!(true), json!(0), json!("false"), Value::Null] {
        let mut bad = pages.clone();
        bad["chain"][0]["more"] = invalid;
        reject(&bad, "incorrect final more flag or type");
    }

    let mut missing_more = pages.clone();
    missing_more["chain"][0]
        .as_object_mut()
        .unwrap()
        .remove("more");
    reject(&missing_more, "missing more flag");

    let mut truncated = pages.clone();
    truncated["headers"][0]["headers"]
        .as_array_mut()
        .unwrap()
        .pop();
    truncated["chain"][0]["blocks"]
        .as_array_mut()
        .unwrap()
        .pop();
    truncated["headers"][0]["height"] = json!(1);
    truncated["chain"][0]["height"] = json!(1);
    truncated["chain"][0]["more"] = json!(false);
    reject(&truncated, "self-consistent truncation before signed end");

    for field in ["tip", "work"] {
        let mut inconsistent = head.clone();
        change_last_digit(&mut inconsistent[field]);
        assert!(
            delta::classify(&local, &inconsistent, &anchor, pages, witnesses.now).is_err(),
            "accepted recovered chain inconsistent with signed {field}"
        );
    }
}

#[test]
fn page_boundaries_have_exact_counts_offsets_links_and_more_flags() {
    // Structural inputs for pages() only. These are not replayable histories.
    for (missing, header_count, block_count) in [
        (32usize, 1usize, 1usize),
        (33, 1, 2),
        (256, 1, 8),
        (257, 2, 9),
        (1024, 4, 32),
    ] {
        let blocks: Vec<Value> = (0..=missing)
            .map(|index| {
                json!({
                    "index": index,
                    "hash": format!("{:064x}", index + 1),
                    "prev_hash": format!("{index:064x}"),
                })
            })
            .collect();
        let doc = json!({"ledger": {}, "blocks": blocks});
        let pages = delta::pages(&doc, 0).unwrap();
        let headers = pages["headers"].as_array().unwrap();
        let chain = pages["chain"].as_array().unwrap();

        assert_eq!(headers.len(), header_count, "missing={missing}");
        assert_eq!(chain.len(), block_count, "missing={missing}");

        let mut next = 1usize;
        for page in headers {
            let end = (next + 256).min(missing + 1);
            assert_eq!(
                page,
                &json!({
                    "from": next,
                    "height": missing,
                    "headers": &blocks[next..end],
                }),
                "header page from {next}, missing={missing}"
            );
            assert_eq!(page["headers"][0]["prev_hash"], blocks[next - 1]["hash"]);
            next = end;
        }
        assert_eq!(next, missing + 1);

        next = 1;
        for page in chain {
            let end = (next + 32).min(missing + 1);
            assert_eq!(
                page,
                &json!({
                    "from": next,
                    "height": missing,
                    "blocks": &blocks[next..end],
                    "more": end <= missing,
                }),
                "block page from {next}, missing={missing}"
            );
            assert_eq!(page["blocks"][0]["prev_hash"], blocks[next - 1]["hash"]);
            next = end;
        }
        assert_eq!(next, missing + 1);
        assert_eq!(chain.last().unwrap()["more"], json!(false));
    }
}
