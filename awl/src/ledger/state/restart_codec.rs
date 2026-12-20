use super::*;

// Only decode after the caller has checked the independently pinned digest.
// This codec checks the representation, not the validity of ledger history.
impl State {
    pub(in crate::ledger) fn restart_value(&self) -> Result<Value> {
        let mut fields = serde_json::Map::new();

        macro_rules! put_map {
            ($field:ident) => {
                fields.insert(
                    stringify!($field).to_owned(),
                    serde_json::to_value(self.$field.iter().collect::<Vec<_>>())?,
                );
            };
        }

        put_map!(balances);
        put_map!(nonces);
        fields.insert("humans".to_owned(), serde_json::to_value(&self.humans)?);
        put_map!(agents);
        put_map!(revoked);
        put_map!(works);
        put_map!(outputs);
        put_map!(attests);
        fields.insert("minted".to_owned(), Value::from(self.minted));
        fields.insert("burned".to_owned(), Value::from(self.burned));

        Ok(Value::Object(fields))
    }

    pub(in crate::ledger) fn from_restart_value(input: &Value) -> Result<Self> {
        let fields = input.as_object().context("invalid restart state")?;
        ensure!(fields.len() == 10, "unexpected restart state fields");

        let field = |name: &str| {
            fields
                .get(name)
                .with_context(|| format!("missing restart state field {name}"))
        };

        macro_rules! read_map {
            ($name:literal, $key:ty, $value:ty) => {{
                let entries: Vec<($key, $value)> = serde_json::from_value(field($name)?.clone())
                    .with_context(|| format!("invalid restart state field {}", $name))?;
                entries.into_iter().collect::<BTreeMap<_, _>>()
            }};
        }

        let state = Self {
            balances: read_map!("balances", String, u64),
            nonces: read_map!("nonces", String, u64),
            humans: serde_json::from_value(field("humans")?.clone())
                .context("invalid restart state field humans")?,
            agents: read_map!("agents", String, String),
            revoked: read_map!("revoked", String, u64),
            works: read_map!("works", String, Value),
            outputs: read_map!("outputs", (String, String), BTreeSet<String>),
            attests: read_map!("attests", (String, String), bool),
            minted: number(input, "minted")?,
            burned: number(input, "burned")?,
        };

        // Collection into ordered maps and sets can silently discard duplicates
        // or change entry order. Require the complete original representation.
        ensure!(
            &state.restart_value()? == input,
            "noncanonical or lossy restart state"
        );
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        json!({
            "balances": [["alice", 0], ["bob", u64::MAX]],
            "nonces": [["agent-a", 3], ["alice", 7]],
            "humans": ["alice", "bob"],
            "agents": [["agent-a", "alice"], ["agent-b", "bob"]],
            "revoked": [["agent-b", 31]],
            "works": [
                ["work-a", {
                    "body": {
                        "type": "WORK_CLAIM",
                        "sender": "agent-a",
                        "payload": {
                            "commitment_scheme": "scheme",
                            "output_commit": "output",
                            "description": "검사 결과"
                        }
                    },
                    "signatures": [{"signature": "synthetic-a"}]
                }],
                ["work-b", {
                    "body": {
                        "type": "WORK_CLAIM",
                        "sender": "agent-b",
                        "payload": {
                            "commitment_scheme": "scheme",
                            "output_commit": "output"
                        }
                    },
                    "signatures": [{"signature": "synthetic-b"}]
                }]
            ],
            "outputs": [
                [["scheme", "output"], ["agent-a", "agent-b"]],
                [["scheme", "second"], ["agent-a"]]
            ],
            "attests": [
                [["work-a", "agent-b"], false],
                [["work-a", "bob"], true]
            ],
            "minted": u64::MAX,
            "burned": 19
        })
    }

    #[test]
    fn nonempty_state_round_trips_without_losing_records_or_indexes() -> Result<()> {
        let input = fixture();
        let state = State::from_restart_value(&input)?;

        assert_eq!(state.balances["alice"], 0);
        assert_eq!(state.balances["bob"], u64::MAX);
        assert_eq!(state.nonces["agent-a"], 3);
        assert_eq!(state.humans, BTreeSet::from(["alice".into(), "bob".into()]));
        assert_eq!(state.agents["agent-a"], "alice");
        assert_eq!(state.revoked["agent-b"], 31);
        assert_eq!(state.works["work-a"], input["works"][0][1]);
        assert_eq!(state.works["work-b"], input["works"][1][1]);
        assert_eq!(
            state.outputs[&("scheme".into(), "output".into())],
            BTreeSet::from(["agent-a".into(), "agent-b".into()])
        );
        assert!(!state.attests[&("work-a".into(), "agent-b".into())]);
        assert!(state.attests[&("work-a".into(), "bob".into())]);
        assert_eq!(state.minted, u64::MAX);
        assert_eq!(state.burned, 19);
        assert_eq!(state.restart_value()?, input);

        let restored = State::from_restart_value(&state.restart_value()?)?;
        assert_eq!(restored.summary(), state.summary());
        assert_eq!(
            restored.reputation("agent-a", "tip", 32),
            state.reputation("agent-a", "tip", 32)
        );
        Ok(())
    }

    #[test]
    fn empty_state_round_trips() -> Result<()> {
        let input = State::default().restart_value()?;
        assert_eq!(
            input,
            json!({
                "balances": [],
                "nonces": [],
                "humans": [],
                "agents": [],
                "revoked": [],
                "works": [],
                "outputs": [],
                "attests": [],
                "minted": 0,
                "burned": 0
            })
        );
        assert_eq!(State::from_restart_value(&input)?.restart_value()?, input);
        Ok(())
    }

    #[test]
    fn rejects_missing_extra_and_substituted_fields() {
        let original = fixture();
        for name in original.as_object().unwrap().keys() {
            let mut input = original.clone();
            input.as_object_mut().unwrap().remove(name);
            assert!(State::from_restart_value(&input).is_err(), "{name}");

            input["unexpected"] = json!([]);
            assert!(State::from_restart_value(&input).is_err(), "{name}");
        }

        let mut input = original;
        input["unexpected"] = json!(true);
        assert!(State::from_restart_value(&input).is_err());
        assert!(State::from_restart_value(&Value::Null).is_err());
    }

    #[test]
    fn rejects_duplicate_entries_and_noncanonical_order() {
        for name in [
            "balances", "nonces", "humans", "agents", "revoked", "works", "outputs", "attests",
        ] {
            let mut input = fixture();
            let entries = input[name].as_array_mut().unwrap();
            entries.insert(0, entries[0].clone());
            assert!(State::from_restart_value(&input).is_err(), "{name}");

            let mut input = fixture();
            let entries = input[name].as_array_mut().unwrap();
            if entries.len() > 1 {
                entries.swap(0, 1);
                assert!(State::from_restart_value(&input).is_err(), "{name}");
            }
        }
    }

    #[test]
    fn rejects_conflicting_keys_and_lossy_nested_sets() {
        let mut input = fixture();
        input["balances"] = json!([["alice", 1], ["alice", 2]]);
        assert!(State::from_restart_value(&input).is_err());

        let mut input = fixture();
        input["attests"] = json!([[["work-a", "bob"], false], [["work-a", "bob"], true]]);
        assert!(State::from_restart_value(&input).is_err());

        let mut input = fixture();
        input["outputs"] = json!([
            [["scheme", "output"], ["agent-a"]],
            [["scheme", "output"], ["agent-b"]]
        ]);
        assert!(State::from_restart_value(&input).is_err());

        for senders in [json!(["agent-a", "agent-a"]), json!(["agent-b", "agent-a"])] {
            let mut input = fixture();
            input["outputs"][0][1] = senders;
            assert!(State::from_restart_value(&input).is_err());
        }
    }

    #[test]
    fn rejects_malformed_entries_and_numeric_coercions() {
        for (name, replacement) in [
            ("balances", json!({"alice": 1})),
            ("balances", json!([["alice", 1, 2]])),
            ("nonces", json!([["alice", -1]])),
            ("humans", json!(["alice", null])),
            ("agents", json!([["agent-a", 1]])),
            ("revoked", json!([["agent-b", "31"]])),
            ("works", json!([["work-a"]])),
            ("outputs", json!([[["scheme"], ["agent-a"]]])),
            ("outputs", json!([[["scheme", "output", "extra"], []]])),
            ("attests", json!([[["work-a", "bob"], 1]])),
            ("minted", json!(1.0)),
            ("burned", json!(-1)),
            ("burned", json!("19")),
        ] {
            let mut input = fixture();
            input[name] = replacement;
            assert!(State::from_restart_value(&input).is_err(), "{name}");
        }
    }
}
