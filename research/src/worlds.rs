use super::*;

/// The caller pins the v3 shipment context and supplies any independent
/// recipient observation. Neither its independence nor its truth is verifiable
/// from the signed transcript.
pub(super) fn run(c: &Value) -> Result<Value> {
    fields(c, &["op", "shipment", "recipient"])?;
    ensure!(c["op"] == "possibilities", "wrong operation");
    let shipment = &c["shipment"];
    ensure!(shipment["op"] == "shipment", "expected shipment");

    // Authenticate both readings even when the recipient supplies a fact.
    // Never dispatch a nested signing operation.
    let checked = sensor::run(shipment)?;
    let sensor_state = match checked["state"].as_str() {
        Some(state @ ("consistent" | "mismatch")) => state,
        _ => bail!("invalid sensor verdict"),
    };

    // With unrestricted collusion, either physical history can produce
    // either sensor verdict. Only the additional trust assumption removes
    // one of those histories.
    let physical = match &c["recipient"] {
        Value::Null => "unknown",
        Value::Bool(true) => "present",
        Value::Bool(false) => "absent",
        _ => bail!("expected null or boolean recipient"),
    };

    // An additional event with no observable consequences remains possible
    // in every surviving history, including those with a trusted recipient.
    Ok(json!({
        "physical": physical,
        "sensor_state": sensor_state,
        "unannounced": "unknown"
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;

    struct Fixture {
        peers: [PKey<Private>; 2],
        sensors: [PKey<Private>; 2],
        pair: Value,
        sensor_pair: Value,
        nonce: String,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
            let make = || PKey::from_ec_key(EcKey::generate(&group)?);
            let peers = [make()?, make()?];
            let sensors = [make()?, make()?];
            let pair = json!([vault::public(&peers[0])?, vault::public(&peers[1])?]);
            let sensor_pair = json!([vault::public(&sensors[0])?, vault::public(&sensors[1])?]);
            let mut nonce = [0u8; 32];
            openssl::rand::rand_bytes(&mut nonce)?;
            Ok(Self {
                peers,
                sensors,
                pair,
                sensor_pair,
                nonce: hex::encode(nonce),
            })
        }

        fn issue(&self, job: usize) -> Result<Value> {
            let role = job / 6;
            local(
                &json!({"op":"issue","job":job,"items":[2,3,4,5,6,7]}),
                &self.peers[role],
                role,
                &self.pair,
            )
        }

        fn shipment(&self, values: [u64; 2]) -> Result<Value> {
            let q = self.issue(0)?;
            let reference = digest(&q["body"])?;
            let mut readings = Vec::new();
            for (role, value) in values.into_iter().enumerate() {
                readings.push(sign(
                    &self.sensors[role],
                    json!({
                        "scope": "sim.v3",
                        "pair": self.pair,
                        "sensors": self.sensor_pair,
                        "request": reference,
                        "nonce": self.nonce,
                        "role": role,
                        "value": value
                    }),
                )?);
            }
            Ok(json!({
                "op": "shipment",
                "pair": self.pair,
                "sensors": self.sensor_pair,
                "request": q,
                "nonce": self.nonce,
                "readings": readings
            }))
        }
    }

    // Ground truth belongs to the simulation, outside the verifier's input.
    // Reuse the exact signed packets across histories so randomized ECDSA
    // signatures cannot accidentally distinguish otherwise identical worlds.
    struct World {
        present: bool,
        private_job: Option<Value>,
        shipment: Value,
    }

    impl World {
        fn visible(&self, recipient: Option<bool>) -> Result<Vec<u8>> {
            canonical(&json!({
                "op": "possibilities",
                "shipment": self.shipment,
                "recipient": recipient
            }))
        }

        fn evaluate(&self, recipient: Option<bool>) -> Result<Value> {
            super::run(&decode(&self.visible(recipient)?)?)
        }

        fn actual_readings(&self) -> [u64; 2] {
            // The fixture requests 2*3 + 4*5 + 6*7 = 68 simulated units.
            if self.present { [680, 68] } else { [0, 0] }
        }
    }

    #[test]
    fn truthful_and_colluding_sensors_have_identical_public_bytes() -> Result<()> {
        let fixture = Fixture::new()?;
        let shipment = fixture.shipment([680, 68])?;
        let truthful = World {
            present: true,
            private_job: None,
            shipment: shipment.clone(),
        };
        let colluding = World {
            present: false,
            private_job: None,
            shipment,
        };

        assert_ne!(truthful.present, colluding.present);
        for role in 0..2 {
            let reported = &truthful.shipment["readings"][role]["body"]["value"];
            assert_eq!(reported, &json!(truthful.actual_readings()[role]));
            assert_ne!(reported, &json!(colluding.actual_readings()[role]));
        }
        assert_eq!(truthful.visible(None)?, colluding.visible(None)?);
        let expected = json!({
            "physical": "unknown",
            "sensor_state": "consistent",
            "unannounced": "unknown"
        });
        assert_eq!(truthful.evaluate(None)?, expected);
        assert_eq!(colluding.evaluate(None)?, expected);
        Ok(())
    }

    #[test]
    fn honest_recipient_separates_worlds_but_a_lying_recipient_can_fool_us() -> Result<()> {
        let shipment = Fixture::new()?.shipment([680, 68])?;
        let delivered = World {
            present: true,
            private_job: None,
            shipment: shipment.clone(),
        };
        let fabricated = World {
            present: false,
            private_job: None,
            shipment,
        };

        let honest_delivery = delivered.evaluate(Some(delivered.present))?;
        let honest_absence = fabricated.evaluate(Some(fabricated.present))?;
        assert_eq!(
            honest_delivery,
            json!({
                "physical": "present",
                "sensor_state": "consistent",
                "unannounced": "unknown"
            })
        );
        assert_eq!(
            honest_absence,
            json!({
                "physical": "absent",
                "sensor_state": "consistent",
                "unannounced": "unknown"
            })
        );
        assert_ne!(
            delivered.visible(Some(delivered.present))?,
            fabricated.visible(Some(fabricated.present))?
        );

        // A false positive supplied through the trusted input is
        // indistinguishable from the honest positive in the other world.
        let lie = !fabricated.present;
        assert_eq!(
            delivered.visible(Some(delivered.present))?,
            fabricated.visible(Some(lie))?
        );
        assert_eq!(fabricated.evaluate(Some(lie))?, honest_delivery);
        assert_ne!(fabricated.evaluate(Some(lie))?, honest_absence);

        // The same limitation applies to a false negative.
        assert_eq!(
            delivered.evaluate(Some(!delivered.present))?,
            honest_absence
        );
        Ok(())
    }

    #[test]
    fn undisclosed_signed_job_leaves_no_visible_difference() -> Result<()> {
        let fixture = Fixture::new()?;
        let shipment = fixture.shipment([680, 68])?;
        let ordinary = World {
            present: true,
            private_job: None,
            shipment: shipment.clone(),
        };
        let hidden = World {
            present: true,
            private_job: Some(fixture.issue(1)?),
            shipment,
        };

        assert!(ordinary.private_job.is_none());
        let extra = hidden.private_job.as_ref().unwrap();
        assert_eq!(request(extra, &fixture.pair, &keys(&fixture.pair)?)?, 0);
        assert_eq!(extra["body"]["job"], 1);
        assert_ne!(extra["body"], hidden.shipment["request"]["body"]);

        for recipient in [None, Some(true)] {
            assert_eq!(ordinary.visible(recipient)?, hidden.visible(recipient)?);
            let result = ordinary.evaluate(recipient)?;
            assert_eq!(hidden.evaluate(recipient)?, result);
            assert_eq!(result["unannounced"], "unknown");
        }
        Ok(())
    }

    #[test]
    fn signed_mismatch_does_not_decide_physical_truth() -> Result<()> {
        let shipment = Fixture::new()?.shipment([680, 67])?;
        for present in [false, true] {
            let world = World {
                present,
                private_job: None,
                shipment: shipment.clone(),
            };
            assert_eq!(
                world.evaluate(None)?,
                json!({
                    "physical": "unknown",
                    "sensor_state": "mismatch",
                    "unannounced": "unknown"
                })
            );
            let physical = if present { "present" } else { "absent" };
            assert_eq!(
                world.evaluate(Some(present))?,
                json!({
                    "physical": physical,
                    "sensor_state": "mismatch",
                    "unannounced": "unknown"
                })
            );
        }
        Ok(())
    }

    #[test]
    fn tampering_and_context_substitution_fail_even_with_recipient() -> Result<()> {
        let fixture = Fixture::new()?;
        let shipment = fixture.shipment([680, 68])?;
        let valid = json!({
            "op": "possibilities",
            "shipment": shipment,
            "recipient": true
        });
        assert_eq!(super::run(&valid)?["physical"], "present");

        for role in 0..2 {
            let mut bad = valid.clone();
            bad["shipment"]["readings"][role]["body"]["value"] = json!(0);
            assert!(super::run(&bad).is_err());

            let mut bad = valid.clone();
            let body = bad["shipment"]["readings"][role]["body"].clone();
            bad["shipment"]["readings"][role] = sign(&fixture.sensors[1 - role], body)?;
            assert!(super::run(&bad).is_err());
        }

        let mut bad = valid.clone();
        bad["shipment"]["request"] = fixture.issue(1)?;
        assert!(super::run(&bad).is_err());

        let mut bad = valid.clone();
        let mut nonce = hex::decode(&fixture.nonce)?;
        nonce[0] ^= 1;
        bad["shipment"]["nonce"] = json!(hex::encode(nonce));
        assert!(super::run(&bad).is_err());

        let mut bad = valid.clone();
        bad["shipment"]["readings"]
            .as_array_mut()
            .unwrap()
            .swap(0, 1);
        assert!(super::run(&bad).is_err());

        let mut bad = valid.clone();
        bad["shipment"]["readings"].as_array_mut().unwrap().pop();
        assert!(super::run(&bad).is_err());

        let mut bad = valid.clone();
        bad["shipment"]["request"]["body"]["items"][0] = json!(3);
        assert!(super::run(&bad).is_err());
        Ok(())
    }

    #[test]
    fn strict_command_and_recipient_schema() -> Result<()> {
        let shipment = Fixture::new()?.shipment([680, 68])?;
        let valid = json!({
            "op": "possibilities",
            "shipment": shipment,
            "recipient": null
        });
        assert_eq!(super::run(&valid)?["physical"], "unknown");

        for value in [json!(0), json!(1), json!("true"), json!([]), json!({})] {
            let mut bad = valid.clone();
            bad["recipient"] = value;
            assert!(super::run(&bad).is_err());
        }
        for name in ["op", "shipment", "recipient"] {
            let mut bad = valid.clone();
            bad.as_object_mut().unwrap().remove(name);
            assert!(super::run(&bad).is_err());
        }

        let mut bad = valid.clone();
        bad["physical"] = json!(true);
        assert!(super::run(&bad).is_err());

        let mut bad = valid.clone();
        bad["op"] = json!("shipment");
        assert!(super::run(&bad).is_err());

        let mut bad = valid.clone();
        bad["shipment"]["extra"] = json!(false);
        assert!(super::run(&bad).is_err());

        let mut bad = valid.clone();
        bad["shipment"] = json!({
            "op": "sense",
            "pair": shipment["pair"],
            "request": shipment["request"],
            "nonce": shipment["nonce"],
            "value": 68
        });
        assert!(super::run(&bad).is_err());
        Ok(())
    }
}
