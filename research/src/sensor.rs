use super::*;

/// Simulated measurements only. The caller must pin both pairs and supply a
/// fresh, single-use nonce. Colluding sensors can attest to a fictitious shipment.
pub(super) fn run(c: &Value) -> Result<Value> {
    let sense = match c["op"].as_str() {
        Some("sense") => {
            fields(c, &["op", "pair", "request", "nonce", "value"])?;
            true
        }
        Some("shipment") => {
            fields(
                c,
                &["op", "pair", "sensors", "request", "nonce", "readings"],
            )?;
            false
        }
        _ => bail!("unknown sensor operation"),
    };

    let pair = &c["pair"];
    let q = &c["request"];
    request(q, pair, &keys(pair)?)?;
    let reference = digest(&q["body"])?;
    let nonce = hex_text(&c["nonce"], 64, 64)?;

    let sensor_keys = |sensors: &Value| -> Result<Keys> {
        let pubs = keys(sensors)?;
        ensure!(
            sensors[0] != pair[0]
                && sensors[0] != pair[1]
                && sensors[1] != pair[0]
                && sensors[1] != pair[1],
            "sensor and peer keys overlap"
        );
        Ok(pubs)
    };

    let reading = |sensors: &Value, role: usize, value: u64| {
        json!({
            "scope": "sim.v3",
            "pair": pair,
            "sensors": sensors,
            "request": reference,
            "nonce": nonce,
            "role": role,
            "value": value
        })
    };

    if sense {
        let value = number(&c["value"], 0, 1_000_000)?;
        let (key, role, sensors) = vault::ready()?;
        sensor_keys(&sensors)?;
        ensure!(
            role < 2 && sensors[role] == vault::public(&key)?,
            "wrong local sensor key"
        );
        return sign(&key, reading(&sensors, role, value));
    }

    let sensors = &c["sensors"];
    let pubs = sensor_keys(sensors)?;
    let Some(readings) = c["readings"].as_array() else {
        bail!("expected readings")
    };
    ensure!(readings.len() == 2, "expected scale and counter");

    let mut values = [0_u64; 2];
    for (role, (packet, key)) in readings.iter().zip(&pubs).enumerate() {
        let body = verify(packet, key)?;
        fields(
            body,
            &[
                "scope", "pair", "sensors", "request", "nonce", "role", "value",
            ],
        )?;
        let value = number(&body["value"], 0, 1_000_000)?;
        ensure!(
            body == &reading(sensors, role, value),
            "wrong sensor context"
        );
        values[role] = value;
    }

    let expected = recompute(&q["body"]["items"])?;
    let count = number(&expected[3], 0, 1_083)?;
    let state = if values == [10 * count, count] {
        "consistent"
    } else {
        "mismatch"
    };
    Ok(json!({"state": state}))
}
