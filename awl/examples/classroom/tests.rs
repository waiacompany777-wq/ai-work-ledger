use super::*;

fn setup_with(cfg: Config) -> Result<(Book, Wallet, Wallet, Wallet)> {
    let owner = Wallet::new()?;
    let receiver = Wallet::new()?;
    let other = Wallet::new()?;
    let mut book = Book::new(cfg)?;
    book.mine(&owner.address)?;
    Ok((book, owner, receiver, other))
}

fn setup() -> Result<(Book, Wallet, Wallet, Wallet)> {
    setup_with(Config::default())
}

fn burn_config() -> Config {
    Config {
        fee_mode: "burn".into(),
        base_fee: 2,
        ..Config::default()
    }
}

fn mined_transfer() -> Result<(Book, Wallet, Wallet, Wallet)> {
    let (mut book, owner, receiver, other) = setup()?;
    let tx = owner.pay(&receiver.address, 10, 1, 0)?;
    book.add(tx.clone())?;
    let block = book.mine(&other.address)?;
    assert_eq!(block, book.chain[2]);
    assert_eq!(block["transactions"][1], tx);
    assert!(book.pending.is_empty());
    book.replay()?;
    Ok((book, owner, receiver, other))
}

fn assert_rejected(book: &mut Book, tx: Value) {
    let pending = book.pending.clone();
    let chain = book.chain.clone();
    assert!(book.add(tx).is_err(), "invalid transaction accepted");
    assert_eq!(book.pending, pending);
    assert_eq!(book.chain, chain);
}

fn assert_mining_rejected(book: &mut Book, miner: &str) {
    let pending = book.pending.clone();
    let chain = book.chain.clone();
    assert!(book.mine(miner).is_err(), "invalid mining request accepted");
    assert_eq!(book.pending, pending);
    assert_eq!(book.chain, chain);
}

fn calculated_hash(block: &Value) -> Result<String> {
    let mut body = block.clone();
    body.as_object_mut()
        .context("expected a block object")?
        .remove("hash")
        .context("missing block hash")?;
    Ok(awl::wire::sha(&encode(&body)?))
}

fn verify_work(block: &Value, difficulty: u64) -> Result<()> {
    let digest = calculated_hash(block)?;
    assert_eq!(block["hash"].as_str(), Some(digest.as_str()));
    assert!(digest.starts_with(&"0".repeat(difficulty as usize)));
    Ok(())
}

// Change only the tip so a stale descendant cannot explain rejection.
fn assert_invalid_remined(book: &Book, number: usize, mut block: Value) -> Result<()> {
    book.replay()?;
    assert_eq!(book.chain.len(), number + 1);
    assert_ne!(block, book.chain[number]);
    remine(&mut block, book.cfg.difficulty)?;
    verify_work(&block, book.cfg.difficulty)?;

    let mut candidate = book.clone();
    candidate.chain[number] = block;
    assert!(
        candidate.replay().is_err(),
        "re-mined invalid block {number} accepted"
    );
    Ok(())
}

fn balance_sum(state: &Value) -> Result<u64> {
    let mut total = 0_u64;
    for amount in state["balances"]
        .as_object()
        .context("expected balances")?
        .values()
    {
        total = total
            .checked_add(amount.as_u64().context("invalid balance")?)
            .context("balance sum overflow")?;
    }
    Ok(total)
}

fn transfer_fees(block: &Value) -> Result<Vec<u64>> {
    block["transactions"]
        .as_array()
        .context("expected transactions")?
        .iter()
        .skip(1)
        .map(|tx| tx["fee"].as_u64().context("invalid transfer fee"))
        .collect()
}

fn decode_public_key(key: &str) -> Result<Vec<u8>> {
    ensure!(
        key.len() == 130 && key.is_ascii(),
        "invalid public key length"
    );
    key.as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

#[test]
fn test_normal_signature_and_miner_fee() -> Result<()> {
    let (book, owner, receiver, other) = mined_transfer()?;
    let state = book.replay()?;
    assert_eq!(book.chain[2]["transactions"][0]["amount"], 51);
    assert_eq!(
        state["balances"],
        json!({
            (owner.address.as_str()): 39,
            (receiver.address.as_str()): 10,
            (other.address.as_str()): 51,
        })
    );
    assert_eq!(state["nonces"][owner.address.as_str()], 1);
    assert_eq!(state["minted"], 100);
    assert_eq!(state["burned"], 0);
    assert_eq!(state["supply"], 100);
    assert_eq!(balance_sum(&state)?, 100);
    Ok(())
}

#[test]
fn test_reject_signature_by_other_key() -> Result<()> {
    let (mut book, owner, receiver, other) = setup()?;
    let mut tx = owner.pay(&receiver.address, 10, 1, 0)?;
    let foreign = other.pay(&receiver.address, 10, 1, 0)?;
    tx["signature"] = foreign["signature"].clone();
    assert_eq!(tx["sender"], owner.address);
    assert_eq!(tx["sender_pubkey"], owner.public_key);
    assert_rejected(&mut book, tx);
    Ok(())
}

#[test]
fn test_reject_address_public_key_mismatch() -> Result<()> {
    let (mut book, owner, receiver, other) = setup()?;
    let mut tx = other.pay(&receiver.address, 10, 1, 0)?;
    // Keep the other wallet's genuine key/signature pair but claim the owner's address.
    tx["sender"] = json!(owner.address);
    assert_eq!(tx["sender_pubkey"], other.public_key);
    assert_ne!(tx["sender_pubkey"], owner.public_key);
    assert_rejected(&mut book, tx);
    Ok(())
}

#[test]
fn test_reject_amount_changed_after_signing() -> Result<()> {
    let (mut book, owner, receiver, _) = setup()?;
    let mut tx = owner.pay(&receiver.address, 10, 1, 0)?;
    tx["amount"] = json!(11);
    assert_rejected(&mut book, tx);
    book.add(owner.pay(&receiver.address, 11, 1, 0)?)?;
    Ok(())
}

#[test]
fn test_reject_insufficient_balance() -> Result<()> {
    let (mut book, owner, _, other) = setup()?;
    assert_rejected(&mut book, owner.pay(&other.address, 50, 1, 0)?);
    assert_rejected(&mut book, other.pay(&owner.address, 5, 0, 0)?);
    book.add(owner.pay(&other.address, 49, 1, 0)?)?;
    Ok(())
}

#[test]
fn test_reject_replayed_nonce() -> Result<()> {
    let (mut book, owner, receiver, other) = setup()?;
    let tx = owner.pay(&receiver.address, 10, 1, 0)?;
    book.add(tx.clone())?;
    book.mine(&other.address)?;
    assert_rejected(&mut book, tx);
    book.add(owner.pay(&receiver.address, 10, 1, 1)?)?;
    Ok(())
}

#[test]
fn test_pending_double_spend_and_nonce_gap() -> Result<()> {
    let (mut book, owner, receiver, other) = setup()?;
    let first = owner.pay(&receiver.address, 30, 1, 0)?;
    book.add(first.clone())?;
    assert_rejected(&mut book, owner.pay(&receiver.address, 20, 1, 1)?);
    assert_rejected(&mut book, owner.pay(&receiver.address, 1, 1, 0)?);
    assert_rejected(&mut book, owner.pay(&receiver.address, 1, 1, 2)?);
    assert_eq!(book.pending, vec![first]);

    assert_mining_rejected(&mut book, "invalid miner");
    let mut damaged = book.clone();
    damaged.pending[0]["amount"] = json!(31);
    assert_mining_rejected(&mut damaged, &other.address);
    assert_rejected(&mut damaged, owner.pay(&receiver.address, 1, 1, 1)?);

    book.add(owner.pay(&receiver.address, 18, 1, 1)?)?;
    assert_eq!(book.pending.len(), 2);
    Ok(())
}

#[test]
fn test_pending_incoming_money_is_not_spendable() -> Result<()> {
    let (mut book, owner, receiver, other) = setup()?;
    book.add(owner.pay(&receiver.address, 10, 1, 0)?)?;
    let forwarded = receiver.pay(&other.address, 5, 0, 0)?;
    assert_rejected(&mut book, forwarded.clone());
    book.mine(&other.address)?;
    book.add(forwarded)?;
    Ok(())
}

#[test]
fn test_fee_priority_and_nonce_dependency() -> Result<()> {
    let (mut book, owner, receiver, other) = setup()?;
    book.mine(&receiver.address)?;
    book.mine(&other.address)?;
    let txs = [
        owner.pay(&receiver.address, 1, 1, 0)?,
        owner.pay(&receiver.address, 1, 20, 1)?,
        receiver.pay(&owner.address, 1, 5, 0)?,
        other.pay(&owner.address, 1, 4, 0)?,
        receiver.pay(&owner.address, 1, 3, 1)?,
    ];
    for tx in &txs {
        book.add(tx.clone())?;
    }

    let first = book.mine(&other.address)?;
    assert_eq!(transfer_fees(&first)?, vec![5, 4, 3]);
    assert_eq!(first["transactions"][1], txs[2]);
    assert_eq!(first["transactions"][2], txs[3]);
    assert_eq!(first["transactions"][3], txs[4]);
    assert_eq!(book.pending, vec![txs[0].clone(), txs[1].clone()]);

    let second = book.mine(&other.address)?;
    assert_eq!(transfer_fees(&second)?, vec![1, 20]);
    assert_eq!(second["transactions"][1]["nonce"], 0);
    assert_eq!(second["transactions"][2]["nonce"], 1);
    assert_eq!(second["transactions"][1], txs[0]);
    assert_eq!(second["transactions"][2], txs[1]);
    assert!(book.pending.is_empty());
    book.replay()?;

    // Equal fees preserve arrival order across ready senders.
    let tied = [
        receiver.pay(&owner.address, 1, 2, 2)?,
        owner.pay(&receiver.address, 1, 2, 2)?,
        other.pay(&owner.address, 1, 2, 1)?,
    ];
    for tx in &tied {
        book.add(tx.clone())?;
    }
    let third = book.mine(&other.address)?;
    assert_eq!(
        &third["transactions"].as_array().context("transactions")?[1..],
        &tied[..]
    );
    assert!(book.pending.is_empty());
    book.replay()?;
    Ok(())
}

#[test]
fn test_unconstrained_fees_select_highest_three() -> Result<()> {
    let (mut book, owner, _, _) = setup()?;
    let senders = (0..5).map(|_| Wallet::new()).collect::<Result<Vec<_>>>()?;
    for wallet in &senders {
        book.mine(&wallet.address)?;
    }
    let mut txs = Vec::new();
    for (wallet, fee) in senders.iter().zip([1, 5, 2, 4, 3]) {
        let tx = wallet.pay(&owner.address, 1, fee, 0)?;
        book.add(tx.clone())?;
        txs.push(tx);
    }

    let first = book.mine(&owner.address)?;
    assert_eq!(transfer_fees(&first)?, vec![5, 4, 3]);
    assert_eq!(book.pending, vec![txs[0].clone(), txs[2].clone()]);
    let second = book.mine(&owner.address)?;
    assert_eq!(transfer_fees(&second)?, vec![2, 1]);
    assert!(book.pending.is_empty());
    book.replay()?;
    Ok(())
}

#[test]
fn test_validate_wrong_coinbase_amount() -> Result<()> {
    let (book, _, _, _) = mined_transfer()?;
    let mut block = book.chain[2].clone();
    block["transactions"][0]["amount"] = json!(52);
    assert_invalid_remined(&book, 2, block)
}

#[test]
fn test_burn_reject_below_base_fee() -> Result<()> {
    let (mut book, owner, receiver, _) = setup_with(burn_config())?;
    assert_rejected(&mut book, owner.pay(&receiver.address, 10, 1, 0)?);
    book.add(owner.pay(&receiver.address, 10, 2, 0)?)?;
    Ok(())
}

#[test]
fn test_burn_supply_and_tip() -> Result<()> {
    let (mut book, owner, receiver, other) = setup_with(burn_config())?;
    book.add(owner.pay(&receiver.address, 3, 5, 0)?)?;
    book.add(owner.pay(&receiver.address, 3, 2, 1)?)?;
    let block = book.mine(&other.address)?;
    assert_eq!(block["transactions"][0]["amount"], 53);

    let state = book.replay()?;
    assert_eq!(state["minted"], 100);
    assert_eq!(state["burned"], 4);
    assert_eq!(state["supply"], 96);
    assert_eq!(
        state["supply"].as_u64(),
        state["minted"]
            .as_u64()
            .context("minted")?
            .checked_sub(state["burned"].as_u64().context("burned")?)
    );
    assert_eq!(balance_sum(&state)?, 96);
    assert_eq!(state["balances"][owner.address.as_str()], 37);
    assert_eq!(state["balances"][receiver.address.as_str()], 6);
    assert_eq!(state["balances"][other.address.as_str()], 53);
    assert!(book.pending.is_empty());
    Ok(())
}

#[test]
fn test_halving_and_total_issuance_limit() -> Result<()> {
    let cfg = Config::default();
    let expected = [
        0, 50, 50, 50, 25, 25, 25, 25, 12, 12, 12, 12, 6, 6, 6, 6, 3, 3, 3, 3, 1, 1, 1, 1, 0,
    ];
    let rewards = (0..25).map(|n| cfg.reward(n)).collect::<Vec<_>>();
    assert_eq!(rewards.as_slice(), &expected[..]);
    assert_eq!(cfg.limit()?, 338);

    let owner = Wallet::new()?;
    let mut book = Book::new(Config {
        initial_reward: 3,
        halving_interval: 2,
        ..Config::default()
    })?;
    for _ in 0..5 {
        book.mine(&owner.address)?;
    }
    let state = book.replay()?;
    assert_eq!(state["minted"], 5);
    assert_eq!(state["supply"], 5);
    assert_eq!(book.cfg.limit()?, 5);
    assert_eq!(book.chain[5]["transactions"][0]["amount"], 0);

    let every_block = Config {
        initial_reward: 3,
        halving_interval: 1,
        ..Config::default()
    };
    assert_eq!(every_block.limit()?, 1);
    assert_eq!(every_block.reward(0), 0);
    assert_eq!(every_block.reward(1), 1);
    assert_eq!(every_block.reward(2), 0);
    assert_eq!(every_block.reward(64), 0);
    Ok(())
}

#[test]
fn test_tampering_after_mining() -> Result<()> {
    let (mut book, _, _, _) = mined_transfer()?;
    let stored_hash = book.chain[2]["hash"].clone();
    book.chain[2]["transactions"][1]["amount"] = json!(1000);
    assert_eq!(book.chain[2]["hash"], stored_hash);
    assert_ne!(json!(calculated_hash(&book.chain[2])?), stored_hash);
    assert!(book.replay().is_err());
    Ok(())
}

#[test]
fn test_remine_cannot_hide_invalid_signature() -> Result<()> {
    let (book, owner, receiver, _) = mined_transfer()?;
    let mut block = book.chain[2].clone();
    block["transactions"][1]["amount"] = json!(11);
    assert_invalid_remined(&book, 2, block.clone())?;

    // The same affordable amount succeeds with a fresh genuine signature.
    let mut control = book.clone();
    block["transactions"][1] = owner.pay(&receiver.address, 11, 1, 0)?;
    remine(&mut block, control.cfg.difficulty)?;
    control.chain[2] = block;
    let state = control.replay()?;
    assert_eq!(state["balances"][owner.address.as_str()], 38);
    Ok(())
}

#[test]
fn test_validate_nonce_after_remining() -> Result<()> {
    let (book, owner, receiver, _) = mined_transfer()?;
    let mut block = book.chain[2].clone();
    block["transactions"][1] = owner.pay(&receiver.address, 10, 1, 1)?;
    assert_invalid_remined(&book, 2, block)
}

#[test]
fn test_validate_balance_after_remining() -> Result<()> {
    let (book, owner, receiver, _) = mined_transfer()?;
    let mut block = book.chain[2].clone();
    block["transactions"][1] = owner.pay(&receiver.address, 50, 1, 0)?;
    assert_invalid_remined(&book, 2, block)
}

#[test]
fn test_validate_address_after_remining() -> Result<()> {
    let (book, owner, receiver, other) = mined_transfer()?;
    let mut tx = other.pay(&receiver.address, 10, 1, 0)?;
    tx["sender"] = json!(owner.address);
    assert_eq!(tx["sender_pubkey"], other.public_key);
    let mut block = book.chain[2].clone();
    block["transactions"][1] = tx;
    assert_invalid_remined(&book, 2, block)
}

#[test]
fn test_validate_burn_base_fee_after_remining() -> Result<()> {
    let (mut book, owner, receiver, other) = setup_with(burn_config())?;
    book.add(owner.pay(&receiver.address, 10, 2, 0)?)?;
    let mut block = book.mine(&other.address)?;
    block["transactions"][1] = owner.pay(&receiver.address, 10, 1, 0)?;
    // Preserve the arithmetic reward + fee - base_fee.
    block["transactions"][0]["amount"] = json!(49);
    assert_invalid_remined(&book, 2, block)
}

#[test]
fn test_coinbase_placement_count_and_fields() -> Result<()> {
    let (book, _, _, _) = mined_transfer()?;
    let original = &book.chain[2]["transactions"];
    let coinbase = &original[0];
    let transfer = &original[1];

    for records in [
        json!([]),
        json!([transfer]),
        json!([transfer, coinbase]),
        json!([coinbase, coinbase]),
    ] {
        let mut block = book.chain[2].clone();
        block["transactions"] = records;
        assert_invalid_remined(&book, 2, block)?;
    }

    for (field, value) in [
        ("sender_pubkey", json!("가짜")),
        ("signature", json!("가짜")),
        ("fee", json!(1)),
        ("nonce", json!(1)),
        ("amount", json!(true)),
        ("recipient", json!("잘못된 주소")),
    ] {
        let mut block = book.chain[2].clone();
        block["transactions"][0][field] = value;
        assert_invalid_remined(&book, 2, block)?;
    }
    Ok(())
}

#[test]
fn test_validate_block_transaction_limit() -> Result<()> {
    let (book, owner, receiver, _) = mined_transfer()?;
    let mut repeated = book.chain[2].clone();
    let transfer = repeated["transactions"][1].clone();
    repeated["transactions"]
        .as_array_mut()
        .context("transactions")?
        .extend(vec![transfer; 3]);
    assert_invalid_remined(&book, 2, repeated)?;

    // Four independently signed, affordable transfers isolate the count limit.
    let mut block = book.chain[2].clone();
    for nonce in 1..=3 {
        block["transactions"]
            .as_array_mut()
            .context("transactions")?
            .push(owner.pay(&receiver.address, 1, 1, nonce)?);
    }
    block["transactions"][0]["amount"] = json!(54);
    assert_invalid_remined(&book, 2, block.clone())?;

    let mut wider = book.clone();
    wider.cfg.max_tx_per_block = 4;
    remine(&mut block, wider.cfg.difficulty)?;
    wider.chain[2] = block;
    let state = wider.replay()?;
    assert_eq!(state["nonces"][owner.address.as_str()], 4);
    assert_eq!(state["balances"][owner.address.as_str()], 33);
    Ok(())
}

#[test]
fn test_block_order_connection_and_difficulty() -> Result<()> {
    let (book, _, _, _) = mined_transfer()?;
    let mut wrong_index = book.chain[2].clone();
    wrong_index["index"] = json!(9);
    assert_invalid_remined(&book, 2, wrong_index)?;

    let mut disconnected = book.chain[2].clone();
    disconnected["prev_hash"] = json!("f".repeat(64));
    assert_invalid_remined(&book, 2, disconnected)?;

    assert_eq!(book.cfg.difficulty, 1);
    let mut candidate = book.clone();
    let block = &mut candidate.chain[2];
    let mut found = false;
    for nonce in 0_u64..256 {
        block["nonce"] = json!(nonce);
        let digest = calculated_hash(block)?;
        if !digest.starts_with('0') {
            block["hash"] = json!(digest);
            found = true;
            break;
        }
    }
    ensure!(found, "no below-difficulty fixture within the nonce bound");
    assert_eq!(block["hash"], json!(calculated_hash(block)?));
    assert_eq!(block["prev_hash"], book.chain[1]["hash"]);
    assert_eq!(block["index"], 2);
    assert!(candidate.replay().is_err());
    Ok(())
}

#[test]
fn test_genesis_is_empty_and_required() -> Result<()> {
    let mut book = Book::new(Config::default())?;
    let owner = Wallet::new()?;
    assert_eq!(book.chain.len(), 1);
    assert_eq!(book.chain[0]["transactions"], json!([]));
    assert_eq!(book.chain[0]["prev_hash"], json!("0".repeat(64)));
    let state = book.replay()?;
    assert_eq!(state["balances"], json!({}));
    assert_eq!(state["nonces"], json!({}));
    assert_eq!(state["minted"], 0);
    assert_eq!(state["burned"], 0);
    assert_eq!(state["supply"], 0);

    let mut first = book.chain[0].clone();
    first["transactions"] = json!([{
        "sender": "COINBASE",
        "sender_pubkey": "",
        "recipient": owner.address,
        "amount": 50,
        "fee": 0,
        "nonce": 0,
        "signature": "",
    }]);
    assert_invalid_remined(&book, 0, first)?;

    book.chain.clear();
    assert!(book.replay().is_err());
    Ok(())
}

#[test]
fn test_strict_numbers_and_malformed_input() -> Result<()> {
    let (mut book, owner, receiver, _) = setup()?;
    let original = owner.pay(&receiver.address, 10, 1, 0)?;
    for (field, value) in [
        ("amount", json!(0)),
        ("amount", json!(-1)),
        ("amount", json!(true)),
        ("amount", json!(1.5)),
        ("fee", json!(-1)),
        ("fee", json!(false)),
        ("nonce", json!(true)),
        ("nonce", json!(-1)),
        ("recipient", json!("틀린 주소")),
        ("sender_pubkey", json!("zz")),
        ("signature", Value::Null),
    ] {
        let mut tx = original.clone();
        tx[field] = value;
        assert_rejected(&mut book, tx);
    }

    let mut extra = original.clone();
    extra["extra"] = json!(1);
    let mut missing = original.clone();
    missing
        .as_object_mut()
        .context("transaction")?
        .remove("signature");
    for tx in [json!({}), extra, missing, Value::Null, json!([])] {
        assert_rejected(&mut book, tx);
    }

    let reward = json!({
        "sender": "COINBASE",
        "sender_pubkey": "",
        "recipient": owner.address,
        "amount": 1,
        "fee": 0,
        "nonce": 2,
        "signature": "",
    });
    assert_rejected(&mut book, reward);

    let mut trailing_der = original.clone();
    let signature = original["signature"].as_str().context("signature")?;
    trailing_der["signature"] = json!(format!("{signature}00"));
    assert_rejected(&mut book, trailing_der);

    book.add(original)?;
    assert_eq!(book.pending.len(), 1);
    Ok(())
}

#[test]
fn test_config_rejects_invalid_values() -> Result<()> {
    // Config's unsigned fields exclude negative values, floats and booleans
    // at compile time. Exercise representable invalid boundaries here.
    for cfg in [
        Config {
            difficulty: 65,
            ..Config::default()
        },
        Config {
            fee_mode: "unknown".into(),
            ..Config::default()
        },
        Config {
            halving_interval: 0,
            ..Config::default()
        },
        Config {
            max_tx_per_block: 0,
            ..Config::default()
        },
        Config {
            max_tx_per_block: 33,
            ..Config::default()
        },
    ] {
        assert!(Book::new(cfg).is_err());
    }

    let overflowing = Config {
        initial_reward: u64::MAX,
        halving_interval: 4,
        ..Config::default()
    };
    assert!(overflowing.limit().is_err());

    let zero = Config {
        difficulty: 0,
        base_fee: 0,
        initial_reward: 0,
        halving_interval: 1,
        max_tx_per_block: 32,
        ..Config::default()
    };
    assert_eq!(zero.limit()?, 0);
    let book = Book::new(zero)?;
    assert_eq!(book.replay()?["supply"], 0);
    Ok(())
}

#[test]
fn test_fixed_serialization_and_public_address() -> Result<()> {
    let (mut book, owner, receiver, other) = setup()?;
    let tx = owner.pay(&receiver.address, 10, 1, 0)?;
    let mut unsigned = tx.clone();
    unsigned
        .as_object_mut()
        .context("transaction")?
        .remove("signature")
        .context("signature")?;

    // Independent Python json.dumps(sort_keys=True, ensure_ascii=False) layout.
    let expected_unsigned = format!(
        concat!(
            "{{\"amount\": 10, \"fee\": 1, \"nonce\": 0, ",
            "\"recipient\": \"{}\", \"sender\": \"{}\", ",
            "\"sender_pubkey\": \"{}\"}}"
        ),
        receiver.address, owner.address, owner.public_key
    );
    assert_eq!(encode(&unsigned)?, expected_unsigned.as_bytes());
    assert_eq!(
        encode(&json!({"z": [1, 2], "a": "영희"}))?,
        "{\"a\": \"영희\", \"z\": [1, 2]}".as_bytes()
    );

    let public_bytes = decode_public_key(&owner.public_key)?;
    assert_eq!(public_bytes.len(), 65);
    assert_eq!(public_bytes[0], 4);
    let digest = awl::wire::sha(&public_bytes);
    assert_eq!(owner.address, &digest[..40]);

    let signature = tx["signature"].as_str().context("signature")?;
    let expected_tx = format!(
        concat!(
            "{{\"amount\": 10, \"fee\": 1, \"nonce\": 0, ",
            "\"recipient\": \"{}\", \"sender\": \"{}\", ",
            "\"sender_pubkey\": \"{}\", \"signature\": \"{}\"}}"
        ),
        receiver.address, owner.address, owner.public_key, signature
    );
    assert_eq!(encode(&tx)?, expected_tx.as_bytes());

    book.add(tx)?;
    let block = book.mine(&other.address)?;
    let expected_coinbase = format!(
        concat!(
            "{{\"amount\": 51, \"fee\": 0, \"nonce\": 2, ",
            "\"recipient\": \"{}\", \"sender\": \"COINBASE\", ",
            "\"sender_pubkey\": \"\", \"signature\": \"\"}}"
        ),
        other.address
    );
    // The teaching API uses a fixed integer timestamp at each height.
    let expected_body = format!(
        concat!(
            "{{\"index\": 2, \"nonce\": {}, \"prev_hash\": \"{}\", ",
            "\"timestamp\": 1720000002, \"transactions\": [{}, {}]}}"
        ),
        block["nonce"].as_u64().context("block nonce")?,
        book.chain[1]["hash"].as_str().context("previous hash")?,
        expected_coinbase,
        expected_tx
    );
    assert_eq!(
        block["hash"],
        json!(awl::wire::sha(expected_body.as_bytes()))
    );
    verify_work(&block, book.cfg.difficulty)?;
    Ok(())
}

#[test]
fn test_copies_isolate_records_and_recount_state() -> Result<()> {
    let (mut book, owner, receiver, other) = setup()?;
    let mut tx = owner.pay(&receiver.address, 10, 1, 0)?;
    book.add(tx.clone())?;
    tx["amount"] = json!(1000);
    assert_eq!(book.pending[0]["amount"], 10);

    let mut block = book.mine(&other.address)?;
    assert_eq!(block["transactions"][1]["amount"], 10);
    block["transactions"][1]["amount"] = json!(1000);
    assert_eq!(book.chain[2]["transactions"][1]["amount"], 10);

    let mut copied = book.clone();
    copied.chain[2]["transactions"][1]["amount"] = json!(1000);
    assert_eq!(book.chain[2]["transactions"][1]["amount"], 10);
    assert!(copied.replay().is_err());

    let mut state = book.replay()?;
    state["balances"][owner.address.as_str()] = json!(999999);
    assert_eq!(book.replay()?["balances"][owner.address.as_str()], 39);

    book.chain.pop().context("missing transfer block")?;
    let recounted = book.replay()?;
    assert_eq!(recounted["balances"], json!({(owner.address.as_str()): 50}));
    assert_eq!(recounted["minted"], 50);
    assert_eq!(recounted["supply"], 50);
    assert_eq!(recounted["nonces"], json!({}));
    Ok(())
}

#[test]
fn test_self_transfer_still_pays_fee() -> Result<()> {
    let (mut book, owner, _, other) = setup()?;
    book.add(owner.pay(&owner.address, 10, 2, 0)?)?;
    book.mine(&other.address)?;
    let state = book.replay()?;
    assert_eq!(state["balances"][owner.address.as_str()], 48);
    assert_eq!(state["balances"][other.address.as_str()], 52);
    assert_eq!(state["nonces"][owner.address.as_str()], 1);
    assert_eq!(balance_sum(&state)?, 100);
    Ok(())
}

#[test]
fn test_within_block_incoming_balance_is_applied() -> Result<()> {
    let (mut book, _, receiver, other) = mined_transfer()?;
    let forwarded = receiver.pay(&other.address, 9, 1, 0)?;
    let block = &mut book.chain[2];
    block["transactions"]
        .as_array_mut()
        .context("transactions")?
        .push(forwarded);
    block["transactions"][0]["amount"] = json!(52);
    remine(block, book.cfg.difficulty)?;
    verify_work(block, book.cfg.difficulty)?;

    let state = book.replay()?;
    assert_eq!(state["balances"][receiver.address.as_str()], 0);
    assert_eq!(state["balances"][other.address.as_str()], 61);
    assert_eq!(state["nonces"][receiver.address.as_str()], 1);
    assert_eq!(balance_sum(&state)?, 100);
    Ok(())
}

#[test]
fn test_no_private_key_in_output_or_repr() -> Result<()> {
    let (mut book, owner, receiver, other) = setup()?;
    let tx = owner.pay(&receiver.address, 1, 1, 0)?;

    // Wallet exposes no private-key export or formatting API. Check the
    // complete public transaction shape and both JSON representations
    // without exporting or printing any private key material.
    let public_bytes = decode_public_key(&owner.public_key)?;
    ensure!(public_bytes.len() == 65 && public_bytes[0] == 4);
    ensure!(owner.address == &awl::wire::sha(&public_bytes)[..40]);

    let signature = tx["signature"].as_str().context("signature")?;
    ensure!(
        signature.len() <= 144
            && signature.len() % 2 == 0
            && signature.starts_with("30")
            && signature.bytes().all(|b| b.is_ascii_hexdigit()),
        "unexpected signature representation"
    );
    let expected = json!({
        "sender": owner.address,
        "sender_pubkey": owner.public_key,
        "recipient": receiver.address,
        "amount": 1,
        "fee": 1,
        "nonce": 0,
        "signature": signature,
    });
    ensure!(tx == expected, "unexpected transaction output");

    book.add(tx.clone())?;
    let block = book.mine(&other.address)?;
    ensure!(block["transactions"][1] == expected);
    let state = book.replay()?;
    let output = json!({
        "settings": book.cfg.json(),
        "chain": book.chain,
        "pending": book.pending,
        "state": state,
    });

    for representation in [
        serde_json::to_string(&output)?,
        format!("{output:?}"),
        serde_json::to_string(&tx)?,
        format!("{tx:?}"),
    ] {
        let lowercase = representation.to_ascii_lowercase();
        for marker in [
            "private key",
            "private_key",
            "privatekey",
            "secret_key",
            "secretkey",
            "-----begin",
        ] {
            assert!(
                !lowercase.contains(marker),
                "private-key marker in public representation"
            );
        }
    }
    Ok(())
}
