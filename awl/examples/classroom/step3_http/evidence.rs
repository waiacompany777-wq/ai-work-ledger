use super::*;

struct View {
    genesis: String,
    tip_hash: String,
    height: usize,
    block_hash: Option<String>,
    block_height: Option<usize>,
    depth: Option<usize>,
}

fn identifier(kind: &str, value: &Value) -> Result<String> {
    match kind {
        "tx" => tx_id(value),
        "block" => {
            fields(value, BLOCK_FIELDS)?;
            let hash = block_hash(value)?;
            ensure!(lower_hex(hash, 64), "invalid block hash");
            Ok(hash.to_owned())
        }
        _ => bail!("expected tx or block"),
    }
}

// Compare the complete record, including signatures and every header field.
fn view(book: &Book, kind: &str, value: &Value) -> Result<View> {
    let chain = &book.chain;
    let genesis = block_hash(chain.first().context("missing genesis")?)?;
    let tip = block_hash(chain.last().context("missing tip")?)?;
    let index = match kind {
        "block" => chain.iter().position(|block| block == value),
        "tx" => chain.iter().enumerate().skip(1).find_map(|(i, block)| {
            let txs = block["transactions"].as_array()?;
            txs.iter().skip(1).any(|tx| tx == value).then_some(i)
        }),
        _ => bail!("expected tx or block"),
    };
    Ok(View {
        genesis: genesis.to_owned(),
        tip_hash: tip.to_owned(),
        height: chain.len() - 1,
        block_hash: index
            .map(|i| block_hash(&chain[i]).map(str::to_owned))
            .transpose()?,
        block_height: index,
        depth: index.map(|i| chain.len() - i),
    })
}

pub(super) fn ack(book: &Book, kind: &str, value: &Value) -> Result<(u16, Value)> {
    let id = identifier(kind, value)?;
    let v = view(book, kind, value)?;
    let (code, status, reason) = match (kind, v.block_height) {
        ("block", Some(_)) => (200, "selected", "현재 선택한 사슬에 있는 블록입니다."),
        ("block", None) => (409, "not_selected", "현재 선택한 사슬에 없는 블록입니다."),
        ("tx", Some(_)) => (200, "included", "현재 사슬에 포함된 거래입니다."),
        ("tx", None) if book.pending.contains(value) => (
            202,
            "pending",
            "대기열에만 있습니다. 아직 사슬에 포함되지 않았습니다.",
        ),
        ("tx", None) => (409, "absent", "현재 사슬과 대기열에 없는 거래입니다."),
        _ => bail!("expected tx or block"),
    };
    Ok((
        code,
        json!({
            "ok": code == 200 || code == 202,
            "reason": reason,
            "ack": {
                "snapshot": {
                    "genesis": v.genesis, "tip_hash": v.tip_hash, "height": v.height
                },
                "item": {
                    "kind": kind, "id": id, "status": status,
                    "block_hash": v.block_hash, "height": v.block_height, "depth": v.depth
                },
                "finality": "none"
            }
        }),
    ))
}

enum History {
    Never,
    Included(String),
    Out,
}

pub(super) struct Watch {
    peer: SocketAddr,
    kind: String,
    value: Value,
    id: String,
    sent: bool,
    anchor: Option<(Config, Value)>,
    history: History,
}

impl Watch {
    pub(super) fn new(peer: SocketAddr, kind: &str, value: &Value) -> Result<Self> {
        ensure!(
            peer.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) && peer.port() != 0,
            "numeric loopback peer required"
        );
        let id = identifier(kind, value)?;
        encode(value)?;
        Ok(Self {
            peer,
            kind: kind.to_owned(),
            value: value.clone(),
            id,
            sent: false,
            anchor: None,
            history: History::Never,
        })
    }

    fn pinned(&self, local: &HttpNode) -> Result<(Config, Value)> {
        let data = local.state()?;
        local.ensure_running()?;
        ensure!(
            self.peer != local.addr() && data.peers.contains(&self.peer),
            "peer is not pinned"
        );
        let book = &data.node.book;
        let genesis = book.chain.first().context("missing local genesis")?;
        if let Some((cfg, original)) = &self.anchor {
            ensure!(
                &book.cfg == cfg && genesis == original,
                "local ledger changed"
            );
        }
        Ok((book.cfg.clone(), genesis.clone()))
    }

    // Only return known labels. Even a consistent acknowledgment is unverified.
    fn claim(&self, code: u16, body: &Value) -> Result<&'static str> {
        let ok = body["ok"].as_bool().context("missing ok")?;
        if let Some(reason) = body.get("reason") {
            ensure!(reason.is_string(), "invalid reason");
        }
        let Some(ack) = body.get("ack") else {
            return match (code, ok) {
                (200, true) => Ok("legacy_ok"),
                (400, false) => Ok("rejected"),
                _ => bail!("unrecognized response"),
            };
        };
        fields(body, &["ok", "reason", "ack"])?;
        fields(ack, &["snapshot", "item", "finality"])?;
        ensure!(ack["finality"] == "none", "invalid finality");
        let snap = &ack["snapshot"];
        let item = &ack["item"];
        fields(snap, &["genesis", "tip_hash", "height"])?;
        fields(
            item,
            &["kind", "id", "status", "block_hash", "height", "depth"],
        )?;
        ensure!(
            text(item, "kind")? == self.kind && text(item, "id")? == self.id,
            "different item"
        );
        let genesis = block_hash(&self.anchor.as_ref().context("missing anchor")?.1)?;
        let tip = text(snap, "tip_hash")?;
        let height = number(snap, "height")?;
        ensure!(
            text(snap, "genesis")? == genesis && lower_hex(tip, 64),
            "invalid snapshot"
        );
        ensure!(
            height < MAX_BLOCKS as u64 && (height == 0) == (tip == genesis),
            "invalid snapshot height"
        );
        let label = match (self.kind.as_str(), code, ok, text(item, "status")?) {
            ("tx", 200, true, "included") => "included",
            ("block", 200, true, "selected") => "selected",
            ("tx", 202, true, "pending") => "pending",
            ("tx", 409, false, "absent") => "absent",
            ("block", 409, false, "not_selected") => "not_selected",
            _ => bail!("inconsistent acknowledgment"),
        };
        if code == 200 {
            let at = number(item, "height")?;
            let hash = text(item, "block_hash")?;
            ensure!(at <= height && lower_hex(hash, 64), "invalid inclusion");
            ensure!(number(item, "depth")? == height - at + 1, "invalid depth");
            ensure!(
                (at == height) == (hash == tip) && (at == 0) == (hash == genesis),
                "inconsistent block hash"
            );
            if self.kind == "block" {
                ensure!(
                    hash == self.id && at == number(&self.value, "index")?,
                    "different block"
                );
            } else {
                ensure!(at > 0, "transaction in genesis");
            }
        } else {
            ensure!(
                ["block_hash", "height", "depth"]
                    .iter()
                    .all(|k| item[*k].is_null()),
                "unexpected inclusion fields"
            );
        }
        Ok(label)
    }

    fn fetch(&self, local: &HttpNode) -> Result<View> {
        let (cfg, genesis) = self.pinned(local)?;
        let response = transport::request(self.peer, "/chain", None);
        self.pinned(local)?;
        let (code, mut body) = response?;
        ensure!(
            code == 200 && body["ok"].as_bool() == Some(true),
            "invalid chain reply"
        );
        let Value::Array(chain) = body.get_mut("chain").context("missing chain")?.take() else {
            bail!("chain must be an array");
        };
        ensure!(
            (1..=MAX_BLOCKS).contains(&chain.len()),
            "invalid chain length"
        );
        ensure!(chain.first() == Some(&genesis), "different genesis");
        for (index, block) in chain.iter().enumerate() {
            ensure!(
                engine::check_http_block(block, &cfg)? == index,
                "wrong block index"
            );
        }
        // Replay independently even when the peer is behind or tied.
        let remote = Book {
            cfg,
            chain,
            pending: Vec::new(),
        };
        remote.replay()?;
        let snapshot = view(&remote, &self.kind, &self.value)?;
        self.pinned(local)?;
        Ok(snapshot)
    }

    fn report(&mut self, local: &HttpNode, http: Option<u16>, claim: Option<&str>) -> Value {
        let snapshot = self.fetch(local).ok();
        let v = snapshot.as_ref();
        let (observed, event) = match v {
            None => ("unknown", "unknown"),
            Some(v) => match &v.block_hash {
                Some(hash) => {
                    let event = match &self.history {
                        History::Never => "first_inclusion",
                        History::Included(old) if old == hash => "stable",
                        History::Included(_) | History::Out => "reincluded",
                    };
                    self.history = History::Included(hash.clone());
                    ("included", event)
                }
                None if matches!(self.history, History::Included(_)) => {
                    self.history = History::Out;
                    ("absent", "reorged_out")
                }
                None => ("absent", "absent"),
            },
        };
        json!({
            "http": http, "claim": claim, "observed": observed, "event": event,
            "kind": self.kind, "id": self.id,
            "genesis": v.map(|s| &s.genesis), "tip_hash": v.map(|s| &s.tip_hash),
            "height": v.map(|s| s.height), "block_hash": v.and_then(|s| s.block_hash.as_ref()),
            "block_height": v.and_then(|s| s.block_height), "depth": v.and_then(|s| s.depth),
            "finality": "none"
        })
    }

    pub(super) fn send(&mut self, local: &HttpNode) -> Result<Value> {
        ensure!(!self.sent, "already submitted");
        let wrapper;
        let (path, body) = if self.kind == "block" {
            wrapper = json!({"block": self.value, "sender": url(local.addr())});
            ("/block", &wrapper)
        } else {
            ("/tx", &self.value)
        };
        self.anchor = Some(self.pinned(local)?);
        self.sent = true;
        let (http, claim) = match transport::request(self.peer, path, Some(body)) {
            Ok((code, reply)) => (
                Some(code),
                Some(self.claim(code, &reply).unwrap_or("unknown")),
            ),
            Err(_) => (None, None),
        };
        Ok(self.report(local, http, claim))
    }

    pub(super) fn read(&mut self, local: &HttpNode) -> Result<Value> {
        if self.anchor.is_none() {
            self.anchor = Some(self.pinned(local)?);
        }
        Ok(self.report(local, None, None))
    }
}
