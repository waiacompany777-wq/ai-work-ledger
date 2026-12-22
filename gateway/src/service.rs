use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode as Status, Uri, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Write},
    path::Path,
    process::{ExitCode, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::{Child, Command},
    sync::{Mutex, Notify},
    time::timeout,
};

// Match the child parser, including duplicate keys inside nested objects.
#[allow(dead_code)]
mod strict {
    include!("../../chat/src/strict.rs");
}

const SESSION: &str = "mcp-session-id";
const VERSION: &str = "mcp-protocol-version";
const PIPE_LIMIT: u64 = 8 << 20;
const RPC_LIMIT: usize = 16384;
const RESPONSE_LIMIT: usize = 8 << 20;

pub enum Mode {
    Https,
    #[cfg(test)]
    Synthetic,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Renewal {
    #[default]
    Pinned,
    Latest,
}

impl<'de> Deserialize<'de> for Renewal {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match String::deserialize(d)?.as_str() {
            "authoritative_latest" => Ok(Self::Latest),
            _ => Err(serde::de::Error::custom("unknown renewal mode")),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    renewal: Renewal,
    root: String,
    #[serde(rename = "expectedMe")]
    expected_me: String,
    #[serde(rename = "expectedPeer")]
    expected_peer: String,
    subject: String,
    grant: String,
    ledger: String,
    scope: String,
    expires_at: u64,
    iss: String,
    sub: String,
    grant_id: String,
    resource: String,
    client_id: String,
    required_scopes: Vec<String>,
    introspection_url: String,
    introspection_client_id: String,
    introspection_client_secret: String,
}

// Derived structs can otherwise also deserialize positional JSON arrays.
fn object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, ()> {
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(());
    }
    serde_json::from_slice(bytes).map_err(|_| ())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_secs())
}

fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_scopes(mode: &str, scopes: &[&str]) -> bool {
    match mode {
        "read" => scopes == ["awl.read"],
        "write" => scopes == ["awl.read", "awl.write"] || scopes == ["awl.write", "awl.read"],
        _ => false,
    }
}

fn https(s: &str) -> bool {
    s.starts_with("https://")
        && !s.contains(['@', '\\', '?', '#'])
        && s.bytes().all(|b| b.is_ascii_graphic())
        && Url::parse(s).is_ok_and(|u| u.has_host() && u.scheme() == "https" && u.port() != Some(0))
}

impl Config {
    fn valid(&self, mode: Mode) -> bool {
        let endpoint = match mode {
            Mode::Https => https(&self.introspection_url),
            #[cfg(test)]
            Mode::Synthetic => Url::parse(&self.introspection_url).is_ok_and(|u| {
                u.port_or_known_default().is_some_and(|p| {
                    p != 0 && self.introspection_url == format!("http://127.0.0.1:{p}/introspect")
                })
            }),
        };
        endpoint
            && https(&self.iss)
            && https(&self.resource)
            && Url::parse(&self.resource)
                .is_ok_and(|u| self.resource == format!("{}/mcp", u.origin().ascii_serialization()))
            && [
                &self.sub,
                &self.grant_id,
                &self.client_id,
                &self.introspection_client_id,
                &self.introspection_client_secret,
            ]
            .iter()
            .all(|v| !v.trim().is_empty() && !v.contains(char::is_control))
            && Path::new(&self.root).is_absolute()
            && hex(&self.expected_me, 128)
            && hex(&self.expected_peer, 128)
            && self.expected_me != self.expected_peer
            && [&self.subject, &self.grant, &self.ledger].iter().all(|s| {
                (1..=96).contains(&s.len())
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
            && self.expires_at > now()
            && valid_scopes(
                &self.scope,
                &self
                    .required_scopes
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
            )
    }

    fn bootstrap(&self, bearer: &str) -> Value {
        json!({"root":self.root,"expectedMe":self.expected_me,"expectedPeer":self.expected_peer,
            "subject":self.subject,"grant":self.grant,"ledger":self.ledger,
            "scope":self.scope,"expires_at":self.expires_at,"bearer":bearer})
    }

    fn origin(&self) -> &str {
        self.resource.strip_suffix("/mcp").unwrap_or("")
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    Single(String),
    List(Vec<String>),
}

#[derive(Deserialize)]
struct Claims {
    active: bool,
    exp: u64,
    iss: String,
    sub: String,
    grant_id: String,
    aud: Audience,
    client_id: String,
    scope: String,
    nbf: Option<u64>,
}

fn http_client() -> Result<Client, ()> {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .http1_only()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|_| ())
}

async fn limited(mut r: reqwest::Response, limit: usize) -> Result<Vec<u8>, ()> {
    let mut data = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|_| ())? {
        if chunk.len() > limit - data.len() {
            return Err(());
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

fn one<'a>(h: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let values = h.get_all(name);
    let mut it = values.iter();
    let v = it.next().map(|v| v.to_str().map_err(|_| ())).transpose()?;
    if it.next().is_some() {
        return Err(());
    }
    Ok(v)
}

fn json_type(h: &HeaderMap) -> bool {
    one(h, "content-type").ok().flatten().is_some_and(|s| {
        s.split(';')
            .next()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
    })
}

fn form_component(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[derive(Deserialize)]
struct Generations {
    token_generation: std::num::NonZeroU64,
    grant_generation: std::num::NonZeroU64,
    // Missing is permitted. Explicit null is not a timestamp.
    #[serde(default, rename = "nbf")]
    _nbf: u64,
}

async fn authorize(
    client: &Client,
    c: &Config,
    token: &str,
    high_water: &mut u64,
) -> Result<Option<u64>, Status> {
    let unauthorized = Status::UNAUTHORIZED;
    let r = client
        .post(&c.introspection_url)
        .basic_auth(
            form_component(&c.introspection_client_id),
            Some(form_component(&c.introspection_client_secret)),
        )
        .form(&[("token", token), ("token_type_hint", "access_token")])
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| unauthorized)?;
    if r.status() != Status::OK || !json_type(r.headers()) {
        return Err(unauthorized);
    }
    let body = limited(r, 65536).await.map_err(|_| unauthorized)?;
    check_claims(c, &body, high_water)
}

fn check_claims(c: &Config, body: &[u8], high_water: &mut u64) -> Result<Option<u64>, Status> {
    let unauthorized = Status::UNAUTHORIZED;
    let a: Claims = object(body).map_err(|_| unauthorized)?;
    let t = now();
    let audience_ok = match a.aud {
        Audience::Single(v) => v == c.resource,
        Audience::List(v) => v.len() == 1 && v[0] == c.resource,
    };
    if !a.active
        || t >= a.exp
        || t >= c.expires_at
        || a.nbf.is_some_and(|n| n > t)
        || !audience_ok
        || a.iss != c.iss
        || a.sub != c.sub
        || a.grant_id != c.grant_id
        || a.client_id != c.client_id
    {
        return Err(unauthorized);
    }
    let mut scopes = a.scope.split(' ').collect::<Vec<_>>();
    let generations = if c.renewal == Renewal::Latest {
        if let Some(i) = scopes.iter().position(|&s| s == "offline_access") {
            scopes.remove(i);
        }
        // Decode from the original bytes, never from a map that lost duplicate keys.
        Some(object::<Generations>(body).map_err(|_| unauthorized)?)
    } else {
        None
    };
    if !valid_scopes(&c.scope, &scopes) {
        return Err(Status::FORBIDDEN);
    }
    let Some(gens) = generations else {
        return Ok(None);
    };
    // A valid, stale access token can still reveal a newer grant, including
    // on a denied approval. Never lower this floor or use it as a binding.
    let latest = gens.grant_generation.get();
    *high_water = (*high_water).max(latest);
    if latest < *high_water || gens.token_generation.get() != latest {
        return Err(unauthorized);
    }
    Ok(Some(latest))
}

struct Binding {
    token: String,
    generation: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StateOfGate {
    Open,
    Draining, // Only the already requested stop may use the pipe.
    Closed,
}

struct Gate {
    binding: Option<Binding>,
    high_water: u64,
    state: StateOfGate,
    console: Option<ChildConsole>,
}

impl Gate {
    fn new(console: ChildConsole) -> Self {
        Self {
            binding: None,
            high_water: 0,
            state: StateOfGate::Open,
            console: Some(console),
        }
    }
}

struct Gateway {
    stopping: AtomicBool,
    failed: Notify,
    config: Config,
    client: Client,
    localhost: String,
    child_url: String,
    bearer: String,
    gate: Mutex<Gate>,
}

// Closed before the first poll that can reach the child. Only an explicit
// confirmation can change that. Cancellation just wakes the process owner.
struct Flight<'a> {
    gateway: &'a Gateway,
    gate: &'a mut Gate,
}

impl Flight<'_> {
    fn confirmed(self) {
        self.gate.state = if self.gateway.stopping.load(Ordering::SeqCst) {
            StateOfGate::Draining
        } else {
            StateOfGate::Open
        };
    }
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        if self.gate.state == StateOfGate::Closed {
            self.gateway.failed.notify_one();
        }
    }
}

impl Gateway {
    fn begin<'a>(&'a self, gate: &'a mut Gate) -> Flight<'a> {
        gate.state = StateOfGate::Closed;
        Flight {
            gateway: self,
            gate,
        }
    }

    fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    async fn bind(&self, gate: &mut Gate, token: &str) -> Result<(), Status> {
        let denied = Status::UNAUTHORIZED;
        if self.stopping() || gate.state != StateOfGate::Open {
            return Err(denied);
        }
        if self.config.renewal == Renewal::Pinned
            && gate.binding.as_ref().is_some_and(|b| b.token != token)
        {
            return Err(denied);
        }
        let generation = authorize(&self.client, &self.config, token, &mut gate.high_water).await?;
        if self.stopping() {
            return Err(denied);
        }
        if let Some(bound) = &gate.binding {
            if bound.token == token {
                return (bound.generation == generation).then_some(()).ok_or(denied);
            }
            if !matches!((bound.generation, generation), (Some(old), Some(new)) if new > old) {
                return Err(denied);
            }
            let flight = self.begin(gate);
            reset(flight.gate.console.as_mut().ok_or(Status::BAD_GATEWAY)?)
                .await
                .map_err(|_| Status::BAD_GATEWAY)?;
            let checked = authorize(
                &self.client,
                &self.config,
                token,
                &mut flight.gate.high_water,
            )
            .await?;
            if checked != generation {
                return Err(denied);
            }
            flight.gate.binding = Some(Binding {
                token: token.to_owned(),
                generation,
            });
            flight.confirmed();
        } else {
            gate.binding = Some(Binding {
                token: token.to_owned(),
                generation,
            });
        }
        Ok(())
    }

    fn deny(&self, status: Status) -> Response {
        let mut r = status.into_response();
        if status == Status::UNAUTHORIZED || status == Status::FORBIDDEN {
            let extra = if status == Status::FORBIDDEN {
                format!(
                    ", error=\"insufficient_scope\", scope=\"{}\"",
                    self.config.required_scopes.join(" ")
                )
            } else {
                String::new()
            };
            let value = format!(
                "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\"{extra}",
                self.config.origin()
            );
            if let Ok(value) = HeaderValue::from_str(&value) {
                r.headers_mut().insert(header::WWW_AUTHENTICATE, value);
            }
        }
        r
    }

    fn valid_host(&self, h: &HeaderMap) -> bool {
        matches!(one(h,"host"),Ok(Some(host)) if host==self.localhost || Some(host)==self.config.origin().strip_prefix("https://"))
            && match one(h, "origin") {
                Ok(None) => true,
                Ok(Some(v)) => v == self.config.origin(),
                Err(_) => false,
            }
    }

    async fn forward(
        &self,
        method: Method,
        h: &HeaderMap,
        data: Bytes,
    ) -> Result<Response, Status> {
        let bad = Status::BAD_REQUEST;
        let unauth = Status::UNAUTHORIZED;
        if !self.valid_host(h) {
            return Err(Status::FORBIDDEN);
        }
        let token = one(h, "authorization")
            .map_err(|_| unauth)?
            .and_then(bearer)
            .ok_or(unauth)?;
        let session = one(h, SESSION).map_err(|_| bad)?;
        let version = one(h, VERSION).map_err(|_| bad)?;
        if session.is_some_and(|s| !valid_session(s))
            || version.is_some_and(|v| !matches!(v, "2025-11-25" | "2025-06-18" | "2025-03-26"))
            || h.contains_key(header::CONTENT_ENCODING)
            || h.get_all(header::ACCEPT).iter().count() > 1
            || one(h, "content-type").is_err()
            || h.get_all(header::CONNECTION).iter().any(|v| {
                v.to_str().map_or(true, |s| {
                    s.split(',').any(|k| {
                        !matches!(
                            k.trim().to_ascii_lowercase().as_str(),
                            "close" | "keep-alive"
                        )
                    })
                })
            })
        {
            return Err(bad);
        }
        let delete = method == Method::DELETE;
        if delete {
            if !data.is_empty() || session.is_none() {
                return Err(bad);
            }
        } else if !json_type(h) {
            return Err(Status::UNSUPPORTED_MEDIA_TYPE);
        }
        let expected = (self.config.renewal == Renewal::Latest)
            .then(|| Expected::new(&data, session.is_some()));
        let mut req = self
            .client
            .request(method, &self.child_url)
            .bearer_auth(&self.bearer)
            .header(header::ACCEPT, "application/json, text/event-stream");
        if let Some(s) = session {
            req = req.header(SESSION, s)
        }
        if let Some(v) = version {
            req = req.header(VERSION, v)
        }
        req = req.header(header::CONTENT_TYPE, "application/json");
        if delete {
            req = req.header(header::CONTENT_LENGTH, "0");
        } else {
            req = req.body(data);
        }
        // Keep the same lock through authorization and the child response.
        let mut gate = self.gate.lock().await;
        self.bind(&mut gate, token).await?;
        if self.stopping() {
            return Err(unauth);
        }
        let latest = self.config.renewal == Renewal::Latest;
        let flight = latest.then(|| self.begin(&mut gate));
        let r = req.send().await.map_err(|_| Status::BAD_GATEWAY)?;
        let response = filtered_response(r, delete, expected.as_ref(), &self.bearer).await?;
        if let Some(flight) = flight {
            flight.confirmed();
        }
        Ok(response)
    }
}

fn bearer(v: &str) -> Option<&str> {
    let (scheme, token) = v.split_once(' ')?;
    let raw = token.trim_end_matches('=');
    (scheme.eq_ignore_ascii_case("Bearer")
        && token.len() <= 8192
        && !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b)))
    .then_some(token)
}

fn valid_session(s: &str) -> bool {
    (1..=256).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

struct Expected {
    id: Value,
    method: String,
    session: bool,
}

impl Expected {
    fn new(data: &[u8], session: bool) -> Self {
        let mut request = strict::parse(data).unwrap_or(Value::Null);
        Self {
            method: request["method"].as_str().unwrap_or_default().to_owned(),
            id: request
                .get_mut("id")
                .map(Value::take)
                .unwrap_or(Value::Null),
            session,
        }
    }

    fn rpc(&self, v: &Value, new_session: bool) -> bool {
        let id = &v["id"];
        if v["jsonrpc"] != "2.0"
            || id != &self.id
            || !(id.is_string() || id.is_i64() || id.is_u64())
        {
            return false;
        }
        if v.get("error").is_some() {
            return !new_session && rpc_error(v);
        }
        if !strict::fields(v, &["jsonrpc", "id", "result"], &[]) {
            return false;
        }
        let result = &v["result"];
        match self.method.as_str() {
            "initialize" => {
                !self.session
                    && new_session
                    && strict::fields(
                        result,
                        &["protocolVersion", "capabilities", "serverInfo"],
                        &["instructions"],
                    )
                    && matches!(
                        result["protocolVersion"].as_str(),
                        Some("2025-11-25" | "2025-06-18" | "2025-03-26")
                    )
                    && result["capabilities"].is_object()
                    && result["serverInfo"].is_object()
            }
            "ping" => !new_session && self.session && result == &json!({}),
            "tools/list" => {
                !new_session
                    && self.session
                    && strict::fields(result, &["tools"], &[])
                    && result["tools"].is_array()
            }
            "tools/call" => {
                !new_session
                    && self.session
                    && strict::fields(result, &["isError", "content"], &[])
                    && result["isError"].is_boolean()
                    && result["content"].as_array().is_some_and(|items| {
                        items.len() == 1
                            && strict::fields(&items[0], &["type", "text"], &[])
                            && items[0]["type"] == "text"
                            && items[0]["text"].is_string()
                    })
            }
            _ => false,
        }
    }
}

fn rpc_error(v: &Value) -> bool {
    strict::fields(v, &["jsonrpc", "id", "error"], &[])
        && v["jsonrpc"] == "2.0"
        && strict::fields(&v["error"], &["code", "message"], &["data"])
        && v["error"]["code"].is_i64()
        && v["error"]["message"].is_string()
}

// The only credential sent to the child is the internal bearer. Never pass
// it back as a session or in a success body, including encoded tool output.
fn public_data(v: &Value, internal: &str) -> bool {
    match v {
        Value::String(s) => !s.contains(internal),
        Value::Array(a) => a.iter().all(|v| public_data(v, internal)),
        Value::Object(m) => m.iter().all(|(k, v)| {
            !matches!(
                k.as_str(),
                "ticket"
                    | "pending"
                    | "outbox"
                    | "packet"
                    | "bearer"
                    | "access_token"
                    | "refresh_token"
                    | "introspection_client_secret"
            ) && !k.contains(internal)
                && public_data(v, internal)
        }),
        _ => true,
    }
}

// Ok includes verified child rejections. Err carries a public status but
// never authorizes another child operation in renewal mode.
async fn filtered_response(
    r: reqwest::Response,
    delete: bool,
    expected: Option<&Expected>,
    internal: &str,
) -> Result<Response, Status> {
    let failed = Status::BAD_GATEWAY;
    let status = r.status();
    if !status.is_success() && expected.is_none() {
        return Err(match status {
            Status::BAD_REQUEST
            | Status::NOT_FOUND
            | Status::METHOD_NOT_ALLOWED
            | Status::CONFLICT
            | Status::PAYLOAD_TOO_LARGE
            | Status::UNSUPPORTED_MEDIA_TYPE
            | Status::TOO_MANY_REQUESTS => status,
            Status::FORBIDDEN | Status::UNAUTHORIZED => Status::FORBIDDEN,
            _ => failed,
        });
    }
    let h = r.headers();
    let session = one(h, SESSION).map_err(|_| failed)?.map(str::to_owned);
    if (expected.is_some() && h.contains_key(header::CONTENT_ENCODING))
        || session
            .as_deref()
            .is_some_and(|s| !valid_session(s) || s.contains(internal))
        || h.get_all(header::CONNECTION).iter().any(|v| {
            v.to_str().map_or(true, |s| {
                s.split(',').any(|k| k.trim().eq_ignore_ascii_case(SESSION))
            })
        })
    {
        return Err(failed);
    }
    let json = json_type(h);
    let data = limited(r, RESPONSE_LIMIT).await.map_err(|_| failed)?;
    let mut checked = None;
    if let Some(e) = expected {
        let empty = data.is_empty() && session.is_none();
        match status {
            Status::NOT_FOUND if empty && e.session => return Ok(status.into_response()),
            Status::NO_CONTENT if empty && delete => return Ok(status.into_response()),
            Status::ACCEPTED
                if empty
                    && !delete
                    && e.session
                    && e.id.is_null()
                    && e.method.starts_with("notifications/") =>
            {
                return Ok(status.into_response());
            }
            Status::BAD_REQUEST
            | Status::METHOD_NOT_ALLOWED
            | Status::CONFLICT
            | Status::PAYLOAD_TOO_LARGE
            | Status::UNSUPPORTED_MEDIA_TYPE
            | Status::TOO_MANY_REQUESTS
                if empty =>
            {
                return Ok(status.into_response());
            }
            Status::BAD_REQUEST if json && session.is_none() && !delete => {
                let v = strict::parse(&data).ok_or(failed)?;
                if rpc_error(&v) && v["id"].is_null() {
                    return Ok(status.into_response());
                }
                return Err(failed);
            }
            Status::OK if json && !delete => {
                let v = strict::parse(&data).ok_or(failed)?;
                if !e.rpc(&v, session.is_some()) {
                    return Err(failed);
                }
                checked = Some(v);
            }
            Status::FORBIDDEN | Status::UNAUTHORIZED => return Err(Status::FORBIDDEN),
            _ => return Err(failed),
        }
    }
    let mut out = if data.is_empty() && (status == Status::ACCEPTED || delete) {
        status.into_response()
    } else if json && status != Status::NO_CONTENT {
        let v: Value = match checked {
            Some(v) => v,
            None => object(&data).map_err(|_| failed)?,
        };
        if delete && v == json!({"ok":true}) {
            return Ok((status, Json(v)).into_response());
        }
        if v["jsonrpc"] != "2.0" {
            return Err(failed);
        }
        if v.get("error").is_some() {
            (status,Json(json!({"jsonrpc":"2.0","id":v["id"],"error":{"code":-32603,"message":"rejected"}}))).into_response()
        } else if !v["result"].is_object() {
            return Err(failed);
        } else if v["result"]["isError"] == true {
            (
                status,
                Json(
                    json!({"jsonrpc":"2.0","id":v["id"],"result":{"isError":true,
                "content":[{"type":"text","text":"rejected"}]}}),
                ),
            )
                .into_response()
        } else {
            if expected.is_some() {
                if !public_data(&v, internal) {
                    return Err(failed);
                }
                if let Some(text) = v["result"]["content"][0]["text"].as_str() {
                    let payload = strict::parse(text.as_bytes()).ok_or(failed)?;
                    if !public_data(&payload, internal) || payload.get("ok").is_some() {
                        return Err(failed);
                    }
                }
            }
            (
                status,
                [(header::CONTENT_TYPE, "application/json")],
                Body::from(data),
            )
                .into_response()
        }
    } else {
        return Err(failed);
    };
    if let Some(s) = session {
        out.headers_mut()
            .insert(SESSION, HeaderValue::from_str(&s).map_err(|_| failed)?);
    }
    Ok(out)
}

async fn mcp(
    State(g): State<Arc<Gateway>>,
    uri: Uri,
    method: Method,
    h: HeaderMap,
    data: Bytes,
) -> Response {
    if uri.query().is_some() {
        return Status::BAD_REQUEST.into_response();
    }
    g.forward(method, &h, data)
        .await
        .unwrap_or_else(|status| g.deny(status))
}

async fn metadata(
    State(g): State<Arc<Gateway>>,
    uri: Uri,
    method: Method,
    h: HeaderMap,
) -> Response {
    if method != Method::GET {
        return Status::METHOD_NOT_ALLOWED.into_response();
    }
    if uri.query().is_some() || !g.valid_host(&h) {
        return Status::BAD_REQUEST.into_response();
    }
    Json(
        json!({"resource":g.config.resource,"authorization_servers":[g.config.iss],
        "scopes_supported":g.config.required_scopes}),
    )
    .into_response()
}

fn router(g: Arc<Gateway>) -> Router {
    Router::new()
        .route("/.well-known/oauth-protected-resource/mcp", get(metadata))
        .route("/mcp", post(mcp).delete(mcp))
        .layer(DefaultBodyLimit::max(RPC_LIMIT))
        .layer(axum::middleware::map_response(
            |mut r: Response| async move {
                r.headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                r
            },
        ))
        .with_state(g)
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Admin {
    Pending {},
    Approve { ticket: String },
    Outbox {},
    Wrap { id: String },
    Accept { packet: String },
    Revoke {},
    Shutdown {},
}

fn rejected() -> Value {
    json!({"ok":false,"error":"rejected"})
}

struct Console<W, R> {
    input: W,
    output: BufReader<R>,
}

impl<W: tokio::io::AsyncWrite + Unpin, R: tokio::io::AsyncRead + Unpin> Console<W, R> {
    async fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, ()> {
        let mut line = Vec::new();
        timeout(Duration::from_secs(60), async {
            self.input.write_all(request).await?;
            self.input.write_all(b"\n").await?;
            self.input.flush().await?;
            (&mut self.output)
                .take(PIPE_LIMIT)
                .read_until(b'\n', &mut line)
                .await
        })
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
        if !line.ends_with(b"\n") {
            return Err(());
        }
        Ok(line)
    }
}

type ChildConsole = Console<
    Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
    Box<dyn tokio::io::AsyncRead + Unpin + Send>,
>;

fn random_hex() -> Result<String, ()> {
    let mut rnd = [0u8; 32];
    getrandom::fill(&mut rnd).map_err(|_| ())?;
    Ok(rnd.iter().map(|b| format!("{b:02x}")).collect())
}

async fn reset(console: &mut ChildConsole) -> Result<(), ()> {
    let nonce = random_hex()?;
    let request = json!({"op":"reset_ephemeral","nonce":nonce});
    let bytes = serde_json::to_vec(&request).map_err(|_| ())?;
    let reply = console.exchange(&bytes).await?;
    let expected = json!({"ok":true,"op":"reset_ephemeral","nonce":nonce});
    (strict::parse(&reply).as_ref() == Some(&expected))
        .then_some(())
        .ok_or(())
}

fn admin_success(cmd: &Admin, v: &Value) -> bool {
    use strict::fields;
    let id = |v: &Value| v.as_str().is_some_and(|s| hex(s, 64));
    if v["ok"] != true {
        return false;
    }
    match cmd {
        Admin::Approve { .. } => {
            fields(v, &["ok", "id", "event", "replayed"], &[])
                && id(&v["id"])
                && id(&v["event"])
                && v["replayed"].is_boolean()
        }
        Admin::Accept { .. } => fields(v, &["ok", "event"], &[]) && id(&v["event"]),
        Admin::Pending {} => {
            fields(v, &["ok", "pending"], &[])
                && v["pending"].as_array().is_some_and(|items| {
                    items.iter().all(|d| {
                        id(&d["ticket"])
                            && d["request"].is_object()
                            && d["expires_at"].is_u64()
                            && d["grant_expires_at"].is_u64()
                    })
                })
        }
        Admin::Outbox {} => {
            fields(v, &["ok", "events", "outbox"], &[])
                && v["events"].is_u64()
                && v["outbox"]
                    .as_array()
                    .is_some_and(|items| items.iter().all(id))
        }
        Admin::Wrap { .. } => {
            fields(v, &["ok", "packet"], &[]) && v["packet"].as_str().is_some_and(|s| !s.is_empty())
        }
        Admin::Revoke {} => v == &json!({"ok":true,"revoked":true}),
        Admin::Shutdown {} => v == &json!({"ok":true}),
    }
}

impl Gateway {
    async fn command(&self, line: &[u8]) -> Result<(Value, bool), ()> {
        let Ok(cmd) = object::<Admin>(line) else {
            return Ok((rejected(), false));
        };
        let stop = matches!(cmd, Admin::Revoke {} | Admin::Shutdown {});
        if stop && self.stopping.swap(true, Ordering::SeqCst) {
            return Err(());
        }
        let mut gate = self.gate.lock().await;
        self.command_locked(&mut gate, &cmd, stop).await
    }

    async fn command_locked(
        &self,
        gate: &mut Gate,
        cmd: &Admin,
        stop: bool,
    ) -> Result<(Value, bool), ()> {
        if gate.state == StateOfGate::Closed {
            return Err(());
        }
        if !stop && (self.stopping() || self.config.scope != "write") {
            return Ok((rejected(), false));
        }
        let bytes = serde_json::to_vec(cmd).map_err(|_| ())?;
        if let Admin::Approve { ticket } = cmd {
            let Some(bound) = &gate.binding else {
                return Ok((rejected(), false));
            };
            if !hex(ticket, 64)
                || authorize(
                    &self.client,
                    &self.config,
                    &bound.token,
                    &mut gate.high_water,
                )
                .await
                    != Ok(bound.generation)
                || self.stopping()
            {
                return Ok((rejected(), false));
            }
        }
        let flight = self.begin(gate);
        let reply = flight
            .gate
            .console
            .as_mut()
            .ok_or(())?
            .exchange(&bytes)
            .await?;
        let v = strict::parse(&reply).ok_or(())?;
        if stop {
            return admin_success(cmd, &v).then_some((v, true)).ok_or(());
        }
        let latest = self.config.renewal == Renewal::Latest;
        if (latest && v == json!({"ok":false,"error":"not_executed"}))
            || (!latest && v["ok"] == false)
        {
            flight.confirmed();
            return Ok((rejected(), false));
        }
        if v["ok"] != true || (latest && !admin_success(cmd, &v)) {
            return Err(());
        }
        flight.confirmed();
        Ok((v, false))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    ok: bool,
    port: u16,
}

async fn handshake(c: &Config, bearer: &str, console: &mut ChildConsole) -> Result<Ready, ()> {
    let boot = serde_json::to_vec(&c.bootstrap(bearer)).map_err(|_| ())?;
    let ready: Ready = object(&console.exchange(&boot).await?)?;
    if !ready.ok || ready.port == 0 {
        return Err(());
    }
    if c.renewal == Renewal::Latest {
        reset(console).await?;
    }
    Ok(ready)
}

async fn start(c: Config, mode: Mode) -> Result<(Child, TcpListener, Arc<Gateway>), ()> {
    if !c.valid(mode) {
        return Err(());
    }
    let client = http_client()?;
    let bearer = random_hex()?;
    let path = std::env::current_exe()
        .map_err(|_| ())?
        .with_file_name("awl-chat");
    let mut child = Command::new(path)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| ())?;
    let mut console = ChildConsole {
        input: Box::new(child.stdin.take().ok_or(())?),
        output: BufReader::new(Box::new(child.stdout.take().ok_or(())?)),
    };
    let ready = handshake(&c, &bearer, &mut console).await?;
    if child.try_wait().map_err(|_| ())?.is_some() || now() >= c.expires_at {
        return Err(());
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|_| ())?;
    let g = Gateway {
        config: c,
        client,
        localhost: listener.local_addr().map_err(|_| ())?.to_string(),
        child_url: format!("http://127.0.0.1:{}/mcp", ready.port),
        bearer,
        gate: Mutex::new(Gate::new(console)),
        stopping: AtomicBool::new(false),
        failed: Notify::new(),
    };
    Ok((child, listener, Arc::new(g)))
}

fn emit(v: &Value) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{v}")?;
    out.flush()
}

fn read_line() -> Option<Vec<u8>> {
    let mut line = Vec::new();
    std::io::Read::take(io::stdin().lock(), PIPE_LIMIT)
        .read_until(b'\n', &mut line)
        .ok()?;
    line.ends_with(b"\n").then_some(line)
}

async fn launch(mode: Mode) -> Result<(Child, TcpListener, Arc<Gateway>), ()> {
    if matches!(mode, Mode::Https) && std::env::args_os().len() != 1 {
        return Err(());
    }
    let config = object(&read_line().ok_or(())?)?;
    start(config, mode).await
}

pub async fn run(mode: Mode) -> ExitCode {
    let Ok((mut child, listener, g)) = launch(mode).await else {
        let _ = emit(&json!({"ok":false,"error":"startup"}));
        return ExitCode::FAILURE;
    };
    let Ok(addr) = listener.local_addr() else {
        return ExitCode::FAILURE;
    };
    let app = router(g.clone());
    let mut server = tokio::spawn(async move { axum::serve(listener, app).await });
    if emit(&json!({"ok":true,"port":addr.port()})).is_err() {
        return ExitCode::FAILURE;
    }
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    std::thread::spawn(move || {
        while let Some(line) = read_line() {
            if tx.blocking_send(line).is_err() {
                break;
            }
        }
    });
    let result = loop {
        tokio::select! {
            biased;
            _ = g.failed.notified() => break ExitCode::FAILURE,
            _ = child.wait() => break ExitCode::FAILURE,
            _ = &mut server => break ExitCode::FAILURE,
            msg = rx.recv() => {
                let Some(line)=msg else {break ExitCode::SUCCESS};
                let Ok((reply,stop)) = g.command(&line).await else {
                    let _=emit(&rejected());
                    break ExitCode::FAILURE
                };
                if emit(&reply).is_err() {break ExitCode::FAILURE}
                if stop {break ExitCode::SUCCESS}
            }
        }
    };
    g.stopping.store(true, Ordering::SeqCst);
    server.abort();
    {
        let mut gate = g.gate.lock().await;
        gate.state = StateOfGate::Closed;
        drop(gate.console.take());
    }
    if !matches!(timeout(Duration::from_secs(5),child.wait()).await, Ok(Ok(s)) if s.success()) {
        return ExitCode::FAILURE;
    }
    result
}
