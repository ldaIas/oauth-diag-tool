// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The entries and flows, and how requests to the app's servers find their flow.
//!
//! There are two pools with their own limits. Entries that belong to operations of the app, by
//! an exact match, are in one; everything else that reaches a server is in the other, so that
//! strangers who flood a public server cannot push out what the user did.

use axum::http::HeaderMap;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use super::capture::ServerIdentity;
use super::facts::{self, Facts};
use super::{now_ms, BrowserEnding, EntryKind, FlowKind, FlowStart, Starter, MAX_BODY_BYTES, MAX_ERROR_BYTES, MAX_HEADERS, MAX_HEADER_BYTES, MAX_URL_BYTES};

pub const MAX_APP_ENTRIES: usize = 400;
pub const MAX_APP_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_INBOUND_ENTRIES: usize = 400;
pub const MAX_INBOUND_BYTES: usize = 4 * 1024 * 1024;
const MAX_KEYS_PER_FLOW: usize = 64;
const MAX_AGENTS_PER_FLOW: usize = 8;
/// Requests that only share a client or a server belong together while they follow each other
/// within this time.
const WINDOW_MS: i64 = 60_000;
/// Unmatched requests recorded per server and second, after a first burst.
const RATE_PER_SECOND: f64 = 20.0;
const RATE_BURST: f64 = 100.0;
const MAX_OPEN_PER_SERVER: usize = 32;

/// A body, cut at the size limit.
#[derive(Clone, Default)]
pub struct Body {
    bytes: Vec<u8>,
    truncated: bool,
}

impl Body {
    pub fn push(&mut self, chunk: &[u8]) {
        let room = MAX_BODY_BYTES - self.bytes.len();
        self.truncated |= chunk.len() > room;
        self.bytes.extend_from_slice(&chunk[..chunk.len().min(room)]);
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

#[derive(Clone)]
pub struct Entry {
    pub id: i64,
    pub flow: i64,
    pub kind: EntryKind,
    pub server_id: Option<i64>,
    /// The other side's entry for the same exchange.
    pub pair: Option<i64>,
    pub started_ms: i64,
    pub duration_ms: Option<i64>,
    pub pending: bool,
    pub method: String,
    pub url: String,
    pub request_headers: Vec<(String, String)>,
    pub request_body: Body,
    pub status: Option<u16>,
    pub response_headers: Vec<(String, String)>,
    pub response_body: Body,
    pub ending: Option<BrowserEnding>,
    pub error: Option<String>,
    /// What a stranger's request carried; hidden within its flow only, so that nobody outside
    /// can make the app hide text elsewhere.
    pub flow_secrets: Vec<String>,
    in_app_pool: bool,
}

/// A cut value could end in the first part of a secret, so one that is too long is dropped.
fn too_long(what: &str, bytes: usize) -> String {
    format!("[{what} of {bytes} bytes was not kept]")
}

pub fn kept_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .take(MAX_HEADERS)
        .map(|(name, value)| {
            let value = if value.len() > MAX_HEADER_BYTES {
                too_long("value", value.len())
            } else {
                String::from_utf8_lossy(value.as_bytes()).into_owned()
            };
            (name.to_string(), value)
        })
        .collect()
}

fn kept_url(url: &str) -> String {
    if url.len() <= MAX_URL_BYTES {
        return url.to_string();
    }
    let base = url.split(['?', '#']).next().unwrap_or_default();
    let base = if base.len() <= MAX_URL_BYTES { base } else { "" };
    format!("{base}{}", too_long("query", url.len() - base.len()))
}

impl Entry {
    pub fn new(id: i64, kind: EntryKind, method: &str, url: &str) -> Self {
        Self {
            id,
            flow: 0,
            kind,
            server_id: None,
            pair: None,
            started_ms: now_ms(),
            duration_ms: None,
            pending: false,
            method: method.to_string(),
            url: kept_url(url),
            request_headers: Vec::new(),
            request_body: Body::default(),
            status: None,
            response_headers: Vec::new(),
            response_body: Body::default(),
            ending: None,
            error: None,
            flow_secrets: Vec::new(),
            in_app_pool: false,
        }
    }

    pub fn set_error(&mut self, error: &str) {
        let kept = if error.len() > MAX_ERROR_BYTES { too_long("error text", error.len()) } else { error.to_string() };
        self.error = Some(kept);
    }

    /// Redirects that were followed show only in the final URL.
    pub fn set_final_url(&mut self, url: &str) {
        let without_fragment = |url: &str| reqwest::Url::parse(url).ok().map(|mut url| {
            url.set_fragment(None);
            url
        });
        if without_fragment(url) != without_fragment(&self.url) {
            self.url = kept_url(url);
        }
    }

    fn bytes(&self) -> usize {
        let headers = |headers: &[(String, String)]| headers.iter().map(|(name, value)| name.len() + value.len()).sum::<usize>();
        self.url.len()
            + self.error.as_ref().map_or(0, String::len)
            + headers(&self.request_headers)
            + headers(&self.response_headers)
            + self.request_body.bytes.len()
            + self.response_body.bytes.len()
            + self.flow_secrets.iter().map(String::len).sum::<usize>()
    }
}

pub struct Flow {
    pub id: i64,
    pub kind: FlowKind,
    /// None for inbound flows.
    pub started_by: Option<Starter>,
    pub config_id: Option<i64>,
    pub config_name: String,
    pub grant_type: String,
    /// The server an inbound flow belongs to.
    pub server_id: Option<i64>,
    pub client_id: String,
    pub started_ms: i64,
    /// None while the operation runs; inbound flows have no end of their own.
    pub ended_ms: Option<i64>,
    last_ms: i64,
    state: Option<String>,
    agents: Vec<String>,
    keys: Vec<Key>,
}

impl Flow {
    fn is_inbound(&self) -> bool {
        self.kind == FlowKind::Inbound
    }
}

/// Values only the parties of one flow know.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    State(String, String),
    /// A code or token.
    Issued(String),
}

/// Remembers the newest values, within a number and a size.
struct Learned {
    max: usize,
    order: VecDeque<String>,
    known: HashSet<String>,
    bytes: usize,
}

impl Learned {
    const MAX_BYTES: usize = 1024 * 1024;

    fn new(max: usize) -> Self {
        Self { max, order: VecDeque::new(), known: HashSet::new(), bytes: 0 }
    }

    fn add(&mut self, values: impl IntoIterator<Item = String>) {
        for value in values {
            if value.is_empty() || value.len() > MAX_BODY_BYTES || !self.known.insert(value.clone()) {
                continue;
            }
            self.bytes += value.len();
            self.order.push_back(value);
            while self.order.len() > self.max || self.bytes > Self::MAX_BYTES {
                let Some(oldest) = self.order.pop_front() else { break };
                self.bytes -= oldest.len();
                self.known.remove(&oldest);
            }
        }
    }
}

struct Gate {
    tokens: f64,
    refilled_ms: i64,
    open: usize,
}

pub struct State {
    newest_id: i64,
    newest_flow: i64,
    entries: BTreeMap<i64, Entry>,
    flows: BTreeMap<i64, Flow>,
    keys: HashMap<Key, i64>,
    app_secrets: Learned,
    /// What the app's servers handed to callers outside the app.
    issued_secrets: Learned,
    gates: HashMap<i64, Gate>,
    skipped: i64,
}

impl Default for State {
    fn default() -> Self {
        Self {
            newest_id: 0,
            newest_flow: 0,
            entries: BTreeMap::new(),
            flows: BTreeMap::new(),
            keys: HashMap::new(),
            app_secrets: Learned::new(1000),
            issued_secrets: Learned::new(500),
            gates: HashMap::new(),
            skipped: 0,
        }
    }
}

/// How a request to a server may match an operation of the app.
#[derive(Default)]
pub struct Candidates {
    /// Client requests that were open when it arrived.
    open: Vec<i64>,
}

impl State {
    pub fn next_id(&mut self) -> i64 {
        self.newest_id += 1;
        self.newest_id
    }

    pub fn newest_id(&self) -> i64 {
        self.newest_id
    }

    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }

    pub fn entry(&self, id: i64) -> Option<&Entry> {
        self.entries.get(&id)
    }

    pub fn flows(&self) -> impl Iterator<Item = &Flow> {
        self.flows.values()
    }

    pub fn skipped(&self) -> i64 {
        self.skipped
    }

    /// Values to hide in every entry.
    pub fn secrets(&self) -> Vec<String> {
        self.app_secrets.order.iter().chain(&self.issued_secrets.order).cloned().collect()
    }

    pub fn flow_secrets(&self, flow: i64) -> Vec<String> {
        self.entries.values().filter(|entry| entry.flow == flow).flat_map(|entry| entry.flow_secrets.iter().cloned()).collect()
    }

    pub fn begin_flow(&mut self, start: FlowStart, now: i64) -> i64 {
        self.app_secrets.add(start.secrets);
        self.newest_flow += 1;
        let id = self.newest_flow;
        self.flows.insert(id, Flow {
            id,
            kind: start.kind,
            started_by: Some(start.started_by),
            config_id: start.config_id,
            config_name: start.config_name,
            grant_type: start.grant_type,
            server_id: None,
            client_id: start.client_id,
            started_ms: now,
            ended_ms: None,
            last_ms: now,
            state: None,
            agents: Vec::new(),
            keys: Vec::new(),
        });
        id
    }

    pub fn end_flow(&mut self, id: i64, now: i64) {
        if let Some(flow) = self.flows.get_mut(&id) {
            flow.ended_ms = Some(now);
        }
        self.drop_flow_if_empty(id);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        let running: Vec<i64> = self.flows.values().filter(|flow| flow.ended_ms.is_none() && !flow.is_inbound()).map(|flow| flow.id).collect();
        self.flows.retain(|id, _| running.contains(id));
        self.keys.retain(|_, flow| running.contains(flow));
        self.issued_secrets = Learned::new(self.issued_secrets.max);
        // A running operation can still repeat its secrets.
        if running.is_empty() {
            self.app_secrets = Learned::new(self.app_secrets.max);
        }
        self.skipped = 0;
    }

    pub fn flow_shows_error(&self, flow: i64) -> bool {
        self.entries.values().any(|entry| entry.flow == flow && entry.error.is_some())
    }

    pub fn count_in_flow(&self, flow: i64, counts: impl Fn(EntryKind) -> bool) -> usize {
        self.entries.values().filter(|entry| entry.flow == flow && counts(entry.kind)).count()
    }

    /// Adds an entry of an operation, or replaces it with its finished form.
    pub fn put_in_app_flow(&mut self, mut entry: Entry) {
        let facts = facts::of(&entry);
        self.app_secrets.add(facts.request_secrets);
        self.app_secrets.add(facts.response_secrets);
        match entry.kind {
            EntryKind::Browser => {
                if let Some((client_id, state)) = facts.client_id.zip(facts.state) {
                    self.add_key(entry.flow, Key::State(client_id, state));
                }
            }
            EntryKind::Callback => facts.presented.into_iter().for_each(|code| self.add_key(entry.flow, Key::Issued(code))),
            _ => {}
        }
        facts.issued.into_iter().for_each(|value| self.add_key(entry.flow, Key::Issued(value)));
        entry.in_app_pool = true;
        if let Some(previous) = self.entries.get(&entry.id) {
            entry.pair = entry.pair.or(previous.pair);
        }
        self.pair_document(&mut entry);
        self.insert(entry);
    }

    fn add_key(&mut self, flow: i64, key: Key) {
        let owned_by_operation = self.keys.get(&key).and_then(|owner| self.flows.get(owner)).is_some_and(|owner| !owner.is_inbound());
        if let Some(flow) = self.flows.get_mut(&flow) {
            if owned_by_operation || flow.keys.len() >= MAX_KEYS_PER_FLOW {
                return;
            }
            flow.keys.push(key.clone());
            self.keys.insert(key, flow.id);
        }
    }

    fn insert(&mut self, entry: Entry) {
        if let Some(flow) = self.flows.get_mut(&entry.flow) {
            flow.last_ms = flow.last_ms.max(now_ms());
        }
        let pool = entry.in_app_pool;
        self.entries.insert(entry.id, entry);
        self.evict(pool);
    }

    /// The app's pool loses its oldest entries. The other loses the oldest entry of its largest
    /// flow, so a noisy caller pushes out itself first.
    fn evict(&mut self, app_pool: bool) {
        let (max_entries, max_bytes) =
            if app_pool { (MAX_APP_ENTRIES, MAX_APP_BYTES) } else { (MAX_INBOUND_ENTRIES, MAX_INBOUND_BYTES) };
        loop {
            let mut count = 0;
            let mut bytes = 0;
            let mut by_flow: HashMap<i64, (usize, usize)> = HashMap::new();
            for entry in self.entries.values().filter(|entry| entry.in_app_pool == app_pool) {
                count += 1;
                bytes += entry.bytes();
                let flow = by_flow.entry(entry.flow).or_default();
                flow.0 += 1;
                flow.1 += entry.bytes();
            }
            if count <= max_entries && bytes <= max_bytes {
                return;
            }
            let largest = by_flow
                .into_iter()
                .max_by_key(|(id, (entries, bytes))| (if count > max_entries { *entries } else { *bytes }, std::cmp::Reverse(*id)))
                .map(|(id, _)| id);
            let victim = self
                .entries
                .values()
                .filter(|entry| entry.in_app_pool == app_pool && !entry.pending)
                .find(|entry| app_pool || Some(entry.flow) == largest)
                .map(|entry| entry.id);
            let Some(entry) = victim.and_then(|id| self.entries.remove(&id)) else {
                return;
            };
            if let Some(other) = entry.pair.and_then(|id| self.entries.get_mut(&id)) {
                other.pair = None;
            }
            self.drop_flow_if_empty(entry.flow);
        }
    }

    fn drop_flow_if_empty(&mut self, id: i64) {
        let ended = self.flows.get(&id).is_some_and(|flow| flow.is_inbound() || flow.ended_ms.is_some());
        if ended && !self.entries.values().any(|entry| entry.flow == id) {
            if let Some(flow) = self.flows.remove(&id) {
                for key in flow.keys {
                    if self.keys.get(&key) == Some(&id) {
                        self.keys.remove(&key);
                    }
                }
            }
        }
    }

    /// Decides whether a request to a server is recorded. None when too many already are.
    pub fn admit(&mut self, server: &ServerIdentity, method: &str, target: &str, headers: &HeaderMap) -> Option<Candidates> {
        let open: Vec<i64> = self
            .entries
            .values()
            .filter(|entry| entry.kind == EntryKind::ClientRequest && entry.pending && entry.pair.is_none())
            .filter(|entry| entry.method == method && server.is_target(&entry.url, target) && sent_headers_match(entry, headers))
            .map(|entry| entry.id)
            .collect();
        let expected = !open.is_empty()
            || facts::authorization_request(&format!("http://localhost{target}"))
                .is_some_and(|(client_id, state)| self.keys.contains_key(&Key::State(client_id, state)));
        let now = now_ms();
        let gate = self.gates.entry(server.id).or_insert(Gate { tokens: RATE_BURST, refilled_ms: now, open: 0 });
        gate.tokens = (gate.tokens + (now - gate.refilled_ms).max(0) as f64 / 1000.0 * RATE_PER_SECOND).min(RATE_BURST);
        gate.refilled_ms = now;
        if !expected && (gate.tokens < 1.0 || gate.open >= MAX_OPEN_PER_SERVER) {
            self.skipped += 1;
            return None;
        }
        if !expected {
            gate.tokens -= 1.0;
        }
        gate.open += 1;
        Some(Candidates { open })
    }

    /// Adds a finished request to a server, with the documents fetched while it was answered.
    pub fn put_inbound(&mut self, mut entry: Entry, server_id: i64, candidates: &Candidates, children: Vec<Entry>) {
        if let Some(gate) = self.gates.get_mut(&server_id) {
            gate.open = gate.open.saturating_sub(1);
        }
        let facts = facts::of(&entry);
        entry.server_id = Some(server_id);
        let pair = self.pair_of(&entry, candidates);
        let operation = pair.and_then(|id| self.entries.get(&id)).map(|entry| entry.flow).or_else(|| self.by_key(&facts));
        let flow = operation.unwrap_or_else(|| self.by_window(&entry, server_id, &facts));
        let in_app_pool = self.flows.get(&flow).is_some_and(|flow| !flow.is_inbound());
        entry.flow = flow;
        entry.in_app_pool = in_app_pool;

        self.note_participant(flow, &entry, &facts);
        if let Some((client_id, state)) = facts.client_id.zip(facts.state).filter(|_| !in_app_pool) {
            self.add_key(flow, Key::State(client_id, state));
        }
        facts.issued.into_iter().for_each(|value| self.add_key(flow, Key::Issued(value)));
        if in_app_pool {
            self.app_secrets.add(facts.request_secrets);
            self.app_secrets.add(facts.response_secrets);
        } else {
            entry.flow_secrets = facts.request_secrets;
            self.issued_secrets.add(facts.response_secrets);
        }
        if let Some(other) = pair.and_then(|id| self.entries.get_mut(&id)) {
            other.pair = Some(entry.id);
            entry.pair = pair;
        }
        self.insert(entry);
        for mut child in children {
            child.flow = flow;
            child.server_id = Some(server_id);
            child.in_app_pool = in_app_pool;
            self.pair_document(&mut child);
            self.insert(child);
        }
    }

    /// The client's entry for the same exchange, if exactly one fits.
    fn pair_of(&self, entry: &Entry, candidates: &Candidates) -> Option<i64> {
        let mut fitting = candidates
            .open
            .iter()
            .filter_map(|id| self.entries.get(id))
            // A handler that refuses early leaves the rest of the body unread.
            .filter(|client| client.pair.is_none() && client.request_body.bytes.starts_with(&entry.request_body.bytes));
        match (fitting.next(), fitting.next()) {
            (Some(only), None) => Some(only.id),
            _ => None,
        }
    }

    fn by_key(&self, facts: &Facts) -> Option<i64> {
        let state = facts.client_id.clone().zip(facts.state.clone()).map(|(client_id, state)| Key::State(client_id, state));
        state
            .into_iter()
            .chain(facts.presented.iter().cloned().map(Key::Issued))
            .find_map(|key| self.keys.get(&key).copied())
            .filter(|id| self.flows.contains_key(id))
    }

    /// Groups a request that no key identifies with recent ones of the same client, or, when it
    /// names no client, of the only caller it can belong to.
    fn by_window(&mut self, entry: &Entry, server_id: i64, facts: &Facts) -> i64 {
        let now = now_ms();
        let recent: Vec<&Flow> = self
            .flows
            .values()
            .filter(|flow| flow.is_inbound() && flow.server_id == Some(server_id) && now - flow.last_ms <= WINDOW_MS)
            .collect();
        let only = |flows: Vec<&Flow>| match flows.as_slice() {
            [one] => Some(one.id),
            _ => None,
        };
        let found = match &facts.client_id {
            Some(client_id) => {
                let of_client: Vec<&Flow> = recent.iter().copied().filter(|flow| flow.client_id == *client_id).collect();
                let stateless = || only(of_client.iter().copied().filter(|flow| flow.state.is_none()).collect());
                let same_client = if facts.state.is_some() { stateless() } else { only(of_client.clone()).or_else(stateless) };
                same_client.or_else(|| only(recent.iter().copied().filter(|flow| flow.client_id.is_empty()).collect()))
            }
            None => {
                let agent = facts::header(&entry.request_headers, "user-agent").unwrap_or_default();
                only(recent.into_iter().filter(|flow| flow.agents.iter().any(|known| known == agent)).collect())
            }
        };
        found.unwrap_or_else(|| {
            self.newest_flow += 1;
            let id = self.newest_flow;
            self.flows.insert(id, Flow {
                id,
                kind: FlowKind::Inbound,
                started_by: None,
                config_id: None,
                config_name: String::new(),
                grant_type: String::new(),
                server_id: Some(server_id),
                client_id: String::new(),
                started_ms: entry.started_ms,
                ended_ms: None,
                last_ms: now,
                state: None,
                agents: Vec::new(),
                keys: Vec::new(),
            });
            id
        })
    }

    fn note_participant(&mut self, flow: i64, entry: &Entry, facts: &Facts) {
        let Some(flow) = self.flows.get_mut(&flow).filter(|flow| flow.is_inbound()) else {
            return;
        };
        if flow.client_id.is_empty() {
            let client_id = facts.client_id.as_ref().or(facts.registered_client_id.as_ref());
            flow.client_id = client_id.cloned().unwrap_or_default();
        }
        if flow.state.is_none() {
            flow.state = facts.state.clone();
        }
        let agent = facts::header(&entry.request_headers, "user-agent").unwrap_or_default().to_string();
        if flow.agents.len() < MAX_AGENTS_PER_FLOW && !flow.agents.contains(&agent) {
            flow.agents.push(agent);
        }
    }

    /// Links a server's fetch of a document with the same request seen by the listener that
    /// served it. Either can finish first.
    fn pair_document(&mut self, entry: &mut Entry) {
        let other_kind = match entry.kind {
            EntryKind::ClientMetadata => EntryKind::DocumentFetch,
            EntryKind::DocumentFetch => EntryKind::ClientMetadata,
            _ => return,
        };
        let path = |url: &str| reqwest::Url::parse(url).ok().map(|url| url.path().to_string());
        let wanted = path(&entry.url);
        let mut fitting = self
            .entries
            .values_mut()
            .filter(|other| other.flow == entry.flow && other.kind == other_kind && other.pair.is_none() && path(&other.url) == wanted)
            .filter(|other| overlap(entry, other));
        if let (Some(other), None) = (fitting.next(), fitting.next()) {
            other.pair = Some(entry.id);
            entry.pair = Some(other.id);
        }
    }
}

fn overlap(a: &Entry, b: &Entry) -> bool {
    let end = |entry: &Entry| entry.started_ms + entry.duration_ms.unwrap_or_default();
    a.started_ms <= end(b) && b.started_ms <= end(a)
}

/// Whether a request carries every header the client's entry says it sent.
fn sent_headers_match(entry: &Entry, headers: &HeaderMap) -> bool {
    entry.request_headers.iter().all(|(name, value)| {
        // A value that was not kept cannot be compared.
        value.ends_with("was not kept]") || headers.get_all(name.as_str()).iter().any(|sent| sent.as_bytes() == value.as_bytes())
    })
}
