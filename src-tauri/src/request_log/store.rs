// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The entries and flows, and how requests to the app's servers find their flow.
//!
//! There are two pools with their own limits. What the app did itself is in one, along with the
//! server's side of it; everything else that reaches a server is in the other, also when it
//! joins an operation by a code or token, so that strangers cannot push out what the user did.

use axum::http::HeaderMap;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use super::body::Body;
use super::capture::ServerIdentity;
use super::facts::{self, Facts};
use super::{now_ms, BrowserEnding, EntryKind, FlowKind, FlowStart, Purpose, Starter, MAX_BODY_BYTES, MAX_ERROR_BYTES, MAX_HEADERS, MAX_HEADER_BYTES, MAX_URL_BYTES};

pub const MAX_APP_ENTRIES: usize = 400;
pub const MAX_APP_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_INBOUND_ENTRIES: usize = 400;
pub const MAX_INBOUND_BYTES: usize = 4 * 1024 * 1024;
const MAX_KEYS_PER_ENTRY: usize = 8;
/// What an entry takes besides its texts.
const ENTRY_BYTES: usize = 512;
const KEY_BYTES: usize = 128;
/// Flows of callers outside the app.
pub const MAX_INBOUND_FLOWS: usize = 100;
/// A flow of an outside caller with more entries than this loses entries first.
const FAIR_ENTRIES: usize = 40;
const FAIR_BYTES: usize = 512 * 1024;
/// Requests that may join one operation of the app without being its own.
pub const MAX_JOINED: usize = 40;
/// Secrets remembered for callers outside, per flow.
const MAX_FLOW_SECRETS: usize = 64;
const MAX_FLOW_SECRET_BYTES: usize = 8 * 1024;
const MAX_LEARNED_BYTES: usize = 1024 * 1024;
const MAX_AGENTS_PER_FLOW: usize = 8;
/// Requests that only share a client or a server belong together while they follow each other
/// within this time.
const WINDOW_MS: i64 = 60_000;
/// Unmatched requests recorded per server and second, after a first burst.
const RATE_PER_SECOND: f64 = 20.0;
const RATE_BURST: f64 = 100.0;
const MAX_OPEN_PER_SERVER: usize = 32;
/// The same for requests that an operation of the app makes likely.
const EXPECTED_PER_SECOND: f64 = 20.0;
const EXPECTED_BURST: f64 = 50.0;
const MAX_EXPECTED_OPEN: usize = 16;
/// Only sent by a caller that is not this app, unless the app's request has them too.
const FOREIGN_HEADERS: &[&str] = &["authorization", "cookie", "origin", "referer", "sec-fetch-mode", "user-agent"];

#[derive(Clone)]
pub struct Entry {
    pub id: i64,
    pub flow: i64,
    pub kind: EntryKind,
    pub server_id: Option<i64>,
    /// The other side's entry for the same exchange.
    pub pair: Option<i64>,
    /// More than one request claimed to be the other side, so none is believed any more.
    disputed: bool,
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
    pub purpose: Option<Purpose>,
    /// Where redirects that were followed ended.
    pub final_url: Option<String>,
    in_app_pool: bool,
    keys: Vec<Key>,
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

pub fn path_of(url: &str) -> String {
    reqwest::Url::parse(url).map(|url| url.path().to_string()).unwrap_or_default()
}

/// Drops the longest query values until the URL fits. The short ones tell which flow it is in.
fn without_long_values(url: &str) -> Option<String> {
    let (base, rest) = url.split_once('?')?;
    let query = rest.split('#').next().unwrap_or_default();
    let mut pairs: Vec<(&str, Cow<str>)> =
        query.split('&').map(|pair| pair.split_once('=').map_or((pair, "".into()), |(name, value)| (name, value.into()))).collect();
    let mut by_length: Vec<usize> = (0..pairs.len()).collect();
    by_length.sort_by_key(|at| std::cmp::Reverse(pairs[*at].1.len()));
    let mut size = base.len() + 1 + pairs.iter().map(|(name, value)| name.len() + value.len() + 2).sum::<usize>();
    for at in by_length {
        if size <= MAX_URL_BYTES {
            break;
        }
        let length = pairs[at].1.len();
        let shown = too_long("value", length);
        if shown.len() >= length {
            return None;
        }
        size -= length - shown.len();
        pairs[at].1 = shown.into();
    }
    let query: Vec<String> = pairs.iter().map(|(name, value)| format!("{name}={value}")).collect();
    (size <= MAX_URL_BYTES).then(|| format!("{base}?{}", query.join("&")))
}

fn kept_url(url: &str) -> String {
    if url.len() <= MAX_URL_BYTES {
        return url.to_string();
    }
    if let Some(shorter) = without_long_values(url) {
        return shorter;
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
            disputed: false,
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
            purpose: None,
            final_url: None,
            in_app_pool: false,
            keys: Vec::new(),
        }
    }

    pub fn set_error(&mut self, error: &str) {
        let kept = if error.len() > MAX_ERROR_BYTES { too_long("error text", error.len()) } else { error.to_string() };
        self.error = Some(kept);
    }

    pub fn set_final_url(&mut self, url: &str) {
        let without_fragment = |url: &str| reqwest::Url::parse(url).ok().map(|mut url| {
            url.set_fragment(None);
            url
        });
        if without_fragment(url) != without_fragment(&self.url) {
            self.final_url = Some(kept_url(url));
        }
    }

    fn bytes(&self) -> usize {
        let headers = |headers: &[(String, String)]| headers.iter().map(|(name, value)| name.len() + value.len()).sum::<usize>();
        ENTRY_BYTES
            + self.url.len()
            + self.method.len()
            + self.final_url.as_ref().map_or(0, String::len)
            + self.keys.len() * KEY_BYTES
            + self.error.as_ref().map_or(0, String::len)
            + headers(&self.request_headers)
            + headers(&self.response_headers)
            + self.request_body.bytes().len()
            + self.response_body.bytes().len()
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
    state: Option<Digested>,
    agents: Vec<Digested>,
    /// What outside callers sent or got; hidden in this flow only, so that nobody outside can
    /// make the app hide text elsewhere.
    secrets: Learned,
    /// A server accepted a token request or a token of it.
    accepted: bool,
}

impl Flow {
    fn is_inbound(&self) -> bool {
        self.kind == FlowKind::Inbound
    }
}

/// Comparable without keeping the value, whose length the caller chooses.
type Digested = [u8; 32];

fn digest(parts: &[&str]) -> Digested {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// A value only the parties of one flow know.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key(Digested);

impl Key {
    fn state(client_id: &str, state: &str) -> Self {
        Self(digest(&["state", client_id, state]))
    }

    /// Of a login that sends no state.
    fn challenge(client_id: &str, challenge: &str) -> Self {
        Self(digest(&["challenge", client_id, challenge]))
    }

    /// A code or token.
    fn issued(value: &str) -> Self {
        Self(digest(&["issued", value]))
    }

    /// Of the authorization request the facts belong to.
    fn of_authorization(facts: &Facts) -> Option<Self> {
        let client_id = facts.client_id.as_deref()?;
        match (&facts.state, &facts.code_challenge) {
            (Some(state), _) => Some(Self::state(client_id, state)),
            (None, Some(challenge)) => Some(Self::challenge(client_id, challenge)),
            (None, None) => None,
        }
    }
}

struct KeyOwner {
    flow: i64,
    entries: usize,
}

/// Remembers the newest values, within a number and a size.
struct Learned {
    max: usize,
    max_bytes: usize,
    order: VecDeque<String>,
    known: HashSet<String>,
    bytes: usize,
}

impl Learned {
    fn new(max: usize, max_bytes: usize) -> Self {
        Self { max, max_bytes, order: VecDeque::new(), known: HashSet::new(), bytes: 0 }
    }

    fn add(&mut self, values: impl IntoIterator<Item = String>) {
        for value in values {
            if value.is_empty() || value.len() > self.max_bytes.min(MAX_BODY_BYTES) || !self.known.insert(value.clone()) {
                continue;
            }
            self.bytes += value.len();
            self.order.push_back(value);
            while self.order.len() > self.max || self.bytes > self.max_bytes {
                let Some(oldest) = self.order.pop_front() else { break };
                self.bytes -= oldest.len();
                self.known.remove(&oldest);
            }
        }
    }
}

/// Limits the requests recorded at one server.
struct Gate {
    tokens: f64,
    burst: f64,
    per_second: f64,
    refilled_ms: i64,
    open: usize,
    max_open: usize,
}

impl Gate {
    fn new(burst: f64, per_second: f64, max_open: usize) -> Self {
        Self { tokens: burst, burst, per_second, refilled_ms: now_ms(), open: 0, max_open }
    }

    fn enter(&mut self) -> bool {
        let now = now_ms();
        self.tokens = (self.tokens + (now - self.refilled_ms).max(0) as f64 / 1000.0 * self.per_second).min(self.burst);
        self.refilled_ms = now;
        if self.tokens < 1.0 || self.open >= self.max_open {
            return false;
        }
        self.tokens -= 1.0;
        self.open += 1;
        true
    }
}

pub struct State {
    newest_id: i64,
    newest_flow: i64,
    entries: BTreeMap<i64, Entry>,
    flows: BTreeMap<i64, Flow>,
    keys: HashMap<Key, KeyOwner>,
    app_secrets: Learned,
    /// What the app's servers handed to callers outside the app.
    issued_secrets: Learned,
    /// By server, and whether an operation of the app makes the request likely.
    gates: HashMap<(i64, bool), Gate>,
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
            app_secrets: Learned::new(1000, MAX_LEARNED_BYTES),
            issued_secrets: Learned::new(500, MAX_LEARNED_BYTES),
            gates: HashMap::new(),
            skipped: 0,
        }
    }
}

/// How a request to a server may match an operation of the app.
#[derive(Default)]
pub struct Candidates {
    expected: bool,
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

    #[cfg(test)]
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    #[cfg(test)]
    pub fn inbound_bytes(&self) -> usize {
        self.entries.values().filter(|entry| !entry.in_app_pool).map(Entry::bytes).sum()
    }

    /// Values to hide in every entry.
    pub fn secrets(&self) -> Vec<String> {
        self.app_secrets.order.iter().chain(&self.issued_secrets.order).cloned().collect()
    }

    /// By flow, for the flows that have any.
    pub fn flow_secrets(&self) -> HashMap<i64, Vec<String>> {
        let with_secrets = self.flows.values().filter(|flow| !flow.secrets.order.is_empty());
        with_secrets.map(|flow| (flow.id, flow.secrets.order.iter().cloned().collect())).collect()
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
            secrets: Learned::new(MAX_FLOW_SECRETS, MAX_FLOW_SECRET_BYTES),
            accepted: false,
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
        // The entries that held them are gone. They come back when a running operation finishes
        // the entry that brought them; until then the browser must still find its flow.
        self.keys.retain(|_, owner| running.contains(&owner.flow));
        self.issued_secrets = Learned::new(self.issued_secrets.max, MAX_LEARNED_BYTES);
        // A running operation can still repeat its secrets.
        if running.is_empty() {
            self.app_secrets = Learned::new(self.app_secrets.max, MAX_LEARNED_BYTES);
        }
        self.skipped = 0;
    }

    /// Either text can have words around the other's.
    pub fn flow_shows_error(&self, flow: i64, error: &str) -> bool {
        let cause = error.split_once(": ").map_or(error, |(_, cause)| cause);
        let shown = self.entries.values().filter(|entry| entry.flow == flow).filter_map(|entry| entry.error.as_deref());
        shown.into_iter().any(|shown| error.contains(shown) || (!cause.is_empty() && shown.contains(cause)))
    }

    pub fn count_in_flow(&self, flow: i64, counts: impl Fn(EntryKind) -> bool) -> usize {
        self.entries.values().filter(|entry| entry.flow == flow && counts(entry.kind)).count()
    }

    /// Adds an entry of an operation, or replaces it with its finished form.
    pub fn put_in_app_flow(&mut self, mut entry: Entry) {
        let facts = facts::of(&entry);
        let mut keys: Vec<Key> = facts.issued.iter().map(|value| Key::issued(value)).collect();
        match entry.kind {
            EntryKind::Browser => keys.extend(Key::of_authorization(&facts)),
            EntryKind::Callback => keys.extend(facts.presented.iter().map(|code| Key::issued(code))),
            _ => {}
        }
        self.app_secrets.add(facts.request_secrets);
        self.app_secrets.add(facts.response_secrets);
        entry.in_app_pool = true;
        if let Some(previous) = self.remove(entry.id) {
            entry.pair = previous.pair;
            entry.disputed = previous.disputed;
        }
        self.add_keys(&mut entry, keys);
        self.pair_document(&mut entry);
        self.insert(entry);
    }

    fn add_keys(&mut self, entry: &mut Entry, keys: Vec<Key>) {
        for key in keys.into_iter().take(MAX_KEYS_PER_ENTRY) {
            let owner_flow = self.keys.get(&key).map(|owner| owner.flow);
            let taken = owner_flow.is_some_and(|flow| flow != entry.flow && self.is_operation(flow));
            if taken || entry.keys.contains(&key) {
                continue;
            }
            let owner = self.keys.entry(key).or_insert(KeyOwner { flow: entry.flow, entries: 0 });
            if owner.flow != entry.flow {
                *owner = KeyOwner { flow: entry.flow, entries: 0 };
            }
            owner.entries += 1;
            entry.keys.push(key);
        }
    }

    fn is_operation(&self, flow: i64) -> bool {
        self.flows.get(&flow).is_some_and(|flow| !flow.is_inbound())
    }

    fn is_running(&self, flow: i64) -> bool {
        self.flows.get(&flow).is_some_and(|flow| !flow.is_inbound() && flow.ended_ms.is_none())
    }

    fn insert(&mut self, entry: Entry) {
        if let Some(flow) = self.flows.get_mut(&entry.flow) {
            flow.last_ms = flow.last_ms.max(now_ms());
        }
        let pool = entry.in_app_pool;
        self.entries.insert(entry.id, entry);
        self.evict(pool);
    }

    /// Takes an entry out, with the keys no other entry of its flow has.
    fn remove(&mut self, id: i64) -> Option<Entry> {
        let entry = self.entries.remove(&id)?;
        for key in &entry.keys {
            let Some(owner) = self.keys.get_mut(key).filter(|owner| owner.flow == entry.flow) else {
                continue;
            };
            owner.entries = owner.entries.saturating_sub(1);
            if owner.entries == 0 {
                self.keys.remove(key);
            }
        }
        Some(entry)
    }

    fn evict_entry(&mut self, id: i64) {
        let Some(entry) = self.remove(id) else {
            return;
        };
        if let Some(other) = entry.pair.and_then(|id| self.entries.get_mut(&id)) {
            other.pair = None;
        }
        self.drop_flow_if_empty(entry.flow);
    }

    /// The app's pool loses its oldest entries. The other loses entries of a flow that takes
    /// more than its share, and otherwise of the flow that matters least.
    fn evict(&mut self, app_pool: bool) {
        let (max_entries, max_bytes) =
            if app_pool { (MAX_APP_ENTRIES, MAX_APP_BYTES) } else { (MAX_INBOUND_ENTRIES, MAX_INBOUND_BYTES) };
        loop {
            let pool = || self.entries.values().filter(|entry| entry.in_app_pool == app_pool);
            let (count, bytes) = pool().fold((0, 0), |(count, bytes), entry| (count + 1, bytes + entry.bytes()));
            if count <= max_entries && bytes <= max_bytes {
                return;
            }
            let flow = if app_pool { None } else { self.least_important_flow() };
            let victim = pool().find(|entry| !entry.pending && flow.is_none_or(|flow| entry.flow == flow)).map(|entry| entry.id);
            match victim {
                Some(id) => self.evict_entry(id),
                None => return,
            }
        }
    }

    /// Among the flows with entries of outside callers: first one that takes more than its
    /// share, then those that never got anything accepted, single requests before others, and
    /// the one that has been quiet longest.
    fn least_important_flow(&self) -> Option<i64> {
        let mut sizes: HashMap<i64, (usize, usize)> = HashMap::new();
        for entry in self.entries.values().filter(|entry| !entry.in_app_pool) {
            let size = sizes.entry(entry.flow).or_default();
            size.0 += 1;
            size.1 += entry.bytes();
        }
        let greedy = sizes.iter().filter(|(_, size)| size.0 > FAIR_ENTRIES || size.1 > FAIR_BYTES);
        if let Some((flow, _)) = greedy.max_by_key(|(id, size)| (size.1, size.0, **id)) {
            return Some(*flow);
        }
        sizes
            .into_iter()
            .min_by_key(|(id, size)| {
                let flow = self.flows.get(id);
                let accepted = flow.is_some_and(|flow| flow.accepted || !flow.is_inbound());
                (accepted, size.0 > 1, flow.map(|flow| flow.last_ms), *id)
            })
            .map(|(id, _)| id)
    }

    fn drop_flow_if_empty(&mut self, id: i64) {
        let ended = self.flows.get(&id).is_some_and(|flow| flow.is_inbound() || flow.ended_ms.is_some());
        if ended && !self.entries.values().any(|entry| entry.flow == id) {
            self.flows.remove(&id);
            self.keys.retain(|_, owner| owner.flow != id);
        }
    }

    fn limit_inbound_flows(&mut self) {
        while self.flows.values().filter(|flow| flow.is_inbound()).count() > MAX_INBOUND_FLOWS {
            let sizes = |id: i64| self.entries.values().filter(|entry| entry.flow == id).count();
            let quietest = self
                .flows
                .values()
                .filter(|flow| flow.is_inbound())
                .min_by_key(|flow| (flow.accepted, sizes(flow.id) > 1, flow.last_ms, flow.id))
                .map(|flow| flow.id);
            let Some(flow) = quietest else { return };
            let entries: Vec<i64> = self.entries.values().filter(|entry| entry.flow == flow).map(|entry| entry.id).collect();
            entries.into_iter().for_each(|id| self.evict_entry(id));
            self.flows.remove(&flow);
        }
    }

    /// Decides whether a request to a server is recorded. None when too many already are.
    pub fn admit(&mut self, server: &ServerIdentity, method: &str, target: &str, headers: &HeaderMap) -> Option<Candidates> {
        let open: Vec<i64> = self
            .entries
            .values()
            .filter(|entry| entry.kind == EntryKind::ClientRequest && entry.pending)
            .filter(|entry| entry.method == method && server.is_target(&entry.url, target) && is_sent_request(entry, headers, server))
            .map(|entry| entry.id)
            .collect();
        let expected = !open.is_empty() || self.is_expected_login(target);
        let gate = self.gates.entry((server.id, expected)).or_insert_with(|| match expected {
            true => Gate::new(EXPECTED_BURST, EXPECTED_PER_SECOND, MAX_EXPECTED_OPEN),
            false => Gate::new(RATE_BURST, RATE_PER_SECOND, MAX_OPEN_PER_SERVER),
        });
        if !gate.enter() {
            self.skipped += 1;
            return None;
        }
        Some(Candidates { expected, open })
    }

    fn is_expected_login(&self, target: &str) -> bool {
        if target.split('?').next() != Some("/authorize") {
            return false;
        }
        let request = Entry::new(0, EntryKind::ServerRequest, "GET", &format!("http://localhost{target}"));
        Key::of_authorization(&facts::of(&request))
            .and_then(|key| self.keys.get(&key))
            .is_some_and(|owner| self.is_running(owner.flow))
    }

    /// Adds a finished request to a server, with the documents fetched while it was answered.
    pub fn put_inbound(&mut self, mut entry: Entry, server_id: i64, candidates: &Candidates, children: Vec<Entry>) {
        if let Some(gate) = self.gates.get_mut(&(server_id, candidates.expected)) {
            gate.open = gate.open.saturating_sub(1);
        }
        let facts = facts::of(&entry);
        entry.server_id = Some(server_id);
        let pair = self.pair_of(&entry, candidates);
        let paired_flow = pair.and_then(|id| self.entries.get(&id)).map(|entry| entry.flow);
        let flow = paired_flow.or_else(|| self.by_key(&entry, &facts)).unwrap_or_else(|| self.by_window(&entry, server_id, &facts));
        entry.flow = flow;
        // Only the operation's own requests: whoever has its code or token could send the others.
        entry.in_app_pool = pair.is_some();

        self.note_participant(flow, &entry, &facts);
        if !self.is_operation(flow) {
            let mut keys: Vec<Key> = facts.issued.iter().map(|value| Key::issued(value)).collect();
            keys.extend(Key::of_authorization(&facts).filter(|_| facts.state.is_some()));
            self.add_keys(&mut entry, keys);
        }
        self.issued_secrets.add(facts.made_secrets);
        if let Some(flow) = self.flows.get_mut(&flow) {
            flow.secrets.add(facts.request_secrets);
            flow.secrets.add(facts.response_secrets);
        }
        if let Some(other) = pair.and_then(|id| self.entries.get_mut(&id)) {
            other.pair = Some(entry.id);
            entry.pair = pair;
        }
        let in_app_pool = entry.in_app_pool;
        self.insert(entry);
        for mut child in children {
            // The flow can have made room for its own entry.
            if !self.flows.contains_key(&flow) {
                break;
            }
            child.flow = flow;
            child.server_id = Some(server_id);
            child.in_app_pool = in_app_pool;
            if let Some(flow) = self.flows.get_mut(&flow) {
                let facts = facts::of(&child);
                flow.secrets.add(facts.request_secrets);
                flow.secrets.add(facts.response_secrets);
            }
            self.pair_document(&mut child);
            self.insert(child);
        }
        self.limit_inbound_flows();
    }

    /// The client's entry for the same exchange, if exactly one fits. When two requests claim
    /// to be the other side of one, neither is believed.
    fn pair_of(&mut self, entry: &Entry, candidates: &Candidates) -> Option<i64> {
        let fitting: Vec<(i64, Option<i64>, bool)> = candidates
            .open
            .iter()
            .filter_map(|id| self.entries.get(id))
            // A handler that refuses early leaves the rest of the body unread.
            .filter(|client| client.request_body.bytes().starts_with(entry.request_body.bytes()))
            .map(|client| (client.id, client.pair, client.disputed))
            .collect();
        match fitting.as_slice() {
            [(only, None, false)] => Some(*only),
            [(client, Some(first), _)] => {
                self.separate(*client, *first);
                None
            }
            _ => None,
        }
    }

    /// Moves a server's entry out of the operation it was wrongly or doubtfully matched with.
    fn separate(&mut self, client: i64, server: i64) {
        if let Some(client) = self.entries.get_mut(&client) {
            client.pair = None;
            client.disputed = true;
        }
        let Some(mut entry) = self.remove(server) else {
            return;
        };
        let server_id = entry.server_id.unwrap_or_default();
        let facts = facts::of(&entry);
        entry.flow = self.by_window(&entry, server_id, &facts);
        self.note_participant(entry.flow, &entry, &facts);
        if let Some(flow) = self.flows.get_mut(&entry.flow) {
            flow.secrets.add(facts.request_secrets);
            flow.secrets.add(facts.response_secrets);
        }
        entry.pair = None;
        entry.in_app_pool = false;
        self.insert(entry);
    }

    fn by_key(&self, entry: &Entry, facts: &Facts) -> Option<i64> {
        let login = Key::of_authorization(facts).filter(|_| facts.state.is_some() || path_of(&entry.url) == "/authorize");
        let flow = login
            .into_iter()
            .chain(facts.presented.iter().map(|value| Key::issued(value)))
            .find_map(|key| self.keys.get(&key))
            .map(|owner| owner.flow)
            .filter(|id| self.flows.contains_key(id))?;
        // Without a state the login is only known while its browser is open.
        if self.is_operation(flow) {
            let by_challenge = facts.state.is_none() && login.is_some() && facts.presented.is_empty();
            if by_challenge && !self.entries.values().any(|entry| entry.flow == flow && entry.kind == EntryKind::Browser && entry.pending) {
                return None;
            }
            let joined = self.entries.values().filter(|entry| entry.flow == flow && !entry.in_app_pool).count();
            if joined >= MAX_JOINED {
                return None;
            }
        }
        Some(flow)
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
                let agent = agent_of(entry);
                only(recent.into_iter().filter(|flow| flow.agents.contains(&agent)).collect())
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
                secrets: Learned::new(MAX_FLOW_SECRETS, MAX_FLOW_SECRET_BYTES),
                accepted: false,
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
            flow.state = facts.state.as_deref().map(|state| digest(&[state]));
        }
        let accepted = entry.status.is_some_and(|status| (200..300).contains(&status));
        flow.accepted |= accepted && matches!(path_of(&entry.url).as_str(), "/token" | "/resource" | "/mcp");
        let agent = agent_of(entry);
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
        let wanted = path_of(&entry.url);
        let mut fitting = self
            .entries
            .values_mut()
            .filter(|other| other.flow == entry.flow && other.kind == other_kind && other.pair.is_none() && path_of(&other.url) == wanted)
            .filter(|other| overlap(entry, other))
            // A fetch gets its ID before the listener sees it. Times alone are too coarse to tell
            // two fetches in a row apart.
            .filter(|other| (other.id < entry.id) == (other_kind == EntryKind::DocumentFetch));
        if let (Some(other), None) = (fitting.next(), fitting.next()) {
            other.pair = Some(entry.id);
            entry.pair = Some(other.id);
        }
    }
}

fn overlap(a: &Entry, b: &Entry) -> bool {
    // Start and duration are both rounded down.
    let end = |entry: &Entry| entry.started_ms + entry.duration_ms.unwrap_or_default() + 2;
    a.started_ms <= end(b) && b.started_ms <= end(a)
}

fn agent_of(entry: &Entry) -> Digested {
    digest(&[facts::header(&entry.request_headers, "user-agent").unwrap_or_default()])
}

/// Whether a request can be the one the client's entry describes: it has every header the
/// client sent, the host it was sent to, and none that only others send.
fn is_sent_request(entry: &Entry, headers: &HeaderMap, server: &ServerIdentity) -> bool {
    let sent = |name: &str| facts::header(&entry.request_headers, name).is_some();
    let same_headers = entry.request_headers.iter().all(|(name, value)| {
        // A value that was not kept cannot be compared.
        value.ends_with("was not kept]") || headers.get_all(name.as_str()).iter().any(|received| received.as_bytes() == value.as_bytes())
    });
    let host = headers.get("host").and_then(|value| value.to_str().ok());
    // A tunnel in front of a public URL can replace the host with the local one.
    let behind_tunnel = !server.is_local(&entry.url) && host == Some(format!("localhost:{}", server.port).as_str());
    let same_host = behind_tunnel || reqwest::Url::parse(&entry.url).is_ok_and(|url| host == Some(host_of(&url).as_str()));
    let foreign = FOREIGN_HEADERS.iter().any(|name| headers.contains_key(*name) && !sent(name));
    same_headers && same_host && !foreign
}

fn host_of(url: &reqwest::Url) -> String {
    let host = url.host_str().unwrap_or_default();
    url.port().map_or(host.to_string(), |port| format!("{host}:{port}"))
}
