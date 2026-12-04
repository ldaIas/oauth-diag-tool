// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! What leaves the store. Redaction happens on every read, so a secret that is learned later is
//! hidden in earlier entries too. Entries and secrets are copied under one lock, and redacted
//! outside of it.

use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;

use super::body::{self, Body};
use super::store::{Entry, Flow};
use super::{BrowserEnding, EntryKind, FlowKind, Purpose, RequestLog, Starter};
use crate::redact::Redactor;

/// Entries per request for details, which bounds the time one request takes.
const MAX_DETAILS: usize = 100;

#[derive(Clone, Serialize, specta::Type)]
#[cfg_attr(test, derive(Debug))]
#[serde(rename_all = "camelCase")]
pub struct LogFlow {
    pub id: i64,
    pub kind: FlowKind,
    pub started_by: Option<Starter>,
    pub config_id: Option<i64>,
    pub config_name: String,
    pub grant_type: String,
    pub server_id: Option<i64>,
    pub client_id: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
}

#[derive(Clone, Serialize, specta::Type)]
#[cfg_attr(test, derive(Debug))]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub id: i64,
    pub flow_id: i64,
    pub kind: EntryKind,
    pub server_id: Option<i64>,
    /// The other side's entry for the same exchange.
    pub pair_id: Option<i64>,
    /// Unix time in milliseconds.
    pub started_at: i64,
    pub duration_ms: Option<i64>,
    pub pending: bool,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub ending: Option<BrowserEnding>,
    pub error: Option<String>,
    pub purpose: Option<Purpose>,
    /// Where redirects that were followed ended.
    pub final_url: Option<String>,
}

#[derive(Clone, Serialize, specta::Type)]
#[cfg_attr(test, derive(Debug))]
#[serde(rename_all = "camelCase")]
pub struct LogHeader {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Serialize, specta::Type)]
#[cfg_attr(test, derive(Debug))]
#[serde(rename_all = "camelCase")]
pub struct LogBody {
    pub text: String,
    pub truncated: bool,
    /// There is a body, but nobody read it.
    pub not_read: bool,
}

#[derive(Clone, Serialize, specta::Type)]
#[cfg_attr(test, derive(Debug))]
#[serde(rename_all = "camelCase")]
pub struct LogEntryDetails {
    pub id: i64,
    pub request_headers: Vec<LogHeader>,
    pub request_body: LogBody,
    pub response_headers: Vec<LogHeader>,
    pub response_body: LogBody,
}

#[derive(Clone, Serialize, specta::Type)]
#[cfg_attr(test, derive(Debug))]
#[serde(rename_all = "camelCase")]
pub struct RequestLogView {
    pub flows: Vec<LogFlow>,
    /// Oldest first.
    pub entries: Vec<LogEntry>,
    /// Requests to servers that were not recorded because too many came at once.
    pub skipped: i64,
    /// Whether the values are the real ones.
    pub revealed: bool,
}

/// What the last read used. Little of it changes between reads.
#[derive(Default)]
pub struct RedactorCache {
    base: Option<(u64, Arc<Redactor>)>,
    flows: HashMap<i64, (u64, Arc<Redactor>)>,
    entries: HashMap<i64, (u64, LogEntry)>,
}

fn hash_of(value: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Hides secrets in one flow. None shows the real values.
struct Hide {
    redactors: Option<[Arc<Redactor>; 2]>,
    /// Changes when the secrets do.
    version: u64,
}

impl RedactorCache {
    /// `secrets` are the ones to hide everywhere.
    fn hide(&mut self, mut secrets: Vec<String>) -> (u64, Arc<Redactor>) {
        secrets.sort_unstable();
        secrets.dedup();
        let hash = hash_of(&secrets);
        match &self.base {
            Some((cached, redactor)) if *cached == hash => (hash, redactor.clone()),
            _ => {
                let redactor = Arc::new(Redactor::new(&secrets));
                self.base = Some((hash, redactor.clone()));
                (hash, redactor)
            }
        }
    }

    fn hide_in_flow(&mut self, base: &(u64, Arc<Redactor>), flow: i64, secrets: &[String]) -> Hide {
        let hash = hash_of(secrets);
        let redactor = match self.flows.get(&flow) {
            Some((cached, redactor)) if *cached == hash => redactor.clone(),
            _ => {
                let redactor = Arc::new(Redactor::new(secrets));
                self.flows.insert(flow, (hash, redactor.clone()));
                redactor
            }
        };
        Hide { redactors: Some([base.1.clone(), redactor]), version: hash_of((base.0, hash)) }
    }
}

/// All taken under one lock, so that no secret of a copied entry can be missing.
struct Copied {
    global: Vec<String>,
    by_flow: HashMap<i64, Vec<String>>,
}

impl RequestLog {
    /// The log without headers and bodies. `known` are the app's own secrets, or None to get
    /// the real values.
    pub fn view(&self, known: Option<Vec<String>>) -> RequestLogView {
        let (flows, mut entries, copied, skipped) = {
            let state = self.lock();
            let copied = Copied { global: state.secrets(), by_flow: state.flow_secrets() };
            let entries: Vec<LogEntry> = state.entries().map(entry_view).collect();
            (state.flows().map(flow_view).collect::<Vec<_>>(), entries, copied, state.skipped())
        };
        entries.sort_by_key(|entry| entry.id);
        // A flow that has just begun, or whose entries are gone, has nothing to show.
        let used: HashSet<i64> = entries.iter().map(|entry| entry.flow_id).collect();
        let flows: Vec<LogFlow> = flows.into_iter().filter(|flow| used.contains(&flow.id)).collect();
        let Some(known) = known else {
            return RequestLogView { flows, entries, skipped, revealed: true };
        };
        let mut cache = self.0.redactors.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let base = cache.hide(copied.global.into_iter().chain(known).collect());
        let mut hides: HashMap<i64, Hide> = HashMap::new();
        for flow in &flows {
            let secrets = copied.by_flow.get(&flow.id).map(Vec::as_slice).unwrap_or_default();
            hides.insert(flow.id, cache.hide_in_flow(&base, flow.id, secrets));
        }
        let ids: HashSet<i64> = entries.iter().map(|entry| entry.id).collect();
        cache.flows.retain(|flow, _| used.contains(flow));
        cache.entries.retain(|id, _| ids.contains(id));
        let entries = entries.into_iter().filter_map(|entry| Some(cache.entry(entry.clone(), hides.get(&entry.flow_id)?))).collect();
        let flows = flows
            .into_iter()
            .filter_map(|flow| {
                let hide = hides.get(&flow.id)?;
                Some(LogFlow {
                    config_name: hide.text(&flow.config_name),
                    client_id: hide.text(&flow.client_id),
                    grant_type: hide.text(&flow.grant_type),
                    ..flow
                })
            })
            .collect();
        RequestLogView { flows, entries, skipped, revealed: false }
    }

    /// Headers and bodies of the entries that are still there.
    pub fn details(&self, ids: &[i64], known: Option<Vec<String>>) -> Vec<LogEntryDetails> {
        let (found, copied) = {
            let state = self.lock();
            let found: Vec<Entry> = ids.iter().take(MAX_DETAILS).filter_map(|id| state.entry(*id)).cloned().collect();
            (found, Copied { global: state.secrets(), by_flow: state.flow_secrets() })
        };
        let hide_of = |entry: &Entry, known: &Option<(u64, Arc<Redactor>)>| match known {
            None => Hide { redactors: None, version: 0 },
            Some(base) => {
                let secrets = copied.by_flow.get(&entry.flow).map(Vec::as_slice).unwrap_or_default();
                let mut cache = self.0.redactors.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                cache.hide_in_flow(base, entry.flow, secrets)
            }
        };
        let base = known.map(|known| {
            let mut cache = self.0.redactors.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            cache.hide(copied.global.iter().cloned().chain(known).collect())
        });
        found
            .into_iter()
            .map(|entry| {
                let hide = hide_of(&entry, &base);
                LogEntryDetails {
                    id: entry.id,
                    request_headers: hide.headers(&entry.request_headers),
                    request_body: hide.body(&entry.request_body, &entry.request_headers),
                    response_headers: hide.headers(&entry.response_headers),
                    response_body: hide.body(&entry.response_body, &entry.response_headers),
                }
            })
            .collect()
    }
}

impl RedactorCache {
    fn entry(&mut self, entry: LogEntry, hide: &Hide) -> LogEntry {
        let raw = (&entry.url, &entry.final_url, &entry.error, &entry.method, entry.pending, entry.pair_id, entry.duration_ms, entry.status);
        let hash = hash_of((hide.version, raw, entry.flow_id));
        if let Some((cached, shown)) = self.entries.get(&entry.id) {
            if *cached == hash {
                return shown.clone();
            }
        }
        let shown = LogEntry {
            url: hide.text(&entry.url),
            final_url: entry.final_url.as_deref().map(|url| hide.text(url)),
            error: entry.error.as_deref().map(|error| hide.text(error)),
            method: hide.text(&entry.method),
            ..entry
        };
        self.entries.insert(shown.id, (hash, shown.clone()));
        shown
    }
}

fn flow_view(flow: &Flow) -> LogFlow {
    LogFlow {
        id: flow.id,
        kind: flow.kind,
        started_by: flow.started_by,
        config_id: flow.config_id,
        config_name: flow.config_name.clone(),
        grant_type: flow.grant_type.clone(),
        server_id: flow.server_id,
        client_id: flow.client_id.clone(),
        started_at: flow.started_ms,
        ended_at: flow.ended_ms,
    }
}

fn entry_view(entry: &Entry) -> LogEntry {
    LogEntry {
        id: entry.id,
        flow_id: entry.flow,
        kind: entry.kind,
        server_id: entry.server_id,
        pair_id: entry.pair,
        started_at: entry.started_ms,
        duration_ms: entry.duration_ms,
        pending: entry.pending,
        method: entry.method.clone(),
        url: entry.url.clone(),
        status: entry.status,
        ending: entry.ending,
        error: entry.error.clone(),
        purpose: entry.purpose,
        final_url: entry.final_url.clone(),
    }
}

impl Hide {
    fn text(&self, text: &str) -> String {
        match &self.redactors {
            None => text.to_string(),
            Some(redactors) => redactors.iter().fold(text.to_string(), |text, redactor| redactor.text(&text)),
        }
    }

    fn headers(&self, headers: &[(String, String)]) -> Vec<LogHeader> {
        let shown = match &self.redactors {
            None => headers.to_vec(),
            Some(redactors) => redactors.iter().fold(headers.to_vec(), |headers, redactor| redactor.headers(&headers)),
        };
        shown.into_iter().map(|(name, value)| LogHeader { name, value }).collect()
    }

    fn body(&self, body: &Body, headers: &[(String, String)]) -> LogBody {
        let text = match &self.redactors {
            None => body.text(headers),
            Some([base, of_flow]) => body::redacted(body, headers, &[base, of_flow]),
        };
        LogBody { text, truncated: body.truncated(), not_read: body.not_read() }
    }
}
