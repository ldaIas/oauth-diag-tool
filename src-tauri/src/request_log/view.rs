// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! What leaves the store. Redaction happens on every read, so a secret that is learned later is
//! hidden in earlier entries too.

use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;

use super::store::{Body, Entry, Flow};
use super::{BrowserEnding, EntryKind, FlowKind, RequestLog, Starter};
use crate::redact::{Redactor, PLACEHOLDER};

/// Entries per request for details, which bounds the time one request takes.
const MAX_DETAILS: usize = 100;
/// How far back to look for a place to cut unfinished text.
const MAX_TAIL: usize = 8 * 1024;

#[derive(Clone, Debug, Serialize, specta::Type)]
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

#[derive(Clone, Debug, Serialize, specta::Type)]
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
}

#[derive(Clone, Debug, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct LogHeader {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct LogBody {
    pub text: String,
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct LogEntryDetails {
    pub id: i64,
    pub request_headers: Vec<LogHeader>,
    pub request_body: LogBody,
    pub response_headers: Vec<LogHeader>,
    pub response_body: LogBody,
}

#[derive(Clone, Debug, Serialize, specta::Type)]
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

/// The redactor of the last read; its secrets rarely change between reads.
#[derive(Default)]
pub struct RedactorCache(Option<(u64, Arc<Redactor>)>);

/// Hides secrets in one flow. None shows the real values.
struct Hide<'a> {
    redactors: Option<(&'a Redactor, Redactor)>,
}

impl RequestLog {
    /// `known` are the app's own secrets.
    fn redactor(&self, known: Vec<String>) -> Arc<Redactor> {
        let mut secrets = self.lock().secrets();
        secrets.extend(known);
        secrets.sort_unstable();
        secrets.dedup();
        let mut hasher = DefaultHasher::new();
        secrets.hash(&mut hasher);
        let hash = hasher.finish();
        let mut cache = self.0.redactors.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        match &cache.0 {
            Some((cached, redactor)) if *cached == hash => redactor.clone(),
            _ => {
                let redactor = Arc::new(Redactor::new(&secrets));
                cache.0 = Some((hash, redactor.clone()));
                redactor
            }
        }
    }

    /// The log without headers and bodies. `known` is None to get the real values.
    pub fn view(&self, known: Option<Vec<String>>) -> RequestLogView {
        // Entries are copied before the secrets are read: a secret can only be missing from an
        // entry that is missing too.
        let (flows, entries, flow_secrets, skipped) = {
            let state = self.lock();
            let flows: Vec<LogFlow> = state.flows().map(flow_view).collect();
            let entries: Vec<LogEntry> = state.entries().map(entry_view).collect();
            let mut by_flow: HashMap<i64, Vec<String>> = HashMap::new();
            for entry in state.entries().filter(|entry| !entry.flow_secrets.is_empty()) {
                by_flow.entry(entry.flow).or_default().extend(entry.flow_secrets.iter().cloned());
            }
            (flows, entries, by_flow, state.skipped())
        };
        let Some(known) = known else {
            return RequestLogView { flows: used(flows, &entries), entries, skipped, revealed: true };
        };
        let base = self.redactor(known);
        let mut hides: HashMap<i64, Hide> = HashMap::new();
        let mut hide_for = |flow: i64, text: &str| {
            let hide = hides.entry(flow).or_insert_with(|| Hide {
                redactors: Some((&base, Redactor::new(flow_secrets.get(&flow).map(Vec::as_slice).unwrap_or_default()))),
            });
            hide.text(text)
        };
        let entries: Vec<LogEntry> = entries
            .into_iter()
            .map(|entry| LogEntry {
                url: hide_for(entry.flow_id, &entry.url),
                error: entry.error.as_deref().map(|error| hide_for(entry.flow_id, error)),
                method: hide_for(entry.flow_id, &entry.method),
                ..entry
            })
            .collect();
        let flows = flows
            .into_iter()
            .map(|flow| LogFlow {
                config_name: hide_for(flow.id, &flow.config_name),
                client_id: hide_for(flow.id, &flow.client_id),
                grant_type: hide_for(flow.id, &flow.grant_type),
                ..flow
            })
            .collect();
        RequestLogView { flows: used(flows, &entries), entries, skipped, revealed: false }
    }

    /// Headers and bodies of the entries that are still there.
    pub fn details(&self, ids: &[i64], known: Option<Vec<String>>) -> Vec<LogEntryDetails> {
        let found: Vec<(Entry, Vec<String>)> = {
            let state = self.lock();
            ids.iter()
                .take(MAX_DETAILS)
                .filter_map(|id| state.entry(*id))
                .map(|entry| (entry.clone(), if known.is_some() { state.flow_secrets(entry.flow) } else { Vec::new() }))
                .collect()
        };
        let base = known.map(|known| self.redactor(known));
        found
            .into_iter()
            .map(|(entry, secrets)| {
                let hide = Hide { redactors: base.as_deref().map(|base| (base, Redactor::new(&secrets))) };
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

/// A flow that has just begun, or whose entries are gone, has nothing to show.
fn used(flows: Vec<LogFlow>, entries: &[LogEntry]) -> Vec<LogFlow> {
    let with_entries: std::collections::HashSet<i64> = entries.iter().map(|entry| entry.flow_id).collect();
    flows.into_iter().filter(|flow| with_entries.contains(&flow.id)).collect()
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
    }
}

impl Hide<'_> {
    fn text(&self, text: &str) -> String {
        match &self.redactors {
            None => text.to_string(),
            Some((base, of_flow)) => of_flow.text(&base.text(text)),
        }
    }

    fn headers(&self, headers: &[(String, String)]) -> Vec<LogHeader> {
        let shown = match &self.redactors {
            None => headers.to_vec(),
            Some((base, of_flow)) => of_flow.headers(&base.headers(headers)),
        };
        shown.into_iter().map(|(name, value)| LogHeader { name, value }).collect()
    }

    fn body(&self, body: &Body, headers: &[(String, String)]) -> LogBody {
        let raw = body.text();
        let text = match &self.redactors {
            None => raw,
            Some((base, of_flow)) => {
                let is_events = super::facts::header(headers, "content-type")
                    .is_some_and(|value| value.to_ascii_lowercase().starts_with("text/event-stream"));
                let whole = if body.truncated() { without_cut_end(&raw) } else { raw };
                let hidden = [*base, of_flow].iter().fold(whole, |text, redactor| {
                    if is_events { redact_events(redactor, &text) } else { redactor.body(&text) }
                });
                if body.truncated() { of_flow.hide_cut_end(&base.hide_cut_end(&hidden)) } else { hidden }
            }
        };
        LogBody { text, truncated: body.truncated() }
    }
}

/// The JSON of each event is redacted by structure.
fn redact_events(redactor: &Redactor, text: &str) -> String {
    text.lines()
        .map(|line| match line.strip_prefix("data:") {
            Some(data) => match serde_json::from_str::<Value>(data.trim()) {
                Ok(value) => format!("data: {}", redactor.json(&value)),
                Err(_) => format!("data:{}", redactor.text(data)),
            },
            None => redactor.text(line),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Drops the unfinished end of a cut-off body, which can be half of a secret, and completes
/// JSON so that it can be redacted by structure.
fn without_cut_end(text: &str) -> String {
    if text.trim_start().starts_with(['{', '[']) {
        if let Some(closed) = closed_json(text) {
            return closed;
        }
    }
    // An unfinished tag hides its attributes from the redactor.
    let text = match text.rfind('<') {
        Some(open) if !text[open..].contains('>') => &text[..open],
        _ => text,
    };
    let is_boundary = |c: char| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | '<' | '>' | ',' | ';');
    match text.rfind(is_boundary) {
        Some(end) if text.len() - end <= MAX_TAIL => text[..end].to_string(),
        _ => PLACEHOLDER.to_string(),
    }
}

/// The complete members of a JSON text that was cut off.
fn closed_json(text: &str) -> Option<String> {
    let mut open = Vec::new();
    let mut cut = None;
    let mut in_string = false;
    let mut escaped = false;
    for (at, c) in text.char_indices() {
        if in_string {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '{' | '[' => {
                open.push(if c == '{' { '}' } else { ']' });
                cut = Some((at + 1, open.clone()));
            }
            '}' | ']' => {
                open.pop();
            }
            ',' => cut = Some((at, open.clone())),
            _ => {}
        }
        // Each step copies the open brackets.
        if open.len() > 64 {
            return None;
        }
    }
    let (end, open) = cut?;
    let closed: String = text[..end].chars().chain(open.into_iter().rev()).collect();
    serde_json::from_str::<Value>(&closed).is_ok().then_some(closed)
}
