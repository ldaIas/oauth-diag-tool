// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The request log: what the app sent and received, grouped into flows, in memory only.
//!
//! Entries hold raw values so that the window can show them on request. They leave through
//! [`RequestLog::view`] and [`RequestLog::details`], redacted unless the window asks for the real
//! values. The raw types have no `Debug` or `Serialize`, so they cannot be printed by accident.
//!
//! The store's lock is a leaf: no other lock is taken while it is held, and it is never held
//! across an await.

mod body;
mod capture;
mod facts;
mod store;
#[cfg(test)]
mod tests;
mod view;

use axum::http::HeaderMap;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::auth_client::StartedBy;
use body::Body;
use store::{Entry, State};

pub use capture::{current_inbound, record_listener, record_server, CallbackProblem, ServerIdentity};
pub use view::{LogEntryDetails, RequestLogView};

/// Kept of each body.
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_URL_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_ERROR_BYTES: usize = 4 * 1024;
/// Entries a local listener may add to one flow; any page open in the browser can reach it.
const MAX_LISTENER_ENTRIES: usize = 30;
/// Events come at most twice a second.
const NOTICE_DELAY: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum FlowKind {
    Authorize,
    Refresh,
    Resource,
    McpProbe,
    VerifyDocument,
    VerifyToken,
    Introspect,
    Discovery,
    Registration,
    /// Requests to one of the app's servers that belong to no operation of the app.
    Inbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum Starter {
    User,
    Tool,
}

impl From<StartedBy> for Starter {
    fn from(started_by: StartedBy) -> Self {
        match started_by {
            StartedBy::User => Starter::User,
            StartedBy::Tool => Starter::Tool,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum EntryKind {
    ClientRequest,
    /// The wait for the user in the browser.
    Browser,
    /// A request to the callback listener.
    Callback,
    /// A request for the client metadata document this app serves.
    ClientMetadata,
    ServerRequest,
    /// A client metadata document fetched by one of the app's servers.
    DocumentFetch,
    DocumentCacheHit,
    /// An operation failed without a request that shows why.
    Failure,
}

/// What a request is for, where its URL does not say.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum Purpose {
    Challenge,
    ResourceMetadata,
    ServerMetadata,
    /// A JWK Set fetched to verify a token or a client assertion
    Jwks,
    McpInitialize,
    McpInitialized,
    McpToolsList,
}

impl Purpose {
    pub fn of_mcp_method(method: &str) -> Option<Self> {
        match method {
            "initialize" => Some(Self::McpInitialize),
            "notifications/initialized" => Some(Self::McpInitialized),
            "tools/list" => Some(Self::McpToolsList),
            _ => None,
        }
    }
}

/// How the wait for the browser ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum BrowserEnding {
    Callback,
    StateMismatch,
    BrowserClosed,
    TimedOut,
    Cancelled,
    Failed,
}

/// Tells the window to read the log again. Carries nothing that was captured.
#[derive(Clone, Debug, Serialize, specta::Type, tauri_specta::Event)]
#[serde(rename_all = "camelCase")]
#[tauri_specta(event_name = "request-logged")]
pub struct RequestLogged {
    pub newest_id: i64,
}

type Listener = Arc<dyn Fn(RequestLogged) + Send + Sync>;

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    listener: Mutex<Option<Listener>>,
    notice_due: AtomicBool,
    redactors: Mutex<view::RedactorCache>,
}

/// A handle to the log; clones share it.
#[derive(Clone, Default)]
pub struct RequestLog(Arc<Shared>);

/// What an operation is and who runs it.
pub struct FlowStart {
    pub kind: FlowKind,
    pub started_by: Starter,
    pub config_id: Option<i64>,
    pub config_name: String,
    pub grant_type: String,
    pub client_id: String,
    /// Hidden in every entry, along with what the entries themselves give away by name.
    pub secrets: Vec<String>,
}

impl RequestLog {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Called from a thread of its own, with no locks held.
    pub fn set_listener(&self, listener: impl Fn(RequestLogged) + Send + Sync + 'static) {
        *self.0.listener.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(listener));
    }

    pub fn begin(&self, start: FlowStart) -> FlowHandle {
        let id = self.lock().begin_flow(start, now_ms());
        FlowHandle(Arc::new(FlowGuard { log: self.clone(), id }))
    }

    /// Forgets every entry. Running operations keep their flow.
    pub fn clear(&self) {
        self.lock().clear();
        *self.0.redactors.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Default::default();
        self.notify();
    }

    /// The newest entry is read when the notice goes out, so one notice covers many entries.
    fn notify(&self) {
        let listener = self.0.listener.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
        let Some(listener) = listener else {
            return;
        };
        if self.0.notice_due.swap(true, Ordering::SeqCst) {
            return;
        }
        let log = self.clone();
        std::thread::spawn(move || {
            std::thread::sleep(NOTICE_DELAY);
            log.0.notice_due.store(false, Ordering::SeqCst);
            let newest_id = log.lock().newest_id();
            listener(RequestLogged { newest_id });
        });
    }
}

struct FlowGuard {
    log: RequestLog,
    id: i64,
}

impl Drop for FlowGuard {
    fn drop(&mut self) {
        self.log.lock().end_flow(self.id, now_ms());
        self.log.notify();
    }
}

/// The flow of a running operation, which ends when the last clone is dropped.
#[derive(Clone)]
pub struct FlowHandle(Arc<FlowGuard>);

impl FlowHandle {
    fn put(&self, mut entry: Entry) {
        entry.flow = self.0.id;
        self.0.log.lock().put_in_app_flow(entry);
        self.0.log.notify();
    }

    fn new_entry(&self, kind: EntryKind, method: &str, url: &str) -> Entry {
        Entry::new(self.0.log.lock().next_id(), kind, method, url)
    }

    /// Adds an entry for an error, unless an entry of the flow shows the same one.
    pub fn failed(&self, error: &str) {
        if self.0.log.lock().flow_shows_error(self.0.id, error) {
            return;
        }
        let mut entry = self.new_entry(EntryKind::Failure, "", "");
        entry.set_error(error);
        self.put(entry);
    }

    pub fn browser_opened(&self, url: &str) -> BrowserWait {
        let mut entry = self.new_entry(EntryKind::Browser, "GET", url);
        entry.pending = true;
        self.put(entry.clone());
        BrowserWait { flow: self.clone(), entry: Some(entry), started: Instant::now() }
    }

    fn may_add_from_listener(&self) -> bool {
        self.0.log.lock().count_in_flow(self.0.id, |kind| matches!(kind, EntryKind::Callback | EntryKind::ClientMetadata)) < MAX_LISTENER_ENTRIES
    }
}

/// The wait for the user in the browser; one that is dropped was cancelled.
pub struct BrowserWait {
    flow: FlowHandle,
    entry: Option<Entry>,
    started: Instant,
}

impl BrowserWait {
    pub fn end(mut self, ending: BrowserEnding, error: Option<&str>) {
        self.finish(ending, error);
    }

    fn finish(&mut self, ending: BrowserEnding, error: Option<&str>) {
        if let Some(mut entry) = self.entry.take() {
            entry.pending = false;
            entry.ending = Some(ending);
            entry.duration_ms = Some(millis_since(self.started));
            if let Some(error) = error {
                entry.set_error(error);
            }
            self.flow.put(entry);
        }
    }
}

impl Drop for BrowserWait {
    fn drop(&mut self) {
        self.finish(BrowserEnding::Cancelled, Some("Authorization cancelled"));
    }
}

/// Where the requests of a `net::Client` are recorded.
#[derive(Clone, Default)]
pub enum Recorder {
    #[default]
    Off,
    Flow(FlowHandle),
    /// Requests made while one of the app's servers answers a request.
    Inbound(capture::Children),
}

impl Recorder {
    pub fn begin(&self, purpose: Option<Purpose>, method: &str, url: &str, headers: &HeaderMap, body: Option<&[u8]>) -> Recording {
        let (sink, kind) = match self {
            Recorder::Off => return Recording::off(),
            Recorder::Flow(flow) => (Sink::Flow(flow.clone()), EntryKind::ClientRequest),
            Recorder::Inbound(children) => (Sink::Children(children.clone()), EntryKind::DocumentFetch),
        };
        let id = match &sink {
            Sink::Flow(flow) => flow.0.log.lock().next_id(),
            Sink::Children(children) => children.next_id(),
        };
        let mut entry = Entry::new(id, kind, method, url);
        entry.request_headers = store::kept_headers(headers);
        entry.request_body = Body::whole(body.unwrap_or_default());
        entry.purpose = purpose;
        if let Sink::Flow(flow) = &sink {
            // Visible from the start, so that the server's side of it can be matched.
            entry.pending = true;
            flow.put(entry.clone());
        }
        Recording { open: Some((entry, sink)), started: Instant::now() }
    }

    /// A request that was refused before it could be made.
    pub fn refused(&self, url: &str, error: &str) {
        match self {
            Recorder::Off => {}
            Recorder::Flow(flow) => {
                let mut entry = flow.new_entry(EntryKind::ClientRequest, "", url);
                entry.set_error(error);
                flow.put(entry);
            }
            Recorder::Inbound(children) => {
                let mut entry = Entry::new(children.next_id(), EntryKind::DocumentFetch, "GET", url);
                entry.set_error(error);
                children.push(entry);
            }
        }
    }

    pub fn cache_hit(&self, url: &str, body: &str) {
        if let Recorder::Inbound(children) = self {
            let mut entry = Entry::new(children.next_id(), EntryKind::DocumentCacheHit, "GET", url);
            entry.response_body = Body::whole(body.as_bytes());
            children.push(entry);
        }
    }
}

enum Sink {
    Flow(FlowHandle),
    Children(capture::Children),
}

/// One outgoing request. Finishes when dropped, so a cancelled request is recorded too.
pub struct Recording {
    open: Option<(Entry, Sink)>,
    started: Instant,
}

impl Recording {
    fn off() -> Self {
        Self { open: None, started: Instant::now() }
    }

    pub fn response(&mut self, status: u16, headers: &HeaderMap, url: &str) {
        if let Some((entry, _)) = &mut self.open {
            entry.status = Some(status);
            entry.response_headers = store::kept_headers(headers);
            entry.response_body = Body::expected();
            entry.set_final_url(url);
        }
    }

    pub fn body(&mut self, chunk: &[u8]) {
        if let Some((entry, _)) = &mut self.open {
            entry.response_body.push(chunk);
        }
    }

    pub fn body_ended(&mut self) {
        if let Some((entry, _)) = &mut self.open {
            entry.response_body.end();
        }
    }

    pub fn fail(&mut self, error: &str) {
        if let Some((entry, _)) = &mut self.open {
            entry.set_error(error);
        }
    }
}

impl Drop for Recording {
    fn drop(&mut self) {
        let Some((mut entry, sink)) = self.open.take() else {
            return;
        };
        entry.pending = false;
        entry.duration_ms = Some(millis_since(self.started));
        if entry.status.is_none() && entry.error.is_none() {
            entry.set_error("The request was stopped before an answer arrived");
        }
        match sink {
            Sink::Flow(flow) => flow.put(entry),
            Sink::Children(children) => children.push(entry),
        }
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn millis_since(started: Instant) -> i64 {
    i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX)
}
