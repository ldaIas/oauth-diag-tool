// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! Records the requests that the app's servers and its callback listener receive. Bodies are
//! copied while they stream past, up to the size limit, and reach the other side unchanged.

use axum::body::{Body as AxumBody, Bytes};
use axum::extract::Request;
use axum::http::{header, Uri};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::Router;
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use super::body::Body;
use super::store::{Candidates, Entry};
use super::{millis_since, EntryKind, FlowHandle, Recorder, RequestLog};

/// Documents recorded for one request to a server.
const MAX_CHILDREN: usize = 4;

tokio::task_local! {
    static INBOUND: Children;
}

/// Where the requests go that the current server request makes.
pub fn current_inbound() -> Recorder {
    INBOUND.try_with(|children| Recorder::Inbound(children.clone())).unwrap_or_default()
}

/// Entries that wait until the request they belong to has found its flow.
#[derive(Clone)]
pub struct Children {
    log: RequestLog,
    entries: Arc<Mutex<Vec<Entry>>>,
}

impl Children {
    pub fn next_id(&self) -> i64 {
        self.log.lock().next_id()
    }

    pub fn push(&self, entry: Entry) {
        let mut entries = self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if entries.len() < MAX_CHILDREN {
            entries.push(entry);
        }
    }

    fn take(&self) -> Vec<Entry> {
        std::mem::take(&mut *self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner()))
    }
}

/// A server of this app, as its clients address it.
#[derive(Clone)]
pub struct ServerIdentity {
    pub id: i64,
    pub port: u16,
    pub issuer_url: String,
}

impl ServerIdentity {
    pub fn is_local(&self, url: &str) -> bool {
        reqwest::Url::parse(url).is_ok_and(|url| matches!(url.host_str(), Some("localhost" | "127.0.0.1")) && url.port_or_known_default() == Some(self.port))
    }

    /// Whether `url` leads to this server's `target` (path and query).
    pub fn is_target(&self, url: &str, target: &str) -> bool {
        let local = self.is_local(url);
        let Ok(url) = reqwest::Url::parse(url) else {
            return false;
        };
        let public = || reqwest::Url::parse(&self.issuer_url).is_ok_and(|issuer| issuer.origin() == url.origin());
        let same_target = match target.split_once('?') {
            Some((path, query)) => url.path() == path && url.query() == Some(query),
            None => url.path() == target && url.query().is_none(),
        };
        same_target && (local || public())
    }

    /// The URL a request came in for.
    fn url_of(&self, host: Option<&str>, uri: &Uri) -> String {
        let issuer = reqwest::Url::parse(&self.issuer_url).ok();
        let own_authority = issuer.as_ref().map(|url| url.authority().to_string());
        let host = host.map(str::to_string).or_else(|| own_authority.clone()).unwrap_or_default();
        let scheme = issuer.as_ref().filter(|_| own_authority.as_deref() == Some(&host)).map_or("http", |url| url.scheme());
        format!("{scheme}://{host}{}", target_of(uri))
    }
}

fn target_of(uri: &Uri) -> &str {
    uri.path_and_query().map_or("/", |target| target.as_str())
}

/// Records every request the router gets, the ones it has no route for included.
pub fn record_server(router: Router, log: RequestLog, server: ServerIdentity) -> Router {
    router.layer(middleware::from_fn(move |request: Request, next: Next| {
        let (log, server) = (log.clone(), server.clone());
        async move { server_request(log, server, request, next).await }
    }))
}

async fn server_request(log: RequestLog, server: ServerIdentity, request: Request, next: Next) -> Response {
    let target = target_of(request.uri()).to_string();
    let admitted = {
        let mut state = log.lock();
        state
            .admit(&server, request.method().as_str(), &target, request.headers())
            .map(|candidates| (candidates, state.next_id()))
    };
    let Some((candidates, id)) = admitted else {
        log.notify();
        return next.run(request).await;
    };
    let children = Children { log: log.clone(), entries: Arc::default() };
    let host = request.headers().get(header::HOST).and_then(|value| value.to_str().ok());
    let url = server.url_of(host, request.uri());
    let sink = Sink::Server { log, server_id: server.id, candidates, children: children.clone() };
    let (recording, request) = begin(request, id, EntryKind::ServerRequest, &url, sink);
    let response = INBOUND.scope(children, next.run(request)).await;
    answered(recording, response)
}

/// Records requests to the callback listener in the flow it belongs to. The start page only
/// sends the browser on, so it is left out.
pub fn record_listener(router: Router, flow: Option<FlowHandle>) -> Router {
    let Some(flow) = flow else {
        return router;
    };
    router.layer(middleware::from_fn(move |request: Request, next: Next| {
        let flow = flow.clone();
        async move { listener_request(flow, request, next).await }
    }))
}

async fn listener_request(flow: FlowHandle, request: Request, next: Next) -> Response {
    let kind = match request.uri().path() {
        "/callback" => EntryKind::Callback,
        path if path.starts_with("/client-metadata/") => EntryKind::ClientMetadata,
        _ => return next.run(request).await,
    };
    if !flow.may_add_from_listener() {
        return next.run(request).await;
    }
    let host = request.headers().get(header::HOST).and_then(|value| value.to_str().ok()).unwrap_or("localhost");
    let url = format!("http://{host}{}", target_of(request.uri()));
    let id = flow.0.log.lock().next_id();
    let (recording, request) = begin(request, id, kind, &url, Sink::Listener(flow));
    answered(recording, next.run(request).await)
}

/// Put into a callback's response by its handler: why the callback was refused.
#[derive(Clone)]
pub struct CallbackProblem(pub String);

enum Sink {
    Server { log: RequestLog, server_id: i64, candidates: Candidates, children: Children },
    Listener(FlowHandle),
}

/// A request being answered. Finishes when dropped, so a connection that breaks is recorded.
struct Recording {
    open: Option<(Entry, Sink)>,
    request_body: Arc<Mutex<Body>>,
    started: Instant,
}

fn begin(request: Request, id: i64, kind: EntryKind, url: &str, sink: Sink) -> (Recording, Request) {
    let mut entry = Entry::new(id, kind, request.method().as_str(), url);
    entry.request_headers = super::store::kept_headers(request.headers());
    let request_body = Arc::new(Mutex::new(Body::expected()));
    let copy = request_body.clone();
    let request = request.map(|inner| {
        Tee::wrap(inner, move |piece| {
            let mut body = copy.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            piece.add_to(&mut body);
        })
    });
    (Recording { open: Some((entry, sink)), request_body, started: Instant::now() }, request)
}

fn answered(mut recording: Recording, response: Response) -> Response {
    if let Some((entry, _)) = &mut recording.open {
        entry.status = Some(response.status().as_u16());
        entry.response_headers = super::store::kept_headers(response.headers());
        if let Some(CallbackProblem(problem)) = response.extensions().get() {
            entry.set_error(problem);
        }
    }
    if let Some((entry, _)) = &mut recording.open {
        entry.response_body = Body::expected();
    }
    response.map(|inner| {
        Tee::wrap(inner, move |piece| {
            if let Some((entry, _)) = &mut recording.open {
                piece.add_to(&mut entry.response_body);
            }
        })
    })
}

impl Drop for Recording {
    fn drop(&mut self) {
        let Some((mut entry, sink)) = self.open.take() else {
            return;
        };
        entry.duration_ms = Some(millis_since(self.started));
        entry.request_body = std::mem::take(&mut *self.request_body.lock().unwrap_or_else(|poisoned| poisoned.into_inner()));
        if entry.status.is_none() {
            entry.set_error("The connection closed before the request was answered");
        }
        match sink {
            Sink::Listener(flow) => flow.put(entry),
            Sink::Server { log, server_id, candidates, children } => {
                let children = children.take();
                log.lock().put_inbound(entry, server_id, &candidates, children);
                log.notify();
            }
        }
    }
}

enum Piece<'a> {
    Data(&'a [u8]),
    End,
}

impl Piece<'_> {
    fn add_to(&self, body: &mut Body) {
        match self {
            Piece::Data(chunk) => body.push(chunk),
            Piece::End => body.end(),
        }
    }
}

/// Passes a body through and shows each piece of it.
struct Tee<F> {
    inner: AxumBody,
    show: F,
}

impl<F: FnMut(Piece) + Send + Unpin + 'static> Tee<F> {
    fn wrap(inner: AxumBody, mut show: F) -> AxumBody {
        if inner.is_end_stream() {
            show(Piece::End);
        }
        AxumBody::new(Tee { inner, show })
    }
}

impl<F: FnMut(Piece) + Unpin> HttpBody for Tee<F> {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    (this.show)(Piece::Data(data));
                }
                // The reader need not ask again.
                if this.inner.is_end_stream() {
                    (this.show)(Piece::End);
                }
            }
            Poll::Ready(None) => (this.show)(Piece::End),
            Poll::Ready(Some(Err(_))) | Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
