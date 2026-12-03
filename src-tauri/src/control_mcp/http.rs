// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The HTTP side of the control MCP server: connection limits, the checks every request must
//! pass before its content is read, and Streamable HTTP with JSON responses.

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, HeaderName, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::settings::{hash_key, same_hash, KeyHash};
use super::tools::ControlTools;
use super::Shared;
use crate::actions::AppContext;
use crate::mcp::{self, Outcome};

const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_CONNECTIONS: usize = 32;
const MAX_TOOL_CALLS: usize = 4;
/// Also how long an idle connection is kept.
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// Ends connections whose peer stops reading.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(300);

/// The hash a request's key must match; None turns every request away.
#[derive(Default)]
pub struct Access(RwLock<Option<KeyHash>>);

impl Access {
    pub fn set(&self, hash: Option<KeyHash>) {
        *self.0.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = hash;
    }

    /// Whether a key that let a request in still would.
    pub fn still_allows(&self, hash: &KeyHash) -> bool {
        let expected = *self.0.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        expected.is_some_and(|expected| same_hash(&expected, hash))
    }
}

struct Server {
    port: u16,
    shared: Arc<Shared>,
    tool_calls: Arc<Semaphore>,
    /// Weak so that a running server does not keep the app's state alive.
    ctx: Weak<AppContext>,
}

/// Runs until dropped, which also closes the listener and every connection.
pub async fn serve(listener: tokio::net::TcpListener, port: u16, shared: Arc<Shared>, ctx: Weak<AppContext>) {
    let server = Arc::new(Server { port, shared, tool_calls: Arc::new(Semaphore::new(MAX_TOOL_CALLS)), ctx });
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return;
        };
        while connections.try_join_next().is_some() {}
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                // Such as running out of file handles, which would otherwise spin this loop.
                log::warn!("control MCP server could not accept a connection: {}", e);
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let server = server.clone();
        connections.spawn(async move {
            let service = service_fn(move |request: Request<Incoming>| {
                let server = server.clone();
                async move { Ok::<_, Infallible>(respond(&server, request.map(Body::new)).await) }
            });
            let connection = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .max_buf_size(MAX_HEADER_BYTES)
                .serve_connection(TokioIo::new(stream), service);
            let _ = tokio::time::timeout(CONNECTION_TIMEOUT, connection).await;
            drop(slot);
        });
    }
}

async fn respond(server: &Server, request: Request<Body>) -> Response {
    let mut response = match handle(server, request).await {
        Ok(response) => response,
        Err(response) => *response,
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, header::HeaderValue::from_static("nosniff"));
    response
}

fn refuse(status: StatusCode, message: &str) -> Box<Response> {
    Box::new((status, Json(json!({ "message": message }))).into_response())
}

/// The value of a header that must not be repeated.
fn single<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

/// A page on another site can point its own host name at 127.0.0.1, but not change the Host
/// header the browser then sends.
fn host_allowed(request: &Request<Body>, port: u16) -> bool {
    let allowed = |host: &str| ["127.0.0.1", "localhost"].iter().any(|name| host.eq_ignore_ascii_case(&format!("{name}:{port}")));
    let target_allowed = request.uri().authority().is_none_or(|authority| allowed(authority.as_str()));
    target_allowed && single(request.headers(), &header::HOST).is_some_and(allowed)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let (scheme, key) = single(headers, &header::AUTHORIZATION)?.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(key)
}

async fn handle(server: &Server, request: Request<Body>) -> Result<Response, Box<Response>> {
    if !host_allowed(&request, server.port) {
        return Err(refuse(StatusCode::FORBIDDEN, "This host name is not allowed."));
    }
    // Only browsers send Origin, and no web page needs this server. A loopback origin is no
    // exception: it can be any page a local program serves, this app's OAuth servers included.
    if request.headers().contains_key(header::ORIGIN) {
        return Err(refuse(StatusCode::FORBIDDEN, "Requests from web pages are not allowed."));
    }
    let key = bearer(request.headers()).map(hash_key).filter(|hash| server.shared.access.still_allows(hash));
    let Some(key) = key else {
        // A challenge without resource_metadata: there is no authorization server to discover.
        let mut response = refuse(
            StatusCode::UNAUTHORIZED,
            "Missing or wrong access key. Use the setup command from the app's settings menu; replace the key there if it is lost.",
        );
        let challenge = header::HeaderValue::from_static("Bearer realm=\"oauth-diag-tool-control\"");
        response.headers_mut().insert(header::WWW_AUTHENTICATE, challenge);
        return Err(response);
    };
    if request.uri().path() != "/mcp" {
        return Err(refuse(StatusCode::NOT_FOUND, "Not found. The MCP endpoint is /mcp."));
    }
    if request.method() != Method::POST {
        let mut response = refuse(StatusCode::METHOD_NOT_ALLOWED, "Only POST is supported.");
        response.headers_mut().insert(header::ALLOW, header::HeaderValue::from_static("POST"));
        return Err(response);
    }
    let content_type = single(request.headers(), &header::CONTENT_TYPE).unwrap_or_default();
    if !content_type.split(';').next().unwrap_or_default().trim().eq_ignore_ascii_case("application/json") {
        return Err(refuse(StatusCode::UNSUPPORTED_MEDIA_TYPE, "Content-Type must be application/json."));
    }
    if let Some(version) = request.headers().get("mcp-protocol-version") {
        if !version.to_str().is_ok_and(mcp::is_supported_version) {
            return Err(refuse(StatusCode::BAD_REQUEST, "Unsupported MCP-Protocol-Version."));
        }
    }

    let too_large = || refuse(StatusCode::PAYLOAD_TOO_LARGE, "The request is too large.");
    let declared = single(request.headers(), &header::CONTENT_LENGTH).and_then(|length| length.parse::<u64>().ok());
    if declared.is_some_and(|length| length > MAX_BODY_BYTES as u64) {
        return Err(too_large());
    }
    let body = match tokio::time::timeout(BODY_TIMEOUT, to_bytes(request.into_body(), MAX_BODY_BYTES)).await {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => return Err(too_large()),
        Err(_) => return Err(refuse(StatusCode::REQUEST_TIMEOUT, "The request took too long to arrive.")),
    };
    let Ok(message) = serde_json::from_slice::<Value>(&body) else {
        return Err(Box::new((StatusCode::BAD_REQUEST, Json(mcp::parse_error())).into_response()));
    };

    let unavailable = || refuse(StatusCode::SERVICE_UNAVAILABLE, "The app is closing.");
    let permit = server.tool_calls.clone().acquire_owned().await.map_err(|_| unavailable())?;
    let ctx = server.ctx.upgrade().ok_or_else(unavailable)?;
    let shared = server.shared.clone();
    // Tools lock the database, wait for servers to stop and redact long texts, which would hold up other connections.
    let outcome = tokio::task::spawn_blocking(move || {
        let outcome = mcp::handle_message(&message, &ControlTools { ctx, shared, key });
        drop(permit);
        outcome
    })
    .await
    .map_err(|_| refuse(StatusCode::INTERNAL_SERVER_ERROR, "The request failed."))?;
    Ok(match outcome {
        Outcome::Reply(reply) => Json(reply).into_response(),
        Outcome::Accepted => StatusCode::ACCEPTED.into_response(),
    })
}
