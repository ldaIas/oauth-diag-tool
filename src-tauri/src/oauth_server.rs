// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The local OAuth authorization server (Axum, bound to 127.0.0.1): consent
//! page, token endpoint (client_credentials / authorization_code / refresh_token,
//! PKCE), RFC 7662 token introspection, a sample protected `/resource`, RFC 8414 authorization server metadata,
//! and RFC 9728 protected resource metadata for `/resource`. Clients are manually
//! added, registered through RFC 7591 `/register`, or identified by a Client ID
//! Metadata Document URL. Access tokens are JWTs signed with a per-server HMAC
//! key, or, when the server is an OpenID Provider, with RS256 or ML-DSA-65 keys it
//! publishes at `/jwks`; it then also issues ID tokens and serves OpenID discovery.
//! Auth codes and refresh tokens live in memory with TTLs. Callers need no credentials, so
//! request bodies, the fields the server stores, the registered clients and users, and
//! every in-memory store are bounded (see `limits`).

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Json, Redirect, Response},
    routing::{get, post},
    Router,
};
use base64::Engine;
use chrono::Utc;
use jsonwebtoken::{encode, EncodingKey, Header};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Digest};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tauri::AppHandle;
use tauri_specta::Event;

use crate::auth_server;
use crate::cimd::{self, ClientIdKind, ClientMetadata, DocumentCache};
use crate::client_assertion::{self, Assertion, ReplayCache};
use crate::dcr::{self, ClientRegistration};
use crate::jws::{self, KeyRing};
use crate::limits;
use crate::mcp;
use crate::net;
use crate::request_log::{self, RequestLog, ServerIdentity};

#[derive(Clone)]
pub struct ServerState {
    pub db: Arc<Mutex<Connection>>,
    pub server_id: i64,
    /// The loopback port it listens on
    pub port: u16,
    /// The server's public URL when one is set, else its loopback URL. Every advertised URL,
    /// the token `iss`, and the expected audiences derive from it.
    pub issuer_url: String,
    /// Advertised as `token_endpoint`
    pub token_url: String,
    /// Maps auth codes to their metadata for the authorization_code grant
    pub auth_codes: Arc<Mutex<HashMap<String, AuthCodeEntry>>>,
    /// Maps refresh tokens to their metadata
    pub refresh_tokens: Arc<Mutex<HashMap<String, RefreshTokenEntry>>>,
    /// Optional redirect URL override — when set, the authorize endpoint uses this instead of the client-provided redirect_uri
    pub redirect_url_override: Option<String>,
    /// Access token expiry in seconds (default 3600)
    pub access_token_expiry: u64,
    /// Refresh token expiry in seconds (default 86400)
    pub refresh_token_expiry: u64,
    /// How tokens are signed; created at each start, so a restart invalidates every token
    pub keys: TokenKeys,
    /// When true, authorization requires signing in (or registering) as a server user
    pub user_based: bool,
    /// Accept URL client IDs whose metadata document is fetched from the URL
    pub cimd_enabled: bool,
    /// Serve `POST /register`
    pub dcr_enabled: bool,
    /// Allow `http://` client ID URLs on loopback hosts
    pub cimd_allow_http: bool,
    /// Serve `/mcp` and its protected resource metadata
    pub mcp_enabled: bool,
    /// Serve `POST /introspect`
    pub introspection_enabled: bool,
    /// Fetched client metadata documents, keyed by client ID URL
    pub cimd_cache: DocumentCache,
    /// Fetched client JWKS, keyed by `jwks_uri`
    pub jwks_cache: DocumentCache,
    /// The `jti`s of accepted client assertions
    pub assertion_jtis: ReplayCache,
    /// Client used to fetch metadata documents; does not follow redirects
    pub http: reqwest::Client,
    /// Which hosts documents may be fetched from; restricted when the server has a public URL
    pub cimd_fetch: cimd::FetchPolicy,
    /// Tauri app handle for emitting events to the frontend; None where no UI exists (tests)
    pub app_handle: Option<AppHandle>,
    pub request_log: RequestLog,
}

#[derive(Clone)]
pub enum TokenKeys {
    /// HS256 with a secret only the server knows; no ID tokens
    Hmac(Vec<u8>),
    /// An OpenID Provider's published key pairs
    Asymmetric(Arc<KeyRing>),
}

impl TokenKeys {
    fn openid(&self) -> Option<&KeyRing> {
        match self {
            TokenKeys::Hmac(_) => None,
            TokenKeys::Asymmetric(keys) => Some(keys),
        }
    }
}

impl ServerState {
    fn emit<E: Event + Serialize + Clone>(&self, event: E) {
        if let Some(handle) = &self.app_handle {
            let _ = event.emit(handle);
        }
    }
}

#[derive(Clone, Serialize, specta::Type, tauri_specta::Event)]
#[serde(rename_all = "camelCase")]
#[tauri_specta(event_name = "resource-access")]
pub struct ResourceAccessInfo {
    pub server_id: i64,
    pub client_id: String,
    pub status: u16,
    pub error: Option<String>,
    pub timestamp: String,
    /// User the token was issued to; None for client_credentials tokens
    pub username: Option<String>,
    /// The protected resource path that was requested, e.g. `/resource` or `/mcp`
    pub path: String,
}

/// Emitted when a user registers through the login page so the UI can reload its user list.
#[derive(Clone, Serialize, specta::Type, tauri_specta::Event)]
#[serde(rename_all = "camelCase")]
#[tauri_specta(event_name = "server-users-changed")]
pub struct ServerUsersChanged {
    pub server_id: i64,
}

/// Emitted when a client registers through `/register` so the UI can reload its client list.
#[derive(Clone, Serialize, specta::Type, tauri_specta::Event)]
#[serde(rename_all = "camelCase")]
#[tauri_specta(event_name = "server-clients-changed")]
pub struct ServerClientsChanged {
    pub server_id: i64,
}

/// Emitted each time a client metadata document is fetched (cache hits do not emit).
#[derive(Clone, Serialize, specta::Type, tauri_specta::Event)]
#[serde(rename_all = "camelCase")]
#[tauri_specta(event_name = "client-metadata-fetched")]
pub struct ClientMetadataFetched {
    pub server_id: i64,
    /// The client ID URL the document was fetched from
    pub client_id: String,
    pub ok: bool,
    /// Why the document was rejected, or a confirmation when it was accepted
    pub message: String,
    pub client_name: Option<String>,
    pub timestamp: String,
}

/// How long an issued authorization code stays valid.
const AUTH_CODE_TTL_SECS: i64 = 600;

#[derive(Clone)]
pub struct AuthCodeEntry {
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub username: Option<String>,
    /// Echoed in the ID token
    pub nonce: Option<String>,
    /// When the user approved the request, as the ID token's `auth_time`
    pub auth_time: i64,
    pub expires_at: i64,
}

#[derive(Clone)]
pub struct RefreshTokenEntry {
    pub client_id: String,
    pub scope: String,
    pub username: Option<String>,
    /// Of the authorization that issued the refresh token; carried into refreshed ID tokens
    pub auth_time: i64,
    pub expires_at: i64,
}

#[derive(Serialize, Deserialize)]
struct JwtClaims {
    iss: String,
    sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    aud: Option<String>,
    exp: i64,
    iat: i64,
    scope: String,
    jti: String,
    /// RFC 9068 §2.2. `sub` would name the user if it named anyone but the client, so
    /// introspection decides whose token it is by this claim.
    client_id: String,
    /// Always serialized (null for client_credentials tokens) so consumers see a stable shape.
    username: Option<String>,
}

/// RFC 7662 §2.2. An inactive token is `{"active": false}` and nothing else.
#[derive(Serialize, Default, Debug, PartialEq)]
struct IntrospectionResponse {
    active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    /// `Bearer` for access tokens; RFC 7662 registers no value for refresh tokens, so they
    /// are `refresh_token`.
    #[serde(skip_serializing_if = "Option::is_none")]
    token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    aud: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jti: Option<String>,
}

#[derive(Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token: Option<String>,
}

/// OpenID Connect Core section 2. `sub` is the signed-in user, or the client on servers
/// without users, where no person signs in.
#[derive(Serialize)]
struct IdTokenClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    auth_time: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preferred_username: Option<String>,
}

#[derive(Serialize, Debug)]
struct ErrorResponse {
    error: String,
    error_description: String,
}

/// RFC 8414 authorization server metadata.
#[derive(Serialize)]
struct AuthorizationServerMetadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    grant_types_supported: Vec<String>,
    response_types_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Vec<String>,
    code_challenge_methods_supported: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id_metadata_document_supported: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    introspection_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    introspection_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    introspection_endpoint_auth_signing_alg_values_supported: Option<Vec<String>>,
    token_endpoint_auth_signing_alg_values_supported: Vec<String>,
    /// The fields below are present only on OpenID Providers.
    #[serde(skip_serializing_if = "Option::is_none")]
    jwks_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject_types_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token_signing_alg_values_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    userinfo_endpoint: Option<String>,
    /// The scopes the server treats specially. It accepts any other scope too.
    #[serde(skip_serializing_if = "Option::is_none")]
    scopes_supported: Option<Vec<String>>,
}

/// RFC 9728 protected resource metadata for one of this server's resources. No
/// `scopes_supported`: the resources accept tokens with any scope.
#[derive(Serialize)]
struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    bearer_methods_supported: Vec<String>,
}

#[derive(Deserialize)]
struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    state: Option<String>,
    scope: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    nonce: Option<String>,
}

pub fn build_router(state: ServerState) -> Router {
    let log = state.request_log.clone();
    let server = ServerIdentity { id: state.server_id, port: state.port, issuer_url: state.issuer_url.clone() };
    let router = Router::new()
        .route("/.well-known/oauth-authorization-server", get(authorization_server_metadata))
        .route("/.well-known/openid-configuration", get(openid_configuration))
        .route("/jwks", get(jwks_endpoint))
        .route("/userinfo", get(userinfo_endpoint).post(userinfo_endpoint))
        .route("/.well-known/oauth-protected-resource/resource", get(sample_resource_metadata))
        .route("/.well-known/oauth-protected-resource/mcp", get(mcp_resource_metadata))
        // MCP clients fall back to the root form when the path-insertion form is absent, so
        // it describes the MCP endpoint whenever that is enabled.
        .route("/.well-known/oauth-protected-resource", get(root_resource_metadata))
        .route("/authorize", get(authorize_endpoint))
        .route("/authorize", post(authorize_submit))
        .route("/token", post(token_endpoint))
        .route("/register", post(register_endpoint))
        .route("/introspect", post(introspect_endpoint))
        .route("/resource", get(resource_endpoint))
        .route("/mcp", post(mcp_post).get(mcp_method_not_allowed).delete(mcp_method_not_allowed))
        .layer(DefaultBodyLimit::max(limits::MAX_REQUEST_BODY_BYTES))
        .with_state(state);
    request_log::record_server(router, log, server)
}

async fn authorization_server_metadata(
    State(state): State<ServerState>,
) -> Json<AuthorizationServerMetadata> {
    Json(server_metadata(&state))
}

fn server_metadata(state: &ServerState) -> AuthorizationServerMetadata {
    build_metadata(
        &state.issuer_url,
        &state.token_url,
        state.cimd_enabled,
        state.dcr_enabled,
        state.introspection_enabled,
        state.keys.openid(),
    )
}

/// OpenID Connect Discovery: the same document as the RFC 8414 metadata.
async fn openid_configuration(State(state): State<ServerState>) -> Response {
    if state.keys.openid().is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    Json(server_metadata(&state)).into_response()
}

async fn jwks_endpoint(State(state): State<ServerState>) -> Response {
    match state.keys.openid() {
        Some(keys) => Json(keys.jwks(Utc::now().timestamp())).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// A resource this server protects with its own bearer tokens.
#[derive(Clone, Copy, PartialEq, Debug)]
enum ProtectedResource {
    /// The sample `GET /resource` endpoint
    Sample,
    /// The MCP endpoint
    Mcp,
}

impl ProtectedResource {
    fn path(self) -> &'static str {
        match self {
            ProtectedResource::Sample => "/resource",
            ProtectedResource::Mcp => "/mcp",
        }
    }
}

async fn sample_resource_metadata(State(state): State<ServerState>) -> Json<ProtectedResourceMetadata> {
    Json(build_protected_resource_metadata(&state.issuer_url, ProtectedResource::Sample))
}

async fn mcp_resource_metadata(State(state): State<ServerState>) -> Response {
    if !state.mcp_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    Json(build_protected_resource_metadata(&state.issuer_url, ProtectedResource::Mcp)).into_response()
}

async fn root_resource_metadata(State(state): State<ServerState>) -> Json<ProtectedResourceMetadata> {
    let resource = if state.mcp_enabled { ProtectedResource::Mcp } else { ProtectedResource::Sample };
    Json(build_protected_resource_metadata(&state.issuer_url, resource))
}

fn resource_identifier(issuer_url: &str, resource: ProtectedResource) -> String {
    format!("{}{}", issuer_url, resource.path())
}

fn protected_resource_metadata_url(issuer_url: &str, resource: ProtectedResource) -> String {
    format!("{}/.well-known/oauth-protected-resource{}", issuer_url, resource.path())
}

fn build_protected_resource_metadata(issuer_url: &str, resource: ProtectedResource) -> ProtectedResourceMetadata {
    ProtectedResourceMetadata {
        resource: resource_identifier(issuer_url, resource),
        authorization_servers: vec![issuer_url.to_string()],
        bearer_methods_supported: vec!["header".to_string()],
    }
}

fn quote_challenge_value(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// RFC 6750 `WWW-Authenticate` value. `error` is None for requests without credentials,
/// which must not be given an error code.
fn bearer_challenge(issuer_url: &str, resource: ProtectedResource, error: Option<&str>) -> HeaderValue {
    let mut value = format!(
        "Bearer realm=\"oauth-diag\", resource_metadata={}",
        quote_challenge_value(&protected_resource_metadata_url(issuer_url, resource))
    );
    if let Some(error) = error {
        value.push_str(&format!(", error={}", quote_challenge_value(error)));
    }
    HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static("Bearer"))
}

fn build_metadata(
    issuer_url: &str,
    token_url: &str,
    cimd_enabled: bool,
    dcr_enabled: bool,
    introspection_enabled: bool,
    openid: Option<&KeyRing>,
) -> AuthorizationServerMetadata {
    AuthorizationServerMetadata {
        issuer: issuer_url.to_string(),
        authorization_endpoint: format!("{}/authorize", issuer_url),
        token_endpoint: token_url.to_string(),
        grant_types_supported: vec![
            "client_credentials".to_string(),
            "authorization_code".to_string(),
            "refresh_token".to_string(),
        ],
        response_types_supported: vec!["code".to_string()],
        token_endpoint_auth_methods_supported: client_auth_methods(),
        token_endpoint_auth_signing_alg_values_supported: client_assertion::signing_algorithms(),
        code_challenge_methods_supported: vec![
            "S256".to_string(),
            "plain".to_string(),
        ],
        registration_endpoint: dcr_enabled.then(|| format!("{}/register", issuer_url)),
        client_id_metadata_document_supported: cimd_enabled.then_some(true),
        introspection_endpoint: introspection_enabled.then(|| format!("{}/introspect", issuer_url)),
        introspection_endpoint_auth_methods_supported: introspection_enabled.then(client_auth_methods),
        introspection_endpoint_auth_signing_alg_values_supported: introspection_enabled.then(client_assertion::signing_algorithms),
        jwks_uri: openid.map(|_| format!("{}/jwks", issuer_url)),
        subject_types_supported: openid.map(|_| vec!["public".to_string()]),
        id_token_signing_alg_values_supported: openid
            .map(|keys| keys.algorithms().iter().map(|alg| alg.name().to_string()).collect()),
        userinfo_endpoint: openid.map(|_| format!("{}/userinfo", issuer_url)),
        scopes_supported: openid.map(|_| vec!["openid".to_string(), "offline_access".to_string()]),
    }
}

/// How clients may authenticate at `/token` and `/introspect`.
fn client_auth_methods() -> Vec<String> {
    ["client_secret_post", "client_secret_basic", client_assertion::CLIENT_SECRET_JWT, client_assertion::PRIVATE_KEY_JWT, "none"]
        .iter()
        .map(|method| method.to_string())
        .collect()
}

/// The kind of client behind a `client_id`, which decides how it authenticates at `/token`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ClientKind {
    /// Registered with a secret or public keys; authenticates with `client_secret_basic`,
    /// `client_secret_post` or a client assertion.
    Confidential,
    /// Registered with `token_endpoint_auth_method` "none"; identified by `client_id` alone.
    Public,
    /// Identified by a metadata document URL. Treated as public even when its document makes it
    /// sign client assertions, because anyone can publish a document.
    MetadataDocument,
}

impl ClientKind {
    pub fn is_public(self) -> bool {
        !matches!(self, ClientKind::Confidential)
    }
}

#[derive(Debug, PartialEq)]
pub struct AuthenticatedClient {
    pub client_id: String,
    pub kind: ClientKind,
    /// The client's `id_token_signed_response_alg`, from its registration or metadata document
    pub signing_alg: Option<String>,
}

/// A client row as stored in `auth_server_clients`.
struct RegisteredRow {
    client_secret: String,
    client_name: String,
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: String,
    id_token_signed_response_alg: String,
    jwks: String,
    jwks_uri: String,
}

impl RegisteredRow {
    fn is_public(&self) -> bool {
        self.token_endpoint_auth_method == dcr::AUTH_METHOD_NONE
    }
}

fn lookup_registered_client(state: &ServerState, client_id: &str) -> Result<Option<RegisteredRow>, TokenError> {
    let conn = state.db.lock().map_err(|_| server_error())?;
    let result = conn.query_row(
        "SELECT client_secret, client_name, redirect_uris, token_endpoint_auth_method, id_token_signed_response_alg, jwks, jwks_uri
         FROM auth_server_clients WHERE auth_server_id = ?1 AND client_id = ?2",
        rusqlite::params![state.server_id, client_id],
        |row| {
            let redirect_uris: String = row.get(2)?;
            Ok(RegisteredRow {
                client_secret: row.get(0)?,
                client_name: row.get(1)?,
                redirect_uris: serde_json::from_str(&redirect_uris).unwrap_or_default(),
                token_endpoint_auth_method: row.get(3)?,
                id_token_signed_response_alg: row.get(4)?,
                jwks: row.get(5)?,
                jwks_uri: row.get(6)?,
            })
        },
    );
    match result {
        Ok(row) => Ok(Some(row)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => {
            log::error!("failed to look up client: {}", e);
            Err(server_error())
        }
    }
}

/// Who is asking, as the authorize pages show it. Only metadata-document and dynamic
/// clients carry anything to show.
#[derive(Default, Clone)]
struct ClientDisplay {
    name: Option<String>,
    /// Host of the client ID URL; the user's main clue to whether the client is who it claims.
    host: Option<String>,
    logo_uri: Option<String>,
    client_uri: Option<String>,
}

/// Loads and validates the metadata document for `client_id`. Documents are served from
/// the cache when present; every actual fetch emits `client-metadata-fetched`.
async fn load_client_metadata(
    state: &ServerState,
    client_id: &str,
    url: &reqwest::Url,
    redirect_uri: Option<&str>,
) -> Result<ClientMetadata, String> {
    if limits::exceeds(client_id, limits::MAX_CLIENT_ID_CHARS) {
        return Err(limits::too_long("A client ID URL", limits::MAX_CLIENT_ID_CHARS));
    }
    let recorder = request_log::current_inbound();
    let reveal = !state.cimd_fetch.is_restricted();
    if let Some(doc) = state.cimd_cache.get(client_id) {
        recorder.cache_hit(client_id, &doc.to_string());
        return cimd::validate_metadata_as(client_id, &doc, redirect_uri, reveal);
    }

    let mut parsed: Option<ClientMetadata> = None;
    let fetched = match state.cimd_fetch.client(&state.http, url).await {
        Ok(http) => cimd::fetch_document(&net::Client::new(http, recorder), url).await,
        Err(refusal) => {
            recorder.refused(url.as_str(), &refusal);
            Err(refusal)
        }
    };
    let result = match fetched {
        Ok(fetched) => cimd::parse_metadata_as(client_id, &fetched.doc, reveal).and_then(|metadata| {
            // Cached before the redirect check: the document is fine even if this request is not.
            state.cimd_cache.put(client_id, fetched.doc, fetched.ttl);
            parsed = Some(metadata.clone());
            match redirect_uri {
                Some(redirect_uri) => metadata.check_redirect_uri_as(redirect_uri, reveal).map(|()| metadata),
                None => Ok(metadata),
            }
        }),
        Err(e) => Err(e),
    };

    state.emit(ClientMetadataFetched {
        server_id: state.server_id,
        client_id: client_id.to_string(),
        ok: result.is_ok(),
        message: match &result {
            Ok(_) if redirect_uri.is_some() => "Fetched and validated; redirect_uri matches".to_string(),
            Ok(_) => "Fetched and validated".to_string(),
            Err(e) => e.clone(),
        },
        client_name: parsed.and_then(|m| m.client_name),
        timestamp: Utc::now().to_rfc3339(),
    });
    result
}

fn disabled_cimd_message() -> &'static str {
    "This server has Client ID Metadata Documents turned off, so a URL client_id cannot be resolved. Turn it on in the server settings, or use a registered client_id."
}

/// Resolves the `client_id` of an authorization request and checks the request against it.
/// Failures are complete responses: an HTML page where the user is looking at the browser, and
/// never a redirect to a redirect_uri that has not been validated.
async fn resolve_authorize_client(
    state: &ServerState,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
) -> Result<(ClientKind, ClientDisplay), Box<Response>> {
    let reject = |title: &str, message: &str| {
        Box::new(error_page(StatusCode::BAD_REQUEST, title, message, &[("Client ID", client_id), ("Redirect URI", redirect_uri)]))
    };

    let ineligible_reason = match cimd::classify_client_id(client_id, state.cimd_allow_http) {
        ClientIdKind::MetadataDocument(url) => {
            if !state.cimd_enabled {
                return Err(reject("Client metadata documents are turned off", disabled_cimd_message()));
            }
            let metadata = load_client_metadata(state, client_id, &url, Some(redirect_uri))
                .await
                .map_err(|message| reject("Client metadata document rejected", &message))?;
            if code_challenge.is_empty() {
                return Err(reject(PKCE_REQUIRED_TITLE, PKCE_REQUIRED_MESSAGE));
            }
            return Ok((
                ClientKind::MetadataDocument,
                ClientDisplay {
                    name: metadata.client_name,
                    host: Some(cimd::host_label(&url)),
                    logo_uri: metadata.logo_uri,
                    client_uri: metadata.client_uri,
                },
            ));
        }
        ClientIdKind::Ineligible(reason) => Some(reason),
        ClientIdKind::NotAUrl => None,
    };

    let Some(row) = lookup_registered_client(state, client_id).map_err(|e| Box::new(e.into_response()))? else {
        return Err(match ineligible_reason {
            Some(reason) => reject("Client ID URL not accepted", &reason),
            None => Box::new(json_error(StatusCode::UNAUTHORIZED, "invalid_client", "Unknown client_id")),
        });
    };

    if !row.redirect_uris.is_empty() && !row.redirect_uris.iter().any(|registered| registered == redirect_uri) {
        return Err(reject(
            "Redirect URI not registered",
            &format!(
                "redirect_uri \"{}\" does not exactly match any redirect URI registered for this client ({})",
                redirect_uri,
                row.redirect_uris.iter().map(|u| format!("\"{}\"", u)).collect::<Vec<_>>().join(", ")
            ),
        ));
    }
    if row.is_public() && code_challenge.is_empty() {
        return Err(reject(PKCE_REQUIRED_TITLE, PKCE_REQUIRED_MESSAGE));
    }

    let kind = if row.is_public() { ClientKind::Public } else { ClientKind::Confidential };
    let display = ClientDisplay {
        name: (!row.client_name.is_empty()).then_some(row.client_name),
        ..ClientDisplay::default()
    };
    Ok((kind, display))
}

const PKCE_REQUIRED_TITLE: &str = "PKCE required";
const PKCE_REQUIRED_MESSAGE: &str =
    "This client is a public client, which has no secret to protect the authorization code, so the request must include a code_challenge.";

type TokenError = (StatusCode, Json<ErrorResponse>);

fn json_error(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        Json(ErrorResponse { error: error.to_string(), error_description: description.to_string() }),
    )
        .into_response()
}

fn token_error(status: StatusCode, error: &str, description: &str) -> TokenError {
    (
        status,
        Json(ErrorResponse { error: error.to_string(), error_description: description.to_string() }),
    )
}

/// The first authorization request field that is longer than this server accepts, as an
/// explanation. These values are shown on the pages and kept in the authorization code.
fn authorize_field_problem(fields: [(&str, &str, usize); 7]) -> Option<String> {
    fields
        .into_iter()
        .find(|(_, value, limit)| limits::exceeds(value, *limit))
        .map(|(name, _, limit)| limits::too_long(&format!("The {name} parameter"), limit))
}

fn check_authorize_fields(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    scope: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    nonce: &str,
) -> Result<(), Box<Response>> {
    let problem = authorize_field_problem([
        ("client_id", client_id, limits::MAX_CLIENT_ID_CHARS),
        ("redirect_uri", redirect_uri, limits::MAX_REDIRECT_URI_CHARS),
        ("state", state, limits::MAX_STATE_CHARS),
        ("scope", scope, limits::MAX_SCOPE_CHARS),
        ("code_challenge", code_challenge, limits::MAX_CODE_CHALLENGE_CHARS),
        ("code_challenge_method", code_challenge_method, limits::MAX_CODE_CHALLENGE_METHOD_CHARS),
        ("nonce", nonce, limits::MAX_NONCE_CHARS),
    ]);
    match problem {
        Some(message) => Err(Box::new(error_page(StatusCode::BAD_REQUEST, "Authorization request too large", &message, &[]))),
        None => Ok(()),
    }
}

async fn authorize_endpoint(
    State(state): State<ServerState>,
    Query(params): Query<AuthorizeQuery>,
) -> Response {
    if params.response_type.as_deref() != Some("code") {
        return json_error(
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            "Only 'code' response type is supported",
        );
    }

    let client_id = params.client_id.as_deref().unwrap_or("");
    let redirect_uri = params.redirect_uri.as_deref().unwrap_or("");
    let request_state = params.state.as_deref().unwrap_or("");
    let scope = params.scope.as_deref().unwrap_or("");
    let code_challenge = params.code_challenge.as_deref().unwrap_or("");
    let code_challenge_method = params.code_challenge_method.as_deref().unwrap_or("");
    let nonce = params.nonce.as_deref().unwrap_or("");

    if let Err(response) =
        check_authorize_fields(client_id, redirect_uri, request_state, scope, code_challenge, code_challenge_method, nonce)
    {
        return *response;
    }
    let (_, client) = match resolve_authorize_client(&state, client_id, redirect_uri, code_challenge).await {
        Ok(resolved) => resolved,
        Err(response) => return *response,
    };

    let redirect_target = effective_redirect_uri(&state, redirect_uri);
    if has_scope(scope, "openid") && state.keys.openid().is_none() {
        let description = "This server is not an OpenID Provider, so it does not accept the openid scope. Turn on OpenID Connect in the server settings.";
        return match error_redirect(redirect_target, "invalid_scope", description, request_state) {
            Some(redirect) => redirect,
            None => error_page(StatusCode::BAD_REQUEST, "OpenID Connect is off", description, &[("Scope", scope)]),
        };
    }
    let request = AuthRequest {
        client_id,
        redirect_uri,
        redirect_target,
        state: request_state,
        scope,
        code_challenge,
        code_challenge_method,
        nonce,
        client: &client,
    };

    Html(if state.user_based {
        render_login_page(&request, None)
    } else {
        render_consent_page(&request)
    })
    .into_response()
}

/// An error response sent to the client's redirect URI, or None when that is not an absolute
/// http(s) URL and the error must be shown in the browser instead.
fn error_redirect(redirect_uri: &str, error: &str, description: &str, request_state: &str) -> Option<Response> {
    if !redirect_uri.starts_with("http://") && !redirect_uri.starts_with("https://") {
        return None;
    }
    let mut query = form_urlencoded::Serializer::new(String::new());
    query.append_pair("error", error);
    query.append_pair("error_description", description);
    if !request_state.is_empty() {
        query.append_pair("state", request_state);
    }
    Some(Redirect::to(&format!("{}?{}", redirect_uri, query.finish())).into_response())
}

/// The override, when configured, replaces where the code is sent. It is applied after the
/// client has been validated against the redirect_uri it actually sent.
fn effective_redirect_uri<'a>(state: &'a ServerState, client_redirect_uri: &'a str) -> &'a str {
    state.redirect_url_override.as_deref().unwrap_or(client_redirect_uri)
}

/// The OAuth request parameters carried through the authorize pages as hidden fields.
struct AuthRequest<'a> {
    client_id: &'a str,
    /// As the client sent it; it is validated against the client again on submit.
    redirect_uri: &'a str,
    /// Where the code will be sent: `redirect_uri` unless the server overrides it.
    redirect_target: &'a str,
    state: &'a str,
    scope: &'a str,
    code_challenge: &'a str,
    code_challenge_method: &'a str,
    nonce: &'a str,
    client: &'a ClientDisplay,
}

const PAGE_STYLE: &str = "\
body { font-family: sans-serif; background: #1a1a2e; color: #e0e0e0; display: flex; justify-content: center; padding: 60px; }
.card { background: #16213e; border-radius: 12px; padding: 40px; max-width: 420px; width: 100%; }
h1 { color: #e94560; font-size: 1.4em; margin-top: 0; }
h2 { color: #e94560; font-size: 1.1em; margin: 28px 0 0; }
.detail { margin: 12px 0; }
.label { color: #888; font-size: 0.85em; display: block; }
.value { color: #ccc; word-break: break-all; }
.error { background: #3a1c2a; border: 1px solid #e94560; border-radius: 6px; padding: 10px 12px; margin: 16px 0; }
input[type=text], input[type=password], textarea { box-sizing: border-box; width: 100%; background: #0f1a30; color: #e0e0e0; border: 1px solid #333; border-radius: 6px; padding: 10px; margin-top: 12px; font: inherit; }
button { background: #e94560; color: white; border: none; padding: 12px 32px; border-radius: 6px; font-size: 1em; cursor: pointer; margin-top: 20px; width: 100%; }
button:hover { background: #c73652; }
.client-host { background: #0f1a30; border: 1px solid #e94560; border-radius: 6px; padding: 10px 12px; margin: 16px 0; }
.client-host .host { color: #fff; font-size: 1.2em; font-weight: bold; word-break: break-all; display: block; }
.deny { background: #444; margin-top: 8px; }
.deny:hover { background: #555; }";

fn render_page(title: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"UTF-8\">\n<title>{title}</title>\n<style>\n{PAGE_STYLE}\n</style>\n</head>\n<body>\n<div class=\"card\">\n{body}\n</div>\n</body>\n</html>"
    )
}

fn render_hidden_fields(request: &AuthRequest, action: &str) -> String {
    let fields = [
        ("client_id", request.client_id),
        ("redirect_uri", request.redirect_uri),
        ("state", request.state),
        ("scope", request.scope),
        ("code_challenge", request.code_challenge),
        ("code_challenge_method", request.code_challenge_method),
        ("nonce", request.nonce),
        ("action", action),
    ];
    fields
        .iter()
        .map(|(name, value)| format!("<input type=\"hidden\" name=\"{}\" value=\"{}\">\n", name, html_escape(value)))
        .collect()
}

fn render_client_identity(client: &ClientDisplay) -> String {
    let mut html = String::new();
    if let Some(host) = &client.host {
        html.push_str(&format!(
            "<div class=\"client-host\"><span class=\"label\">This application is hosted at</span><span class=\"host\">{}</span></div>\n",
            html_escape(host)
        ));
    }
    let optional = [
        ("Application name", &client.name),
        ("Application website", &client.client_uri),
        ("Logo URL", &client.logo_uri),
    ];
    for (label, value) in optional {
        if let Some(value) = value {
            html.push_str(&format!(
                "<div class=\"detail\"><span class=\"label\">{}</span><span class=\"value\">{}</span></div>\n",
                label,
                html_escape(value)
            ));
        }
    }
    html
}

fn render_request_details(request: &AuthRequest) -> String {
    format!(
        "{identity}<div class=\"detail\"><span class=\"label\">Client ID</span><span class=\"value\">{}</span></div>\n\
<div class=\"detail\"><span class=\"label\">Scope</span><span class=\"value\">{}</span></div>\n\
<div class=\"detail\"><span class=\"label\">Redirect URI</span><span class=\"value\">{}</span></div>\n",
        html_escape(request.client_id),
        html_escape(request.scope),
        html_escape(request.redirect_target),
        identity = render_client_identity(request.client),
    )
}

/// Why the login page's username, password or user data cannot be accepted, if they cannot.
fn user_field_problem(username: &str, password: &str, user_data: Option<&str>) -> Option<String> {
    let too_long = |field: &str, limit| Some(limits::too_long(field, limit));
    if limits::exceeds(username, limits::MAX_USERNAME_CHARS) {
        return too_long("The username", limits::MAX_USERNAME_CHARS);
    }
    if limits::exceeds(password, limits::MAX_PASSWORD_CHARS) {
        return too_long("The password", limits::MAX_PASSWORD_CHARS);
    }
    if user_data.is_some_and(|data| limits::exceeds(data, limits::MAX_USER_DATA_CHARS)) {
        return too_long("The user data", limits::MAX_USER_DATA_CHARS);
    }
    None
}

/// A page explaining why the request cannot proceed, with the request values that matter.
fn error_page(status: StatusCode, title: &str, message: &str, details: &[(&str, &str)]) -> Response {
    let details_html: String = details
        .iter()
        .map(|(label, value)| {
            format!(
                "<div class=\"detail\"><span class=\"label\">{}</span><span class=\"value\">{}</span></div>\n",
                html_escape(label),
                html_escape(value)
            )
        })
        .collect();
    let body = format!(
        "<h1>{}</h1>\n<div class=\"error\">{}</div>\n{}",
        html_escape(title),
        html_escape(message),
        details_html
    );
    (status, Html(render_page(&html_escape(title), &body))).into_response()
}

fn render_consent_page(request: &AuthRequest) -> String {
    let body = format!(
        "<h1>Authorization Request</h1>\n{details}\
<form method=\"POST\" action=\"/authorize\">\n{approve}<button type=\"submit\">Approve</button>\n</form>\n\
<form method=\"POST\" action=\"/authorize\">\n{deny}<button type=\"submit\" class=\"deny\">Deny</button>\n</form>",
        details = render_request_details(request),
        approve = render_hidden_fields(request, "approve"),
        deny = render_hidden_fields(request, "deny"),
    );
    render_page("Authorize", &body)
}

fn render_login_page(request: &AuthRequest, error: Option<&str>) -> String {
    let error_html = error
        .map(|e| format!("<div class=\"error\">{}</div>\n", html_escape(e)))
        .unwrap_or_default();
    let body = format!(
        "<h1>Sign in to authorize</h1>\n{details}{error_html}\
<form method=\"POST\" action=\"/authorize\">\n{login}\
<input type=\"text\" name=\"username\" placeholder=\"Username\" autocomplete=\"username\">\n\
<input type=\"password\" name=\"password\" placeholder=\"Password\" autocomplete=\"current-password\">\n\
<button type=\"submit\">Sign in</button>\n</form>\n\
<form method=\"POST\" action=\"/authorize\">\n{deny}<button type=\"submit\" class=\"deny\">Deny</button>\n</form>\n\
<h2>Create user</h2>\n\
<form method=\"POST\" action=\"/authorize\">\n{register}\
<input type=\"text\" name=\"username\" placeholder=\"Username\" autocomplete=\"off\">\n\
<input type=\"password\" name=\"password\" placeholder=\"Password\" autocomplete=\"new-password\">\n\
<textarea name=\"user_data\" rows=\"3\" placeholder=\"User data (optional)\"></textarea>\n\
<button type=\"submit\">Create user and sign in</button>\n</form>",
        details = render_request_details(request),
        login = render_hidden_fields(request, "login"),
        deny = render_hidden_fields(request, "deny"),
        register = render_hidden_fields(request, "register"),
    );
    render_page("Sign in", &body)
}

async fn authorize_submit(
    State(state): State<ServerState>,
    body: String,
) -> Result<Response, TokenError> {
    let params: HashMap<String, String> = form_urlencoded::parse(body.as_bytes())
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    let client_id = params.get("client_id").cloned().unwrap_or_default();
    let client_redirect_uri = params.get("redirect_uri").cloned().unwrap_or_default();
    let request_state = params.get("state").cloned().unwrap_or_default();
    let action = params.get("action").cloned().unwrap_or_default();
    let scope = params.get("scope").cloned().unwrap_or_default();
    let code_challenge = params.get("code_challenge").cloned().unwrap_or_default();
    let code_challenge_method = params.get("code_challenge_method").cloned().unwrap_or_default();
    let nonce = params.get("nonce").cloned().unwrap_or_default();

    if let Err(response) = check_authorize_fields(
        &client_id,
        &client_redirect_uri,
        &request_state,
        &scope,
        &code_challenge,
        &code_challenge_method,
        &nonce,
    ) {
        return Ok(*response);
    }

    // The consent form's hidden fields are attacker-controllable; re-validate the client
    // against them rather than trusting them.
    let client = match resolve_authorize_client(&state, &client_id, &client_redirect_uri, &code_challenge).await {
        Ok((_, client)) => client,
        Err(response) => return Ok(*response),
    };

    let redirect_uri = effective_redirect_uri(&state, &client_redirect_uri).to_string();

    // Manually added clients have no registered redirect URIs, so any absolute http(s)
    // URL is accepted — but reject anything else (javascript:, relative, …).
    if !redirect_uri.starts_with("http://") && !redirect_uri.starts_with("https://") {
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri must be an absolute http(s) URL",
        ));
    }

    if action == "deny" {
        let mut redirect = form_urlencoded::Serializer::new(String::new());
        redirect.append_pair("error", "access_denied");
        redirect.append_pair("error_description", "User denied the request");
        if !request_state.is_empty() {
            redirect.append_pair("state", &request_state);
        }
        return Ok(Redirect::to(&format!("{}?{}", redirect_uri, redirect.finish())).into_response());
    }

    let username = if state.user_based {
        let username = params.get("username").map(|u| u.trim()).unwrap_or_default();
        let password = params.get("password").map(String::as_str).unwrap_or_default();
        let user_data = params.get("user_data").map(String::as_str);
        let field_problem = user_field_problem(username, password, user_data.filter(|_| action == "register"));
        let login_error = match action.as_str() {
            "login" | "register" if field_problem.is_some() => field_problem,
            "login" => {
                let conn = state.db.lock().map_err(|_| server_error())?;
                match auth_server::verify_user(&conn, state.server_id, username, password) {
                    Ok(true) => None,
                    Ok(false) => Some("Invalid username or password".to_string()),
                    Err(e) => {
                        log::error!("failed to verify user: {}", e);
                        return Err(server_error());
                    }
                }
            }
            "register" => {
                let conn = state.db.lock().map_err(|_| server_error())?;
                auth_server::add_self_registered_user(&conn, state.server_id, username, password, user_data).err()
            }
            _ => {
                return Err(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "This server requires signing in or creating a user",
                ));
            }
        };

        if let Some(message) = login_error {
            let request = AuthRequest {
                client_id: &client_id,
                redirect_uri: &client_redirect_uri,
                redirect_target: &redirect_uri,
                state: &request_state,
                scope: &scope,
                code_challenge: &code_challenge,
                code_challenge_method: &code_challenge_method,
                nonce: &nonce,
                client: &client,
            };
            return Ok(Html(render_login_page(&request, Some(&message))).into_response());
        }
        if action == "register" {
            state.emit(ServerUsersChanged { server_id: state.server_id });
        }
        Some(username.to_string())
    } else {
        None
    };

    // Generate an authorization code
    let code = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().timestamp();

    {
        let mut codes = state.auth_codes.lock().map_err(|_| server_error())?;
        // Abandoned flows never consume their codes, so the map is pruned and capped here.
        limits::make_room(&mut codes, limits::MAX_AUTH_CODES, now, |entry| entry.expires_at);
        codes.insert(code.clone(), AuthCodeEntry {
            client_id: client_id.clone(),
            redirect_uri: redirect_uri.clone(),
            scope: scope.clone(),
            code_challenge: if code_challenge.is_empty() { None } else { Some(code_challenge) },
            code_challenge_method: if code_challenge_method.is_empty() { None } else { Some(code_challenge_method) },
            username,
            nonce: (!nonce.is_empty()).then_some(nonce),
            auth_time: now,
            expires_at: now + AUTH_CODE_TTL_SECS,
        });
    }

    let mut redirect = form_urlencoded::Serializer::new(String::new());
    redirect.append_pair("code", &code);
    if !request_state.is_empty() {
        redirect.append_pair("state", &request_state);
    }

    Ok(Redirect::to(&format!("{}?{}", redirect_uri, redirect.finish())).into_response())
}

async fn register_endpoint(State(state): State<ServerState>, body: Bytes) -> Response {
    if !state.dcr_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }

    let registration_error = |code: &str, description: &str| json_error(StatusCode::BAD_REQUEST, code, description);
    let metadata: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(e) => {
            return registration_error("invalid_client_metadata", &format!("The request body is not valid JSON: {}", e));
        }
    };
    let registration = match dcr::validate_registration(&metadata) {
        Ok(registration) => registration,
        Err(e) => return registration_error(e.code, &e.description),
    };
    if let (Some(keys), Some(alg)) = (state.keys.openid(), &registration.id_token_signed_response_alg) {
        if !jws::Algorithm::from_name(alg).is_some_and(|alg| keys.has(alg)) {
            let supported = keys.algorithm_names();
            return registration_error(
                "invalid_client_metadata",
                &format!("id_token_signed_response_alg \"{}\" is not one this server signs with; supported: {}", alg, supported),
            );
        }
    }

    let issued = {
        let Ok(conn) = state.db.lock() else {
            return server_error().into_response();
        };
        match auth_server::dynamic_client_limit_reached(&conn, state.server_id) {
            Ok(false) => {}
            Ok(true) => {
                return registration_error(
                    "invalid_client_metadata",
                    &format!(
                        "This server already has {} registered clients, which is the most it keeps. Clients added in the app do not count toward this limit: delete some of the registered ones in the app, then register again.",
                        limits::MAX_DYNAMIC_CLIENTS_PER_SERVER
                    ),
                );
            }
            Err(e) => {
                log::error!("failed to count registered clients: {}", e);
                return server_error().into_response();
            }
        }
        match auth_server::add_dynamic_client(&conn, state.server_id, &registration) {
            Ok(issued) => issued,
            Err(e) => {
                log::error!("failed to register client: {}", e);
                return server_error().into_response();
            }
        }
    };
    state.emit(ServerClientsChanged { server_id: state.server_id });

    (
        StatusCode::CREATED,
        [
            (axum::http::header::CACHE_CONTROL, "no-store"),
            (axum::http::header::PRAGMA, "no-cache"),
        ],
        Json(registration_response(&registration, &issued)),
    )
        .into_response()
}

/// RFC 7591 section 3.2.1 response: the issued credentials plus the registered metadata.
fn registration_response(
    registration: &ClientRegistration,
    issued: &auth_server::RegisteredClient,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "client_id": issued.client_id,
        "client_id_issued_at": issued.issued_at,
        "redirect_uris": registration.redirect_uris,
        "grant_types": registration.grant_types,
        "response_types": registration.response_types,
        "token_endpoint_auth_method": registration.token_endpoint_auth_method,
    });
    if let Some(secret) = &issued.client_secret {
        body["client_secret"] = serde_json::json!(secret);
        // The generated secret never expires.
        body["client_secret_expires_at"] = serde_json::json!(0);
    }
    if !registration.client_name.is_empty() {
        body["client_name"] = serde_json::json!(registration.client_name);
    }
    if let Some(scope) = &registration.scope {
        body["scope"] = serde_json::json!(scope);
    }
    if let Some(alg) = &registration.id_token_signed_response_alg {
        body["id_token_signed_response_alg"] = serde_json::json!(alg);
    }
    if let Some(jwks) = &registration.jwks {
        body["jwks"] = jwks.clone();
    }
    if let Some(jwks_uri) = &registration.jwks_uri {
        body["jwks_uri"] = serde_json::json!(jwks_uri);
    }
    body
}

async fn token_endpoint(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: String,
) -> Result<Json<TokenResponse>, TokenError> {
    let params: Vec<(String, String)> = form_urlencoded::parse(body.as_bytes())
        .map(|(k, v): (std::borrow::Cow<str>, std::borrow::Cow<str>)| (k.to_string(), v.to_string()))
        .collect();

    let grant_type = params.iter().find(|(k, _)| k == "grant_type").map(|(_, v): &(String, String)| v.as_str());

    match grant_type {
        Some("client_credentials") => token_client_credentials(&state, &headers, &params).await,
        Some("authorization_code") => token_authorization_code(&state, &headers, &params).await,
        Some("refresh_token") => token_refresh(&state, &headers, &params).await,
        _ => Err(token_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Supported grant types: client_credentials, authorization_code, refresh_token",
        )),
    }
}

fn signing_failed(e: impl std::fmt::Display) -> TokenError {
    log::error!("failed to sign a token: {}", e);
    server_error()
}

/// OpenID Providers sign with the client's chosen algorithm and mark the token `at+jwt`
/// (RFC 9068), which tells it apart from an ID token.
fn create_jwt_access_token(
    state: &ServerState,
    client: &AuthenticatedClient,
    scope: &str,
    resource: Option<&str>,
    username: Option<&str>,
) -> Result<String, TokenError> {
    let now = Utc::now().timestamp();
    let aud = resource.map(|r| r.to_string());
    let claims = JwtClaims {
        iss: state.issuer_url.clone(),
        sub: client.client_id.clone(),
        aud,
        exp: now + state.access_token_expiry as i64,
        iat: now,
        scope: scope.to_string(),
        jti: uuid::Uuid::new_v4().to_string(),
        client_id: client.client_id.clone(),
        username: username.map(str::to_string),
    };

    match &state.keys {
        TokenKeys::Hmac(secret) => encode(&Header::default(), &claims, &EncodingKey::from_secret(secret)).map_err(signing_failed),
        TokenKeys::Asymmetric(keys) => {
            let claims = serde_json::to_value(&claims).map_err(signing_failed)?;
            keys.sign(keys.choose(client.signing_alg.as_deref()), "at+jwt", &claims).map_err(signing_failed)
        }
    }
}

/// An ID token when the server is an OpenID Provider and the grant's scope includes `openid`.
fn create_id_token(
    state: &ServerState,
    client: &AuthenticatedClient,
    scope: &str,
    username: Option<&str>,
    auth_time: i64,
    nonce: Option<&str>,
) -> Result<Option<String>, TokenError> {
    let Some(keys) = state.keys.openid().filter(|_| has_scope(scope, "openid")) else {
        return Ok(None);
    };
    let now = Utc::now().timestamp();
    let claims = IdTokenClaims {
        iss: state.issuer_url.clone(),
        sub: username.unwrap_or(&client.client_id).to_string(),
        aud: client.client_id.clone(),
        exp: now + state.access_token_expiry as i64,
        iat: now,
        auth_time,
        nonce: nonce.map(str::to_string),
        preferred_username: username.map(str::to_string),
    };
    let claims = serde_json::to_value(&claims).map_err(signing_failed)?;
    keys.sign(keys.choose(client.signing_alg.as_deref()), "JWT", &claims).map(Some).map_err(signing_failed)
}

fn create_refresh_token(
    state: &ServerState,
    client_id: &str,
    scope: &str,
    username: Option<&str>,
    auth_time: i64,
) -> Result<String, TokenError> {
    let token = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().timestamp();
    let expires_at = now + state.refresh_token_expiry as i64;

    let mut tokens = state.refresh_tokens.lock().map_err(|_| server_error())?;
    // Expired tokens are otherwise only removed when a client tries to use them.
    limits::make_room(&mut tokens, limits::MAX_REFRESH_TOKENS, now, |entry| entry.expires_at);
    tokens.insert(token.clone(), RefreshTokenEntry {
        client_id: client_id.to_string(),
        scope: scope.to_string(),
        username: username.map(str::to_string),
        auth_time,
        expires_at,
    });

    Ok(token)
}

fn has_scope(scope: &str, wanted: &str) -> bool {
    scope.split_whitespace().any(|s| s == wanted)
}

fn has_offline_access(scope: &str) -> bool {
    has_scope(scope, "offline_access")
}

/// Ok(true) = verifier matches the challenge, Ok(false) = mismatch,
/// Err(method) = unsupported code_challenge_method.
fn verify_pkce(
    expected_challenge: &str,
    method: &str,
    code_verifier: &str,
) -> Result<bool, String> {
    let computed_challenge = match method {
        "S256" => {
            let mut hasher = Sha256::new();
            hasher.update(code_verifier.as_bytes());
            let digest = hasher.finalize();
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
        }
        "plain" => code_verifier.to_string(),
        _ => return Err(method.to_string()),
    };
    Ok(computed_challenge == expected_challenge)
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

async fn token_client_credentials(
    state: &ServerState,
    headers: &HeaderMap,
    params: &[(String, String)],
) -> Result<Json<TokenResponse>, TokenError> {
    let client = authenticate_client(state, headers, params, Endpoint::Token).await?;
    if client.kind.is_public() {
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "Public clients cannot use the client_credentials grant",
        ));
    }

    let scope = param(params, "scope").unwrap_or("");
    if limits::exceeds(scope, limits::MAX_SCOPE_CHARS) {
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            &limits::too_long("The scope parameter", limits::MAX_SCOPE_CHARS),
        ));
    }
    let resource = param(params, "resource");

    let access_token = create_jwt_access_token(state, &client, scope, resource, None)?;

    let refresh_token = if has_offline_access(scope) {
        Some(create_refresh_token(state, &client.client_id, scope, None, Utc::now().timestamp())?)
    } else {
        None
    };

    // No one signs in for client_credentials, so there is no ID token.
    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: state.access_token_expiry,
        refresh_token,
        id_token: None,
    }))
}

/// Checks the PKCE parameters of a code exchange. Public clients must have started the
/// flow with a code_challenge; for everyone else PKCE applies only when one was sent.
fn check_pkce(entry: &AuthCodeEntry, code_verifier: Option<&str>, public_client: bool) -> Result<(), TokenError> {
    let Some(expected_challenge) = &entry.code_challenge else {
        return if public_client {
            Err(token_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Public clients must use PKCE, but the authorization request had no code_challenge",
            ))
        } else {
            Ok(())
        };
    };

    let code_verifier = code_verifier.ok_or_else(|| {
        token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing 'code_verifier' parameter (PKCE required)",
        )
    })?;

    let method = entry.code_challenge_method.as_deref().unwrap_or("plain");
    match verify_pkce(expected_challenge, method, code_verifier) {
        Ok(true) => Ok(()),
        Ok(false) => Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "PKCE code_verifier does not match code_challenge",
        )),
        Err(method) => Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            &format!("Unsupported code_challenge_method: {}", method),
        )),
    }
}

async fn token_authorization_code(
    state: &ServerState,
    headers: &HeaderMap,
    params: &[(String, String)],
) -> Result<Json<TokenResponse>, TokenError> {
    let code = param(params, "code").ok_or_else(|| {
        token_error(StatusCode::BAD_REQUEST, "invalid_request", "Missing 'code' parameter")
    })?;
    let redirect_uri = param(params, "redirect_uri").unwrap_or("");

    // Look up and consume the auth code
    let entry = {
        let mut codes = state.auth_codes.lock().map_err(|_| server_error())?;
        codes.remove(code)
    };

    let entry = entry
        .filter(|e| e.expires_at > Utc::now().timestamp())
        .ok_or_else(|| {
            token_error(StatusCode::BAD_REQUEST, "invalid_grant", "Invalid or expired authorization code")
        })?;

    let client = authenticate_client(state, headers, params, Endpoint::Token).await?;

    // Verify client_id matches the one from the authorize step
    if client.client_id != entry.client_id {
        return Err(token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "client_id does not match the authorization request",
        ));
    }

    // Validate redirect_uri matches
    if !redirect_uri.is_empty() && redirect_uri != entry.redirect_uri {
        return Err(token_error(StatusCode::BAD_REQUEST, "invalid_grant", "redirect_uri mismatch"));
    }

    check_pkce(&entry, param(params, "code_verifier"), client.kind.is_public())?;

    let resource = param(params, "resource");

    let username = entry.username.as_deref();
    let access_token = create_jwt_access_token(state, &client, &entry.scope, resource, username)?;
    let id_token = create_id_token(state, &client, &entry.scope, username, entry.auth_time, entry.nonce.as_deref())?;

    let refresh_token = if has_offline_access(&entry.scope) {
        Some(create_refresh_token(state, &client.client_id, &entry.scope, username, entry.auth_time)?)
    } else {
        None
    };

    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: state.access_token_expiry,
        refresh_token,
        id_token,
    }))
}

async fn token_refresh(
    state: &ServerState,
    headers: &HeaderMap,
    params: &[(String, String)],
) -> Result<Json<TokenResponse>, TokenError> {
    let refresh_token_value = param(params, "refresh_token").ok_or_else(|| {
        token_error(StatusCode::BAD_REQUEST, "invalid_request", "Missing 'refresh_token' parameter")
    })?;

    // Look up the refresh token (don't consume it — refresh tokens are reusable)
    let entry = {
        let tokens = state.refresh_tokens.lock().map_err(|_| server_error())?;
        tokens.get(refresh_token_value).cloned()
    };

    let entry = entry.ok_or_else(|| {
        token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Invalid refresh token. This server keeps refresh tokens in memory, so restarting it discards them: authorize again.",
        )
    })?;

    // Check expiration
    if Utc::now().timestamp() > entry.expires_at {
        // Remove expired token
        let mut tokens = state.refresh_tokens.lock().map_err(|_| server_error())?;
        tokens.remove(refresh_token_value);
        return Err(token_error(StatusCode::BAD_REQUEST, "invalid_grant", "Refresh token has expired"));
    }

    let client = authenticate_client(state, headers, params, Endpoint::Token).await?;

    // Verify client_id matches
    if client.client_id != entry.client_id {
        return Err(token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "client_id does not match the refresh token",
        ));
    }

    let resource = param(params, "resource");

    let username = entry.username.as_deref();
    let access_token = create_jwt_access_token(state, &client, &entry.scope, resource, username)?;
    // OpenID Connect Core 12.2: a refreshed ID token keeps auth_time and has no nonce.
    let id_token = create_id_token(state, &client, &entry.scope, username, entry.auth_time, None)?;

    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: state.access_token_expiry,
        refresh_token: None,
        id_token,
    }))
}

/// RFC 7662 token introspection. Confidential clients may introspect any token this server
/// issued; public and metadata-document clients, which prove nothing but their client ID, only
/// their own. Every other token is inactive, so the answer never tells whether another
/// client's token is valid.
async fn introspect_endpoint(State(state): State<ServerState>, headers: HeaderMap, body: String) -> Response {
    if !state.introspection_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let params: Vec<(String, String)> = form_urlencoded::parse(body.as_bytes()).into_owned().collect();
    let caller = match authenticate_client(&state, &headers, &params, Endpoint::Introspection).await {
        Ok(caller) => caller,
        Err(error) => return no_store(error.into_response()),
    };
    let Some(token) = param(&params, "token").filter(|token| !token.is_empty()) else {
        return no_store(json_error(StatusCode::BAD_REQUEST, "invalid_request", "Missing 'token' parameter"));
    };
    let mut answer = introspect(&state, token, param(&params, "token_type_hint"), Utc::now().timestamp());
    if caller.kind.is_public() && answer.client_id.as_deref() != Some(caller.client_id.as_str()) {
        answer = IntrospectionResponse::default();
    }
    no_store(Json(answer).into_response())
}

fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(axum::http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// What this server knows about `token`. The hint only decides which kind is looked up first
/// (RFC 7662 §2.1).
fn introspect(state: &ServerState, token: &str, hint: Option<&str>, now: i64) -> IntrospectionResponse {
    let access = || introspect_access_token(state, token, now);
    let refresh = || introspect_refresh_token(state, token, now);
    let found = if hint == Some("refresh_token") { refresh().or_else(access) } else { access().or_else(refresh) };
    found.unwrap_or_default()
}

/// Introspection allows no expiry leeway: a token past `exp` is no longer active.
fn introspect_access_token(state: &ServerState, token: &str, now: i64) -> Option<IntrospectionResponse> {
    let claims = verify_access_token(&state.keys, token, now).ok().filter(|claims| claims.exp > now)?;
    Some(IntrospectionResponse {
        active: true,
        scope: Some(claims.scope),
        client_id: Some(claims.client_id),
        username: claims.username,
        token_type: Some("Bearer".to_string()),
        exp: Some(claims.exp),
        iat: Some(claims.iat),
        sub: Some(claims.sub),
        aud: claims.aud,
        iss: Some(claims.iss),
        jti: Some(claims.jti),
    })
}

fn introspect_refresh_token(state: &ServerState, token: &str, now: i64) -> Option<IntrospectionResponse> {
    let entry = state.refresh_tokens.lock().ok()?.get(token).cloned().filter(|entry| entry.expires_at > now)?;
    Some(IntrospectionResponse {
        active: true,
        scope: Some(entry.scope),
        client_id: Some(entry.client_id),
        username: entry.username,
        token_type: Some("refresh_token".to_string()),
        exp: Some(entry.expires_at),
        iss: Some(state.issuer_url.clone()),
        ..Default::default()
    })
}

pub(crate) fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Credentials a token request presents: the client ID and, for confidential clients, the secret.
/// A body `client_id` without a secret is how public clients identify themselves.
fn extract_client_credentials(headers: &HeaderMap, params: &[(String, String)]) -> Option<(String, Option<String>)> {
    extract_credentials_from_body(params)
        .or_else(|| extract_credentials_from_basic_auth(headers))
        .map(|(id, secret)| (id, Some(secret)))
        .or_else(|| param(params, "client_id").map(|id| (id.to_string(), None)))
}

/// The endpoints where clients authenticate; a client assertion names one of them, or the
/// issuer, as its audience.
#[derive(Clone, Copy, Debug)]
enum Endpoint {
    Token,
    Introspection,
}

impl Endpoint {
    fn url(self, state: &ServerState) -> String {
        match self {
            Endpoint::Token => state.token_url.clone(),
            Endpoint::Introspection => format!("{}/introspect", state.issuer_url),
        }
    }
}

/// Authenticates the client of a token request and reports what kind of client it is.
/// Metadata-document clients are identified by a client ID URL whose document is
/// (re)validated here; registered public clients by their client ID alone; confidential
/// clients by their secret or a client assertion.
async fn authenticate_client(
    state: &ServerState,
    headers: &HeaderMap,
    params: &[(String, String)],
    endpoint: Endpoint,
) -> Result<AuthenticatedClient, TokenError> {
    let invalid_client = |description: &str| token_error(StatusCode::UNAUTHORIZED, "invalid_client", description);

    if let Some(assertion) = client_assertion::from_params(params) {
        let assertion = assertion.map_err(|message| invalid_client(&message))?;
        if extract_credentials_from_body(params).is_some() || extract_credentials_from_basic_auth(headers).is_some() {
            return Err(token_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "The request authenticates the client twice, with a client_assertion and with a client_secret; send only one",
            ));
        }
        return authenticate_assertion(state, assertion, endpoint).await;
    }

    let (client_id, client_secret) = extract_client_credentials(headers, params)
        .ok_or_else(|| invalid_client("Client credentials not provided"))?;

    let ineligible_reason = match cimd::classify_client_id(&client_id, state.cimd_allow_http) {
        ClientIdKind::MetadataDocument(url) => {
            if !state.cimd_enabled {
                return Err(invalid_client(disabled_cimd_message()));
            }
            let metadata = load_client_metadata(state, &client_id, &url, None)
                .await
                .map_err(|message| invalid_client(&format!("Client metadata document rejected: {}", message)))?;
            if metadata.private_key_jwt {
                return Err(invalid_client(
                    "The client's metadata document sets token_endpoint_auth_method \"private_key_jwt\", so the request must carry a client_assertion",
                ));
            }
            return Ok(AuthenticatedClient {
                client_id,
                kind: ClientKind::MetadataDocument,
                signing_alg: metadata.id_token_signed_response_alg,
            });
        }
        ClientIdKind::Ineligible(reason) => Some(reason),
        ClientIdKind::NotAUrl => None,
    };

    let Some(row) = lookup_registered_client(state, &client_id)? else {
        return Err(invalid_client(&match ineligible_reason {
            Some(reason) => format!("Unknown client_id; as a metadata document URL it is not usable: {}", reason),
            None => "Unknown client_id".to_string(),
        }));
    };

    let signing_alg = (!row.id_token_signed_response_alg.is_empty()).then(|| row.id_token_signed_response_alg.clone());
    if row.is_public() {
        return Ok(AuthenticatedClient { client_id, kind: ClientKind::Public, signing_alg });
    }
    // This tool exists to diagnose failures, so it says which part of the credentials is wrong.
    match client_secret {
        None if row.client_secret.is_empty() => Err(invalid_client(&format!(
            "This client authenticates with {}, but the request has no client_assertion",
            row.token_endpoint_auth_method
        ))),
        None => Err(invalid_client(
            "This client is confidential, but the request presented no client_secret (send it in the body or an Authorization: Basic header)",
        )),
        Some(secret) if !row.client_secret.is_empty() && secret == row.client_secret => {
            Ok(AuthenticatedClient { client_id, kind: ClientKind::Confidential, signing_alg })
        }
        Some(_) => Err(invalid_client("Invalid client_secret")),
    }
}

/// Authenticates a client by its assertion (RFC 7523): the signature with the client's secret
/// or public keys, then the claims, then that the assertion is new.
async fn authenticate_assertion(
    state: &ServerState,
    assertion: Assertion,
    endpoint: Endpoint,
) -> Result<AuthenticatedClient, TokenError> {
    let invalid_client = |description: &str| token_error(StatusCode::UNAUTHORIZED, "invalid_client", description);
    let client_id = assertion.client_id.clone();

    let (kind, signing_alg) = match cimd::classify_client_id(&client_id, state.cimd_allow_http) {
        ClientIdKind::MetadataDocument(url) => {
            if !state.cimd_enabled {
                return Err(invalid_client(disabled_cimd_message()));
            }
            let metadata = load_client_metadata(state, &client_id, &url, None)
                .await
                .map_err(|message| invalid_client(&format!("Client metadata document rejected: {}", message)))?;
            if !metadata.private_key_jwt {
                return Err(invalid_client(
                    "The client's metadata document does not set token_endpoint_auth_method \"private_key_jwt\", so it cannot authenticate with a client_assertion",
                ));
            }
            if assertion.uses_secret() {
                return Err(invalid_client(&format!(
                    "The client_assertion is signed with {}, which needs a shared secret; a metadata-document client has none, so it must sign with its private key",
                    assertion.alg
                )));
            }
            let keys = ClientKeys { jwks: metadata.jwks.as_ref(), jwks_uri: metadata.jwks_uri.as_deref(), allow_http: state.cimd_allow_http };
            verify_with_client_keys(state, &assertion, keys).await.map_err(|message| invalid_client(&message))?;
            (ClientKind::MetadataDocument, metadata.id_token_signed_response_alg)
        }
        ClientIdKind::Ineligible(_) | ClientIdKind::NotAUrl => {
            let row = lookup_registered_client(state, &client_id)?.ok_or_else(|| {
                invalid_client(&format!("Unknown client: the client_assertion's sub \"{}\" is not a client of this server", client_id))
            })?;
            if assertion.uses_secret() {
                if row.client_secret.is_empty() {
                    return Err(invalid_client(&format!(
                        "The client_assertion is signed with {}, which needs the client's secret, but this client has none",
                        assertion.alg
                    )));
                }
                client_assertion::verify_with_secret(&assertion, &row.client_secret).map_err(|message| invalid_client(&message))?;
            } else {
                let jwks = match row.jwks.as_str() {
                    "" => None,
                    text => Some(serde_json::from_str::<serde_json::Value>(text).map_err(|_| server_error())?),
                };
                let jwks_uri = Some(row.jwks_uri.as_str()).filter(|uri| !uri.is_empty());
                if jwks.is_none() && jwks_uri.is_none() {
                    return Err(invalid_client(&format!(
                        "The client_assertion is signed with {}, but this client has no public keys registered (no JWKS and no JWKS URL)",
                        assertion.alg
                    )));
                }
                let keys = ClientKeys { jwks: jwks.as_ref(), jwks_uri, allow_http: true };
                verify_with_client_keys(state, &assertion, keys).await.map_err(|message| invalid_client(&message))?;
            }
            let signing_alg = (!row.id_token_signed_response_alg.is_empty()).then(|| row.id_token_signed_response_alg.clone());
            (ClientKind::Confidential, signing_alg)
        }
    };

    let now = Utc::now().timestamp();
    let endpoint_url = endpoint.url(state);
    client_assertion::check_claims(&assertion, &[&state.issuer_url, &endpoint_url], now)
        .and_then(|()| state.assertion_jtis.record(&assertion, now))
        .map_err(|message| invalid_client(&message))?;
    Ok(AuthenticatedClient { client_id, kind, signing_alg })
}

/// Where a client's public keys are: given inline, or at a URL the server fetches.
struct ClientKeys<'a> {
    jwks: Option<&'a serde_json::Value>,
    jwks_uri: Option<&'a str>,
    /// Whether `jwks_uri` may be http on a loopback host
    allow_http: bool,
}

async fn verify_with_client_keys(state: &ServerState, assertion: &Assertion, keys: ClientKeys<'_>) -> Result<(), String> {
    if let Some(jwks) = keys.jwks {
        return client_assertion::verify_with_jwks(assertion, jwks).map(|_| ());
    }
    let Some(uri) = keys.jwks_uri else {
        return Err("The client has no public keys".to_string());
    };
    let url = client_assertion::check_jwks_uri(uri, keys.allow_http)?;
    if let Some(cached) = state.jwks_cache.get(uri) {
        // A key the cached copy lacks may have been added since, so only then is it fetched again.
        let rotated = assertion.kid.as_deref().is_some_and(|kid| !client_assertion::has_kid(&cached, kid));
        if !rotated {
            request_log::current_inbound().cache_hit(uri, &cached.to_string());
            return client_assertion::verify_with_jwks(assertion, &cached).map(|_| ());
        }
    }
    let jwks = fetch_client_jwks(state, uri, &url).await?;
    client_assertion::verify_with_jwks(assertion, &jwks).map(|_| ())
}

/// Fetches a client's JWKS under the same rules as metadata documents, and caches it.
async fn fetch_client_jwks(state: &ServerState, uri: &str, url: &reqwest::Url) -> Result<serde_json::Value, String> {
    let recorder = request_log::current_inbound();
    let http = match state.cimd_fetch.client(&state.http, url).await {
        Ok(http) => http,
        Err(refusal) => {
            recorder.refused(url.as_str(), &refusal);
            return Err(refusal);
        }
    };
    let fetched = cimd::fetch_json_object(
        &net::Client::new(http, recorder),
        url,
        client_assertion::MAX_JWKS_BYTES,
        "JWKS",
        Some(request_log::Purpose::Jwks),
    )
    .await?;
    client_assertion::validate_jwks(&fetched.doc).map_err(|e| format!("The JWKS at {}: {}", uri, e))?;
    state.jwks_cache.put(uri, fetched.doc.clone(), fetched.ttl);
    Ok(fetched.doc)
}

fn server_error() -> TokenError {
    token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "Internal server error")
}

fn extract_credentials_from_body(params: &[(String, String)]) -> Option<(String, String)> {
    let client_id = params.iter().find(|(k, _)| k == "client_id").map(|(_, v)| v.clone())?;
    let client_secret = params.iter().find(|(k, _)| k == "client_secret").map(|(_, v)| v.clone())?;
    Some((client_id, client_secret))
}

fn extract_credentials_from_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let auth_header = headers.get("authorization")?.to_str().ok()?;
    let encoded = auth_header.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(encoded).ok()?;
    let decoded_str = String::from_utf8(decoded).ok()?;
    let (client_id, client_secret) = decoded_str.split_once(':')?;
    Some((client_id.to_string(), client_secret.to_string()))
}

/// The credentials of an `Authorization: Bearer` header; the scheme is case-insensitive.
fn bearer_token(auth_header: &str) -> Option<&str> {
    let (scheme, token) = auth_header.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(token)
}

fn emit_resource_access(
    state: &ServerState,
    resource: ProtectedResource,
    client_id: &str,
    status: u16,
    error: Option<&str>,
    username: Option<&str>,
) {
    let info = ResourceAccessInfo {
        server_id: state.server_id,
        client_id: client_id.to_string(),
        status,
        error: error.map(|s| s.to_string()),
        timestamp: Utc::now().to_rfc3339(),
        username: username.map(str::to_string),
        path: resource.path().to_string(),
    };
    state.emit(info);
}

fn resource_unauthorized(
    state: &ServerState,
    resource: ProtectedResource,
    subject: &str,
    username: Option<&str>,
    challenge_error: Option<&str>,
    error: &str,
    error_description: &str,
) -> Response {
    emit_resource_access(state, resource, subject, 401, Some(error_description), username);
    (
        StatusCode::UNAUTHORIZED,
        [(axum::http::header::WWW_AUTHENTICATE, bearer_challenge(&state.issuer_url, resource, challenge_error))],
        Json(serde_json::json!({
            "error": error,
            "error_description": error_description
        })),
    )
        .into_response()
}

/// Validates the request's Bearer JWT for `resource`, answering 401 with the challenge on
/// failure. Every rejection emits a `resource-access` event; the caller emits the success one.
fn authenticate_bearer(
    state: &ServerState,
    headers: &HeaderMap,
    resource: ProtectedResource,
) -> Result<JwtClaims, Box<Response>> {
    let reject = |subject: &str, username: Option<&str>, challenge_error: Option<&str>, error: &str, description: &str| {
        Box::new(resource_unauthorized(state, resource, subject, username, challenge_error, error, description))
    };

    let Some(auth_header) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return Err(reject("", None, None, "invalid_request", "Missing Authorization header"));
    };

    // Another scheme means no Bearer credentials were presented, so no error code.
    let Some(token) = bearer_token(auth_header) else {
        return Err(reject("", None, None, "invalid_request", "Authorization header must use Bearer scheme"));
    };

    let claims = verify_access_token(&state.keys, token, Utc::now().timestamp())
        .map_err(|description| reject("", None, Some("invalid_token"), "invalid_token", &description))?;

    let expected_aud = resource_identifier(&state.issuer_url, resource);
    let token_aud = claims.aud.as_deref().unwrap_or("");
    if token_aud != expected_aud {
        return Err(reject(
            &claims.sub,
            claims.username.as_deref(),
            Some("invalid_token"),
            "invalid_token",
            &format!("Audience \"{}\" does not match resource identifier \"{}\"", token_aud, expected_aud),
        ));
    }

    Ok(claims)
}

/// How much later than `exp` a token is still accepted, as jsonwebtoken allows by default.
const EXPIRY_LEEWAY_SECS: i64 = 60;

/// Checks the signature and expiry of an access token. The audience is left to the caller,
/// so a mismatch can be reported with the actual claim value.
fn verify_access_token(keys: &TokenKeys, token: &str, now: i64) -> Result<JwtClaims, String> {
    match keys {
        TokenKeys::Hmac(secret) => {
            let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
            validation.validate_aud = false;
            jsonwebtoken::decode::<JwtClaims>(token, &jsonwebtoken::DecodingKey::from_secret(secret), &validation)
                .map(|data| data.claims)
                .map_err(|e| {
                    if matches!(e.kind(), jsonwebtoken::errors::ErrorKind::InvalidSignature) {
                        "Token signature is not valid for this server. The signing key changes each time the server starts, so tokens issued before a restart are rejected: get a new token.".to_string()
                    } else {
                        format!("Token validation failed: {}", e)
                    }
                })
        }
        TokenKeys::Asymmetric(keys) => {
            let (header, payload) = keys.verify(token, now)?;
            let typ = header.get("typ").and_then(serde_json::Value::as_str).unwrap_or("");
            if typ != "at+jwt" {
                return Err(format!(
                    "Token typ is \"{}\", not \"at+jwt\": it is not an access token from this server (an ID token cannot be used as one)",
                    typ
                ));
            }
            let claims: JwtClaims =
                serde_json::from_value(payload).map_err(|e| format!("Token validation failed: {}", e))?;
            if claims.exp + EXPIRY_LEEWAY_SECS < now {
                return Err("Token validation failed: ExpiredSignature".to_string());
            }
            Ok(claims)
        }
    }
}

/// The response body for an authenticated request. Read at request time so edits to a
/// user's data show up with already-issued tokens.
fn authenticated_body(state: &ServerState, claims: &JwtClaims) -> serde_json::Value {
    let user_data = claims.username.as_deref().and_then(|username| {
        let conn = state.db.lock().ok()?;
        auth_server::lookup_user_data(&conn, state.server_id, username).ok().flatten()
    });
    resource_body(claims, user_data.as_deref(), state.user_based)
}

async fn resource_endpoint(State(state): State<ServerState>, headers: HeaderMap) -> Response {
    let claims = match authenticate_bearer(&state, &headers, ProtectedResource::Sample) {
        Ok(claims) => claims,
        Err(response) => return *response,
    };
    emit_resource_access(&state, ProtectedResource::Sample, &claims.sub, 200, None, claims.username.as_deref());
    (StatusCode::OK, Json(authenticated_body(&state, &claims))).into_response()
}

/// OpenID Connect Core §5.3. Takes any access token this server issued with the `openid`
/// scope, from the `Authorization` header only. `sub` is the one the ID token carries.
async fn userinfo_endpoint(State(state): State<ServerState>, headers: HeaderMap) -> Response {
    if state.keys.openid().is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    // RFC 6750 §3: no error code when no Bearer credentials were presented.
    let refuse = |status: StatusCode, error: Option<&str>, description: &str| {
        let mut challenge = "Bearer realm=\"oauth-diag\"".to_string();
        if let Some(error) = error {
            challenge.push_str(&format!(", error={}", quote_challenge_value(error)));
        }
        let mut response = json_error(status, error.unwrap_or("invalid_request"), description);
        if let Ok(value) = HeaderValue::from_str(&challenge) {
            response.headers_mut().insert(axum::http::header::WWW_AUTHENTICATE, value);
        }
        response
    };
    let Some(token) = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(bearer_token) else {
        return refuse(StatusCode::UNAUTHORIZED, None, "Send the access token as an Authorization: Bearer header");
    };
    let claims = match verify_access_token(&state.keys, token, Utc::now().timestamp()) {
        Ok(claims) => claims,
        Err(description) => return refuse(StatusCode::UNAUTHORIZED, Some("invalid_token"), &description),
    };
    if !has_scope(&claims.scope, "openid") {
        return refuse(StatusCode::FORBIDDEN, Some("insufficient_scope"), "The access token was not issued for the openid scope");
    }
    let user_data = claims.username.as_deref().and_then(|username| {
        let conn = state.db.lock().ok()?;
        auth_server::lookup_user_data(&conn, state.server_id, username).ok().flatten()
    });
    let mut body = serde_json::json!({ "sub": claims.username.as_deref().unwrap_or(&claims.client_id) });
    if let Some(username) = &claims.username {
        body["preferred_username"] = serde_json::json!(username);
    }
    if let Some(user_data) = user_data {
        body["user_data"] = serde_json::json!(user_data);
    }
    (StatusCode::OK, [(axum::http::header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

fn mcp_json_response(status: StatusCode, body: &serde_json::Value) -> Response {
    (status, Json(body.clone())).into_response()
}

async fn mcp_method_not_allowed(State(state): State<ServerState>, headers: HeaderMap) -> Response {
    if !state.mcp_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    // Authentication comes first so a client probing with GET still gets the 401 challenge
    // that starts discovery.
    if let Err(response) = authenticate_bearer(&state, &headers, ProtectedResource::Mcp) {
        return *response;
    }
    // This endpoint never opens a server-initiated SSE stream or ends sessions.
    (StatusCode::METHOD_NOT_ALLOWED, [(axum::http::header::ALLOW, "POST")]).into_response()
}

async fn mcp_post(State(state): State<ServerState>, headers: HeaderMap, body: Bytes) -> Response {
    if !state.mcp_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }

    // Guards against DNS rebinding: a browser page on another origin must not reach this server.
    if let Some(origin) = headers.get(axum::http::header::ORIGIN) {
        if !origin.to_str().map(mcp::origin_allowed).unwrap_or(false) {
            return json_error(StatusCode::FORBIDDEN, "forbidden", "Origin is not allowed");
        }
    }

    let claims = match authenticate_bearer(&state, &headers, ProtectedResource::Mcp) {
        Ok(claims) => claims,
        Err(response) => return *response,
    };
    emit_resource_access(&state, ProtectedResource::Mcp, &claims.sub, 200, None, claims.username.as_deref());

    if let Some(version) = headers.get("mcp-protocol-version") {
        if !version.to_str().map(mcp::is_supported_version).unwrap_or(false) {
            return json_error(StatusCode::BAD_REQUEST, "invalid_request", "Unsupported MCP-Protocol-Version");
        }
    }

    let message: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(message) => message,
        Err(_) => return mcp_json_response(StatusCode::BAD_REQUEST, &mcp::parse_error()),
    };
    let context = mcp::McpContext { whoami: authenticated_body(&state, &claims) };
    match mcp::handle_message(&message, &context) {
        mcp::Outcome::Reply(reply) => mcp_json_response(StatusCode::OK, &reply),
        mcp::Outcome::Accepted => StatusCode::ACCEPTED.into_response(),
    }
}

/// User-based servers return only the user's fields; free-access servers echo the token claims too.
fn resource_body(claims: &JwtClaims, user_data: Option<&str>, user_based: bool) -> serde_json::Value {
    if user_based {
        return serde_json::json!({ "username": claims.username, "userData": user_data });
    }
    let mut body = serde_json::to_value(claims).unwrap_or_default();
    body["userData"] = serde_json::json!(user_data);
    body
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::net::Net;
    use crate::auth_client::{callback_url, code_exchange_request, post_token_request, refresh_token_flow, AuthResponse, ResolvedClientConfig};
    use crate::client_registration::{self, AssertionAudience, RegistrationMode, TokenAuthMethod};
    use std::collections::HashSet;

    static NO_CLIENT_DISPLAY: ClientDisplay = ClientDisplay { name: None, host: None, logo_uri: None, client_uri: None };

    #[test]
    fn metadata_issuer_and_endpoints_match_server_urls() {
        let json = serde_json::to_value(build_metadata(
            "http://localhost:9500",
            "http://localhost:9500/token",
            true,
            true,
            true,
            None,
        ))
        .unwrap();
        assert_eq!(json["issuer"], "http://localhost:9500");
        assert_eq!(json["authorization_endpoint"], "http://localhost:9500/authorize");
        assert_eq!(json["token_endpoint"], "http://localhost:9500/token");
        assert_eq!(json["introspection_endpoint"], "http://localhost:9500/introspect");
        assert_eq!(
            json["introspection_endpoint_auth_methods_supported"],
            serde_json::json!(["client_secret_post", "client_secret_basic", "client_secret_jwt", "private_key_jwt", "none"])
        );
    }

    fn s256_challenge(verifier: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(verifier.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize())
    }

    fn sample_claims(username: Option<&str>) -> JwtClaims {
        JwtClaims {
            iss: "http://localhost:9000".to_string(),
            sub: "client-1".to_string(),
            aud: Some("http://localhost:9000/resource".to_string()),
            exp: 2,
            iat: 1,
            scope: "openid".to_string(),
            jti: "jti-1".to_string(),
            client_id: "client-1".to_string(),
            username: username.map(str::to_string),
        }
    }

    #[test]
    fn resource_body_user_based_has_only_user_fields() {
        let body = resource_body(&sample_claims(Some("alice")), Some("alice data"), true);
        assert_eq!(body, serde_json::json!({ "username": "alice", "userData": "alice data" }));
    }

    #[test]
    fn resource_body_free_access_includes_claims() {
        let body = resource_body(&sample_claims(None), None, false);
        assert_eq!(body["sub"], "client-1");
        assert_eq!(body["scope"], "openid");
        assert_eq!(body["username"], serde_json::Value::Null);
        assert_eq!(body["userData"], serde_json::Value::Null);
    }

    #[test]
    fn protected_resource_metadata_names_the_resource_and_issuer() {
        let json = serde_json::to_value(build_protected_resource_metadata("http://localhost:9500", ProtectedResource::Sample)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "resource": "http://localhost:9500/resource",
                "authorization_servers": ["http://localhost:9500"],
                "bearer_methods_supported": ["header"],
            })
        );
    }

    #[test]
    fn protected_resource_metadata_url_uses_path_insertion_form() {
        assert_eq!(
            protected_resource_metadata_url("http://localhost:9500", ProtectedResource::Sample),
            "http://localhost:9500/.well-known/oauth-protected-resource/resource"
        );
    }

    #[test]
    fn bearer_challenge_without_error_has_no_error_param() {
        let value = bearer_challenge("http://localhost:9500", ProtectedResource::Sample, None);
        assert_eq!(
            value.to_str().unwrap(),
            "Bearer realm=\"oauth-diag\", resource_metadata=\"http://localhost:9500/.well-known/oauth-protected-resource/resource\""
        );
    }

    #[test]
    fn bearer_challenge_with_error_appends_it_after_resource_metadata() {
        let value = bearer_challenge("http://localhost:9500", ProtectedResource::Sample, Some("invalid_token"));
        assert_eq!(
            value.to_str().unwrap(),
            "Bearer realm=\"oauth-diag\", resource_metadata=\"http://localhost:9500/.well-known/oauth-protected-resource/resource\", error=\"invalid_token\""
        );
    }

    #[test]
    fn bearer_challenge_round_trips_through_the_client_parser() {
        let value = bearer_challenge("http://localhost:9500", ProtectedResource::Sample, Some("invalid_token"));
        let values = vec![value.to_str().unwrap().to_string()];
        assert_eq!(
            crate::discovery::bearer_param(&values, "resource_metadata").as_deref(),
            Some("http://localhost:9500/.well-known/oauth-protected-resource/resource")
        );
        assert_eq!(crate::discovery::bearer_param(&values, "error").as_deref(), Some("invalid_token"));
    }

    #[test]
    fn quote_challenge_value_escapes_quotes_and_backslashes() {
        assert_eq!(quote_challenge_value(r#"a"b\c"#), r#""a\"b\\c""#);
    }

    #[test]
    fn bearer_challenge_falls_back_to_bare_scheme_for_unrepresentable_values() {
        let value = bearer_challenge("http://localhost:9500\n", ProtectedResource::Sample, None);
        assert_eq!(value.to_str().unwrap(), "Bearer");
    }

    #[test]
    fn bearer_token_accepts_any_scheme_case_and_rejects_other_schemes() {
        assert_eq!(bearer_token("Bearer abc"), Some("abc"));
        assert_eq!(bearer_token("bearer abc"), Some("abc"));
        assert_eq!(bearer_token("Basic abc"), None);
        assert_eq!(bearer_token("Bearer"), None);
    }

    #[test]
    fn html_escape_escapes_all_special_characters() {
        assert_eq!(
            html_escape(r#"<a href="x" onclick='y'>&</a>"#),
            "&lt;a href=&quot;x&quot; onclick=&#39;y&#39;&gt;&amp;&lt;/a&gt;"
        );
    }

    #[test]
    fn html_escape_leaves_plain_text_untouched() {
        assert_eq!(html_escape(""), "");
        assert_eq!(html_escape("plain text 123"), "plain text 123");
    }

    #[test]
    fn has_offline_access_matches_exact_scope_token() {
        assert!(has_offline_access("offline_access"));
        assert!(has_offline_access("openid profile offline_access email"));
        assert!(!has_offline_access("offline_access2"));
        assert!(!has_offline_access("my_offline_access"));
        assert!(!has_offline_access(""));
    }

    #[test]
    fn verify_pkce_s256_accepts_matching_verifier() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(verify_pkce(&s256_challenge(verifier), "S256", verifier), Ok(true));
    }

    #[test]
    fn verify_pkce_s256_rejects_wrong_verifier() {
        let challenge = s256_challenge("correct-verifier");
        assert_eq!(verify_pkce(&challenge, "S256", "wrong-verifier"), Ok(false));
    }

    #[test]
    fn verify_pkce_plain_compares_directly() {
        assert_eq!(verify_pkce("abc123", "plain", "abc123"), Ok(true));
        assert_eq!(verify_pkce("abc123", "plain", "xyz789"), Ok(false));
    }

    #[test]
    fn verify_pkce_rejects_unsupported_method() {
        assert_eq!(
            verify_pkce("whatever", "S512", "whatever"),
            Err("S512".to_string())
        );
    }

    fn body_params(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn extract_credentials_from_body_requires_both_fields() {
        let params = body_params(&[("client_secret", "s3cret"), ("client_id", "my-client")]);
        assert_eq!(
            extract_credentials_from_body(&params),
            Some(("my-client".to_string(), "s3cret".to_string()))
        );

        let only_id = body_params(&[("client_id", "my-client")]);
        assert_eq!(extract_credentials_from_body(&only_id), None);

        let only_secret = body_params(&[("client_secret", "s3cret")]);
        assert_eq!(extract_credentials_from_body(&only_secret), None);

        assert_eq!(extract_credentials_from_body(&[]), None);
    }

    fn headers_with_authorization(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_str(value).unwrap());
        headers
    }

    #[test]
    fn extract_credentials_from_basic_auth_decodes_valid_header() {
        let encoded = base64::engine::general_purpose::STANDARD.encode("my-client:s3cret");
        let headers = headers_with_authorization(&format!("Basic {}", encoded));
        assert_eq!(
            extract_credentials_from_basic_auth(&headers),
            Some(("my-client".to_string(), "s3cret".to_string()))
        );
    }

    #[test]
    fn extract_credentials_from_basic_auth_splits_on_first_colon() {
        let encoded = base64::engine::general_purpose::STANDARD.encode("id:se:cr:et");
        let headers = headers_with_authorization(&format!("Basic {}", encoded));
        assert_eq!(
            extract_credentials_from_basic_auth(&headers),
            Some(("id".to_string(), "se:cr:et".to_string()))
        );
    }

    #[test]
    fn extract_credentials_from_basic_auth_rejects_bad_input() {
        assert_eq!(extract_credentials_from_basic_auth(&HeaderMap::new()), None);

        let bearer = headers_with_authorization("Bearer sometoken");
        assert_eq!(extract_credentials_from_basic_auth(&bearer), None);

        let bad_base64 = headers_with_authorization("Basic !!!not-base64!!!");
        assert_eq!(extract_credentials_from_basic_auth(&bad_base64), None);

        let no_colon = base64::engine::general_purpose::STANDARD.encode("nocolonhere");
        let headers = headers_with_authorization(&format!("Basic {}", no_colon));
        assert_eq!(extract_credentials_from_basic_auth(&headers), None);
    }

    fn sample_request<'a>() -> AuthRequest<'a> {
        AuthRequest {
            client_id: "client<1>",
            redirect_uri: "http://localhost/cb?a=1&b=\"2\"",
            redirect_target: "http://localhost/cb?a=1&b=\"2\"",
            client: &NO_CLIENT_DISPLAY,
            state: "st'ate",
            scope: "openid <b>",
            code_challenge: "chal",
            code_challenge_method: "S256",
            nonce: "n<1>",
        }
    }

    #[test]
    fn hidden_fields_escape_values_and_set_action() {
        let html = render_hidden_fields(&sample_request(), "login");
        assert!(html.contains("name=\"client_id\" value=\"client&lt;1&gt;\""));
        assert!(html.contains("value=\"http://localhost/cb?a=1&amp;b=&quot;2&quot;\""));
        assert!(html.contains("value=\"st&#39;ate\""));
        assert!(html.contains("name=\"action\" value=\"login\""));
        assert!(!html.contains("client<1>"));
    }

    #[test]
    fn consent_page_has_approve_and_deny_without_login_form() {
        let html = render_consent_page(&sample_request());
        assert!(html.contains("value=\"approve\""));
        assert!(html.contains("value=\"deny\""));
        assert!(!html.contains("name=\"password\""));
        assert!(html.contains("openid &lt;b&gt;"));
    }

    #[test]
    fn login_page_escapes_values_and_includes_error() {
        let html = render_login_page(&sample_request(), Some("bad <script>alert(1)</script>"));
        assert!(html.contains("bad &lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("client&lt;1&gt;"));
        assert!(!html.contains("client<1>"));
        assert!(html.contains("value=\"login\""));
        assert!(html.contains("value=\"register\""));
        assert!(html.contains("value=\"deny\""));
        assert!(!html.contains("value=\"approve\""));
        assert!(html.contains("name=\"user_data\""));
    }

    #[test]
    fn login_page_without_error_has_no_error_block() {
        let html = render_login_page(&sample_request(), None);
        assert!(!html.contains("class=\"error\""));
    }

    #[test]
    fn metadata_advertises_public_auth_and_enabled_registration_methods() {
        let on = serde_json::to_value(build_metadata("http://localhost:9500", "http://localhost:9500/token", true, true, true, None)).unwrap();
        assert_eq!(on["client_id_metadata_document_supported"], true);
        assert_eq!(on["registration_endpoint"], "http://localhost:9500/register");
        assert!(on["token_endpoint_auth_methods_supported"].as_array().unwrap().contains(&serde_json::json!("none")));

        let off = serde_json::to_value(build_metadata("http://localhost:9500", "http://localhost:9500/token", false, false, false, None)).unwrap();
        assert!(off.get("client_id_metadata_document_supported").is_none());
        assert!(off.get("registration_endpoint").is_none());
        assert!(off.get("introspection_endpoint").is_none());
        assert!(off.get("introspection_endpoint_auth_methods_supported").is_none());
        assert!(off["token_endpoint_auth_methods_supported"].as_array().unwrap().contains(&serde_json::json!("none")));
    }

    #[test]
    fn metadata_supports_each_method_independently() {
        let cimd_only = serde_json::to_value(build_metadata("http://x:1", "http://x:1/token", true, false, false, None)).unwrap();
        assert_eq!(cimd_only["client_id_metadata_document_supported"], true);
        assert!(cimd_only.get("registration_endpoint").is_none());

        let dcr_only = serde_json::to_value(build_metadata("http://x:1", "http://x:1/token", false, true, false, None)).unwrap();
        assert!(dcr_only.get("client_id_metadata_document_supported").is_none());
        assert_eq!(dcr_only["registration_endpoint"], "http://x:1/register");
    }

    #[test]
    fn consent_page_shows_client_host_and_escaped_document_fields() {
        let client = ClientDisplay {
            name: Some("<b>Evil</b>".to_string()),
            host: Some("app.example.com:8443".to_string()),
            logo_uri: Some("https://app.example.com/logo.png?a=1&b=2".to_string()),
            client_uri: Some("https://app.example.com".to_string()),
        };
        let request = AuthRequest { client: &client, ..sample_request() };
        let html = render_consent_page(&request);
        assert!(html.contains("class=\"client-host\""));
        assert!(html.contains("app.example.com:8443"));
        assert!(html.contains("&lt;b&gt;Evil&lt;/b&gt;"));
        assert!(!html.contains("<b>Evil</b>"));
        assert!(html.contains("logo.png?a=1&amp;b=2"));
        assert!(!html.contains("<img"));
    }

    #[test]
    fn login_page_shows_client_host_too() {
        let client = ClientDisplay { host: Some("app.example.com".to_string()), ..ClientDisplay::default() };
        let request = AuthRequest { client: &client, ..sample_request() };
        assert!(render_login_page(&request, None).contains("app.example.com"));
    }

    #[test]
    fn pages_without_a_client_identity_have_no_host_block() {
        assert!(!render_consent_page(&sample_request()).contains("client-host\""));
    }

    #[test]
    fn hidden_redirect_uri_is_the_clients_while_the_page_shows_the_target() {
        let request = AuthRequest { redirect_target: "http://override/cb", ..sample_request() };
        assert!(render_hidden_fields(&request, "approve").contains("value=\"http://localhost/cb?a=1&amp;b=&quot;2&quot;\""));
        assert!(render_consent_page(&request).contains("http://override/cb"));
    }

    #[tokio::test]
    async fn error_page_escapes_everything_it_shows() {
        let response = error_page(
            StatusCode::BAD_REQUEST,
            "<title>",
            "bad <script>alert(1)</script>",
            &[("Client <ID>", "https://x/<y>")],
        );
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<y>"));
        assert!(html.contains("bad &lt;script&gt;"));
        assert!(html.contains("Client &lt;ID&gt;"));
    }

    #[test]
    fn registration_response_for_a_public_client_has_no_secret_fields() {
        let registration = ClientRegistration {
            client_name: "App".to_string(),
            redirect_uris: vec!["http://localhost/cb".to_string()],
            grant_types: vec!["authorization_code".to_string()],
            response_types: vec!["code".to_string()],
            token_endpoint_auth_method: "none".to_string(),
            scope: Some("openid".to_string()),
            id_token_signed_response_alg: Some("ML-DSA-65".to_string()),
            jwks: None,
            jwks_uri: None,
        };
        let issued = auth_server::RegisteredClient { client_id: "abc".to_string(), client_secret: None, issued_at: 42 };
        let body = registration_response(&registration, &issued);
        assert_eq!(body["client_id"], "abc");
        assert_eq!(body["client_id_issued_at"], 42);
        assert_eq!(body["client_name"], "App");
        assert_eq!(body["scope"], "openid");
        assert_eq!(body["id_token_signed_response_alg"], "ML-DSA-65");
        assert_eq!(body["token_endpoint_auth_method"], "none");
        assert_eq!(body["redirect_uris"], serde_json::json!(["http://localhost/cb"]));
        assert!(body.get("client_secret").is_none());
        assert!(body.get("client_secret_expires_at").is_none());
    }

    #[test]
    fn registration_response_for_a_confidential_client_never_expires_the_secret() {
        let registration = ClientRegistration {
            client_name: String::new(),
            redirect_uris: vec![],
            grant_types: vec!["client_credentials".to_string()],
            response_types: vec!["code".to_string()],
            token_endpoint_auth_method: "client_secret_basic".to_string(),
            scope: None,
            id_token_signed_response_alg: None,
            jwks: None,
            jwks_uri: None,
        };
        let issued = auth_server::RegisteredClient { client_id: "abc".to_string(), client_secret: Some("s".to_string()), issued_at: 1 };
        let body = registration_response(&registration, &issued);
        assert_eq!(body["client_secret"], "s");
        assert_eq!(body["client_secret_expires_at"], 0);
        assert!(body.get("client_name").is_none());
    }

    #[test]
    fn client_credentials_prefer_body_secret_then_basic_then_bare_client_id() {
        let basic = headers_with_authorization(&format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("basic-id:basic-secret")
        ));
        let both = body_params(&[("client_id", "body-id"), ("client_secret", "body-secret")]);
        assert_eq!(
            extract_client_credentials(&basic, &both),
            Some(("body-id".to_string(), Some("body-secret".to_string())))
        );
        assert_eq!(
            extract_client_credentials(&basic, &body_params(&[("grant_type", "x")])),
            Some(("basic-id".to_string(), Some("basic-secret".to_string())))
        );
        assert_eq!(
            extract_client_credentials(&HeaderMap::new(), &body_params(&[("client_id", "public-id")])),
            Some(("public-id".to_string(), None))
        );
        assert_eq!(extract_client_credentials(&HeaderMap::new(), &[]), None);
    }

    fn pkce_entry(challenge: Option<&str>) -> AuthCodeEntry {
        AuthCodeEntry {
            client_id: "c".to_string(),
            redirect_uri: "http://localhost/cb".to_string(),
            scope: String::new(),
            code_challenge: challenge.map(str::to_string),
            code_challenge_method: challenge.map(|_| "S256".to_string()),
            username: None,
            nonce: None,
            auth_time: 0,
            expires_at: i64::MAX,
        }
    }

    fn error_of(result: Result<(), TokenError>) -> (StatusCode, String) {
        let (status, Json(body)) = result.unwrap_err();
        (status, body.error)
    }

    #[test]
    fn check_pkce_requires_a_challenge_for_public_clients() {
        let (status, error) = error_of(check_pkce(&pkce_entry(None), Some("v"), true));
        assert_eq!((status, error.as_str()), (StatusCode::BAD_REQUEST, "invalid_grant"));
        assert!(check_pkce(&pkce_entry(None), None, false).is_ok());
    }

    #[test]
    fn check_pkce_requires_and_verifies_the_verifier_when_a_challenge_exists() {
        let entry = pkce_entry(Some(&s256_challenge("good-verifier")));
        assert_eq!(error_of(check_pkce(&entry, None, true)).1, "invalid_request");
        assert_eq!(error_of(check_pkce(&entry, None, false)).1, "invalid_request");
        assert_eq!(error_of(check_pkce(&entry, Some("bad-verifier"), true)).1, "invalid_grant");
        assert!(check_pkce(&entry, Some("good-verifier"), true).is_ok());
        assert!(check_pkce(&entry, Some("good-verifier"), false).is_ok());
    }

    #[test]
    fn client_kind_publicness() {
        assert!(!ClientKind::Confidential.is_public());
        assert!(ClientKind::Public.is_public());
        assert!(ClientKind::MetadataDocument.is_public());
    }

    pub(crate) mod harness {
        use super::*;
        use axum::routing::get;
        use axum::Router;
        use std::sync::atomic::{AtomicUsize, Ordering};

        pub const REDIRECT: &str = "http://127.0.0.1:7777/callback";
        pub const VERIFIER: &str = "a-sufficiently-long-code-verifier-for-tests-0123456789";

        pub struct TestServer {
            pub base: String,
            pub state: ServerState,
            pub http: reqwest::Client,
        }

        pub fn test_state(port: u16) -> ServerState {
            let conn = crate::db::open_test_connection();
            conn.execute(
                "INSERT INTO server_configs (config_name, auth_server_url, token_url) VALUES ('t', 'http://localhost:1', 'http://localhost:1/token')",
                [],
            )
            .unwrap();
            ServerState {
                db: Arc::new(Mutex::new(conn)),
                server_id: 1,
                port,
                issuer_url: format!("http://127.0.0.1:{}", port),
                token_url: format!("http://127.0.0.1:{}/token", port),
                auth_codes: Arc::new(Mutex::new(HashMap::new())),
                refresh_tokens: Arc::new(Mutex::new(HashMap::new())),
                redirect_url_override: None,
                access_token_expiry: 3600,
                refresh_token_expiry: 86400,
                keys: TokenKeys::Hmac(vec![7; 32]),
                user_based: false,
                cimd_enabled: true,
                dcr_enabled: true,
                cimd_allow_http: true,
                mcp_enabled: false,
                introspection_enabled: true,
                cimd_cache: DocumentCache::default(),
                jwks_cache: DocumentCache::default(),
                assertion_jtis: ReplayCache::default(),
                http: cimd::http_client(),
                cimd_fetch: cimd::FetchPolicy::default(),
                app_handle: None,
                request_log: RequestLog::default(),
            }
        }

        /// Serves the router for a state built by `configure` on an ephemeral loopback port.
        pub async fn start(configure: impl FnOnce(&mut ServerState)) -> TestServer {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let mut state = test_state(port);
            configure(&mut state);
            let router = build_router(state.clone());
            tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            TestServer {
                base: format!("http://127.0.0.1:{}", port),
                state,
                http: reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap(),
            }
        }

        pub struct MockRoute {
            pub path: &'static str,
            pub status: StatusCode,
            pub headers: Vec<(&'static str, &'static str)>,
            pub body: Vec<u8>,
        }

        /// Serves metadata documents; the counter reports how many requests reached it.
        pub async fn start_mock(routes: Vec<MockRoute>) -> (String, Arc<AtomicUsize>) {
            let hits = Arc::new(AtomicUsize::new(0));
            let mut router = Router::new();
            for route in routes {
                let hits = hits.clone();
                let route = Arc::new(route);
                router = router.route(
                    route.path,
                    get(move || {
                        let hits = hits.clone();
                        let route = route.clone();
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            let mut response = (route.status, route.body.clone()).into_response();
                            for (name, value) in &route.headers {
                                response.headers_mut().insert(
                                    axum::http::HeaderName::from_static(name),
                                    HeaderValue::from_static(value),
                                );
                            }
                            response
                        }
                    }),
                );
            }
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
            tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            (base, hits)
        }

        pub fn challenge() -> String {
            s256_challenge(VERIFIER)
        }

        impl TestServer {
            pub async fn authorize(&self, client_id: &str, redirect_uri: &str, challenge: &str) -> (StatusCode, String) {
                let response = self
                    .http
                    .get(format!("{}/authorize", self.base))
                    .query(&[
                        ("response_type", "code"),
                        ("client_id", client_id),
                        ("redirect_uri", redirect_uri),
                        ("state", "xyz"),
                        ("scope", "read offline_access"),
                        ("code_challenge", challenge),
                        ("code_challenge_method", "S256"),
                    ])
                    .send()
                    .await
                    .unwrap();
                (response.status(), response.text().await.unwrap())
            }

            /// Submits the consent form; Ok(code) when the server redirected with one.
            pub async fn approve(&self, client_id: &str, redirect_uri: &str, challenge: &str) -> Result<String, (StatusCode, String)> {
                let response = self
                    .http
                    .post(format!("{}/authorize", self.base))
                    .form(&[
                        ("client_id", client_id),
                        ("redirect_uri", redirect_uri),
                        ("state", "xyz"),
                        ("scope", "read offline_access"),
                        ("code_challenge", challenge),
                        ("code_challenge_method", "S256"),
                        ("action", "approve"),
                    ])
                    .send()
                    .await
                    .unwrap();
                let status = response.status();
                if let Some(location) = response.headers().get("location") {
                    let url = reqwest::Url::parse(location.to_str().unwrap()).unwrap();
                    if let Some((_, code)) = url.query_pairs().find(|(k, _)| k == "code") {
                        return Ok(code.to_string());
                    }
                }
                Err((status, response.text().await.unwrap()))
            }

            pub async fn token(&self, form: &[(&str, &str)]) -> (StatusCode, serde_json::Value) {
                self.token_with(form, None).await
            }

            pub async fn token_with(&self, form: &[(&str, &str)], basic: Option<(&str, &str)>) -> (StatusCode, serde_json::Value) {
                let mut request = self.http.post(format!("{}/token", self.base)).form(form);
                if let Some((id, secret)) = basic {
                    request = request.basic_auth(id, Some(secret));
                }
                let response = request.send().await.unwrap();
                (response.status(), response.json().await.unwrap())
            }

            pub async fn register(&self, body: &serde_json::Value) -> (StatusCode, serde_json::Value) {
                let response = self.http.post(format!("{}/register", self.base)).json(body).send().await.unwrap();
                (response.status(), response.json().await.unwrap_or_default())
            }
        }

        pub fn doc_for(url: &str) -> serde_json::Value {
            serde_json::json!({
                "client_id": url,
                "client_name": "Mock MCP Client",
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "none",
                "client_uri": "https://mock.example"
            })
        }
    }

    use harness::*;

    /// Serves one document built from its own URL; returns that URL (the client ID) and a request counter.
    async fn serve_doc(
        path: &'static str,
        edit: impl FnOnce(&mut serde_json::Value),
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://127.0.0.1:{}{}", listener.local_addr().unwrap().port(), path);
        let mut doc = doc_for(&url);
        edit(&mut doc);
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        let router = axum::Router::new().route(
            path,
            axum::routing::get(move || {
                let counter = counter.clone();
                let doc = doc.clone();
                async move {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Json(doc)
                }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (url, hits)
    }

    #[tokio::test]
    async fn cimd_happy_path_authorizes_and_exchanges_a_code_with_pkce() {
        let (client_id, hits) = serve_doc("/client.json", |_| {}).await;
        let host = client_id.trim_start_matches("http://").split('/').next().unwrap().to_string();
        let ts = start(|_| {}).await;

        let (status, page) = ts.authorize(&client_id, REDIRECT, &challenge()).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(page.contains("Mock MCP Client"));
        assert!(page.contains(&format!("<span class=\"host\">{host}</span>")), "{page}");

        let code = ts.approve(&client_id, REDIRECT, &challenge()).await.unwrap();
        let (status, body) = ts
            .token(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("client_id", &client_id),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
            ])
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body["access_token"].as_str().is_some());
        let refresh_token = body["refresh_token"].as_str().expect("offline_access was requested");

        let (status, refreshed) = ts
            .token(&[("grant_type", "refresh_token"), ("refresh_token", refresh_token), ("client_id", &client_id)])
            .await;
        assert_eq!(status, StatusCode::OK, "{refreshed}");

        // GET /authorize fetched; POST /authorize, /token and the refresh came from the cache.
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cimd_rejects_invalid_documents_with_specific_pages_and_no_redirect() {
        type Edit = fn(&mut serde_json::Value);
        let cases: Vec<(&str, Edit, &str)> = vec![
            ("client_id mismatch", |d| d["client_id"] = serde_json::json!("https://other.example/c.json"), "client_id in document is \"https://other.example/c.json\", expected"),
            ("redirect not listed", |d| d["redirect_uris"] = serde_json::json!(["http://127.0.0.1:1/other"]), "is not listed in the document's redirect_uris"),
            ("empty redirects", |d| d["redirect_uris"] = serde_json::json!([]), "redirect_uris is empty"),
            ("missing redirects", |d| { d.as_object_mut().unwrap().remove("redirect_uris"); }, "no redirect_uris"),
            ("client_secret_basic", |d| d["token_endpoint_auth_method"] = serde_json::json!("client_secret_basic"), "shared secret"),
            ("private_key_jwt without keys", |d| d["token_endpoint_auth_method"] = serde_json::json!("private_key_jwt"), "must have jwks or jwks_uri"),
            ("client_secret field", |d| d["client_secret"] = serde_json::json!("shh"), "must not carry shared secrets"),
        ];
        let ts = start(|_| {}).await;
        for (name, edit, expected) in cases {
            let (client_id, _) = serve_doc("/c.json", edit).await;
            let (status, page) = ts.authorize(&client_id, REDIRECT, &challenge()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
            assert!(page.contains(&html_escape(expected)), "{name}: {page}");
            assert!(page.contains("<html>"), "{name}: HTML page expected");

            let submitted = ts.approve(&client_id, REDIRECT, &challenge()).await;
            let (status, _) = submitted.expect_err(name);
            assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: POST re-validates");
        }
    }

    #[tokio::test]
    async fn cimd_reports_fetch_failures() {
        let big = vec![b'a'; 6 * 1024];
        let (mock, _) = start_mock(vec![
            MockRoute { path: "/missing.json", status: StatusCode::NOT_FOUND, headers: vec![], body: b"nope".to_vec() },
            MockRoute { path: "/moved.json", status: StatusCode::FOUND, headers: vec![("location", "/elsewhere.json")], body: vec![] },
            MockRoute { path: "/text.json", status: StatusCode::OK, headers: vec![], body: b"not json".to_vec() },
            MockRoute { path: "/array.json", status: StatusCode::OK, headers: vec![], body: b"[1]".to_vec() },
            MockRoute { path: "/big.json", status: StatusCode::OK, headers: vec![], body: big },
        ])
        .await;
        let ts = start(|_| {}).await;
        for (path, expected) in [
            ("/missing.json", "returned HTTP 404"),
            ("/moved.json", "redirects are not followed"),
            ("/text.json", "not valid JSON"),
            ("/array.json", "not a JSON object"),
            ("/big.json", "larger than 5120 bytes"),
        ] {
            let (status, page) = ts.authorize(&format!("{}{}", mock, path), REDIRECT, &challenge()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
            assert!(page.contains(expected), "{path}: {page}");
        }
    }

    #[tokio::test]
    async fn cimd_unreachable_host_is_reported() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let ts = start(|_| {}).await;
        let (status, page) = ts.authorize(&format!("http://127.0.0.1:{}/c.json", port), REDIRECT, &challenge()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(page.contains("Could not connect"), "{page}");
    }

    #[tokio::test]
    async fn cimd_disabled_gives_a_clear_error_for_url_client_ids() {
        let ts = start(|s| s.cimd_enabled = false).await;
        let (status, page) = ts.authorize("http://127.0.0.1:9/c.json", REDIRECT, &challenge()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(page.contains("turned off"), "{page}");

        let (status, body) = ts
            .token(&[("grant_type", "refresh_token"), ("refresh_token", "x"), ("client_id", "http://127.0.0.1:9/c.json")])
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

        let (status, body) = ts
            .token(&[("grant_type", "client_credentials"), ("client_id", "http://127.0.0.1:9/c.json")])
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body["error_description"].as_str().unwrap().contains("turned off"));
    }

    #[tokio::test]
    async fn http_client_id_urls_need_the_loopback_setting() {
        let ts = start(|s| s.cimd_allow_http = false).await;
        let (status, page) = ts.authorize("http://127.0.0.1:9/c.json", REDIRECT, &challenge()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(page.contains("Client ID URL not accepted"), "{page}");
        assert!(page.contains("must use https"), "{page}");
    }

    #[tokio::test]
    async fn cimd_clients_must_use_pkce() {
        let (client_id, _) = serve_doc("/c.json", |_| {}).await;
        let ts = start(|_| {}).await;
        let (status, page) = ts.authorize(&client_id, REDIRECT, "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(page.contains("code_challenge"), "{page}");
    }

    /// A server with a public URL whose list of allowed client ID hosts is `listed`.
    async fn start_exposed(listed: &[&str], own_port: u16) -> TestServer {
        let listed: Vec<String> = listed.iter().map(|host| host.to_string()).collect();
        start(|s| s.cimd_fetch = cimd::FetchPolicy::new(PUBLIC_URL, &listed).with_own_port(own_port)).await
    }

    fn port_of(url: &str) -> u16 {
        reqwest::Url::parse(url).unwrap().port().unwrap()
    }

    fn hits_of(hits: &Arc<std::sync::atomic::AtomicUsize>) -> usize {
        hits.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[tokio::test]
    async fn a_server_with_a_public_url_does_not_fetch_loopback_client_ids() {
        let (client_id, hits) = serve_doc("/admin", |_| {}).await;
        let ts = start_exposed(&[], 5757).await;

        let (status, body) = ts.token(&[("grant_type", "client_credentials"), ("client_id", &client_id)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "invalid_client");
        assert!(body["error_description"].as_str().unwrap().contains("public URL set"), "{body}");

        let (status, page) = ts.authorize(&client_id, REDIRECT, &challenge()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(page.contains("public URL set"), "{page}");

        let introspection = ts
            .http
            .post(format!("{}/introspect", ts.base))
            .form(&[("token", "x"), ("client_id", client_id.as_str())])
            .send()
            .await
            .unwrap();
        assert_eq!(introspection.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(hits_of(&hits), 0, "nothing may reach the service behind the client ID");
    }

    #[tokio::test]
    async fn without_a_public_url_loopback_client_ids_are_fetched_whatever_the_list_says() {
        let (client_id, hits) = serve_doc("/c.json", |_| {}).await;
        let ts = start(|s| s.cimd_fetch = cimd::FetchPolicy::new("", &[])).await;
        let (status, page) = ts.authorize(&client_id, REDIRECT, &challenge()).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(hits_of(&hits), 1);

        let (client_id, hits) = serve_doc("/c.json", |doc| doc["client_id"] = "INTERNAL-SECRET-123".into()).await;
        let (_, body) = ts.token(&[("grant_type", "client_credentials"), ("client_id", &client_id)]).await;
        assert!(body["error_description"].as_str().unwrap().contains("INTERNAL-SECRET-123"), "{body}");
        assert_eq!(hits_of(&hits), 1);
    }

    #[tokio::test]
    async fn the_apps_own_document_is_fetched_through_a_public_url() {
        let (client_id, hits) = serve_doc("/client-metadata/1", |_| {}).await;
        let ts = start_exposed(&[], port_of(&client_id)).await;
        let (status, page) = ts.authorize(&client_id, REDIRECT, &challenge()).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(hits_of(&hits), 1);

        // Another document on the same port is not the app's own.
        let (other, hits) = serve_doc("/client-metadata/1/extra", |_| {}).await;
        let ts = start_exposed(&[], port_of(&other)).await;
        let (status, _) = ts.authorize(&other, REDIRECT, &challenge()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(hits_of(&hits), 0);
    }

    #[tokio::test]
    async fn a_listed_host_is_fetched_through_a_public_url() {
        let (client_id, hits) = serve_doc("/c.json", |_| {}).await;
        let ts = start_exposed(&["127.0.0.1"], 5757).await;
        let (status, page) = ts.authorize(&client_id, REDIRECT, &challenge()).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let (status, body) = ts.token(&[("grant_type", "client_credentials"), ("client_id", &client_id)]).await;
        assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("unauthorized_client")), "{body}");
        assert_eq!(hits_of(&hits), 1, "the second request is served from the cache");

        // A listed port applies to that port only.
        let (client_id, hits) = serve_doc("/c.json", |_| {}).await;
        let listed = format!("127.0.0.1:{}", port_of(&client_id) + 1);
        let ts = start_exposed(&[&listed], 5757).await;
        let (status, _) = ts.authorize(&client_id, REDIRECT, &challenge()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let listed = format!("localhost:{}", port_of(&client_id));
        let ts = start_exposed(&[&listed], 5757).await;
        let (status, _) = ts.authorize(&client_id, REDIRECT, &challenge()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "the host is another name for the same address");
        assert_eq!(hits_of(&hits), 0);
    }

    #[tokio::test]
    async fn listed_link_local_and_metadata_hosts_are_still_refused() {
        let ts = start_exposed(&["169.254.169.254", "metadata.test", "[fe80::1]"], 5757).await;
        ts.state.cimd_fetch.resolver.fixed.lock().unwrap().insert("metadata.test".to_string(), vec!["169.254.169.254".parse().unwrap()]);
        for client_id in ["https://169.254.169.254/latest/c.json", "https://metadata.test/c.json", "https://[fe80::1]/c.json"] {
            let (status, body) = ts.token(&[("grant_type", "client_credentials"), ("client_id", client_id)]).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{client_id}: {body}");
            let message = body["error_description"].as_str().unwrap();
            assert!(message.contains("never fetched") && message.contains("public URL set"), "{client_id}: {message}");
            let (status, page) = ts.authorize(client_id, REDIRECT, &challenge()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(page.contains("never fetched"), "{client_id}: {page}");
        }
    }

    #[tokio::test]
    async fn a_name_is_checked_where_it_resolves_to() {
        let (mock, hits) = start_mock(vec![]).await;
        let port = port_of(&mock);
        let client_id = format!("https://rebind.test:{port}/c.json");
        let ts = start_exposed(&[], 5757).await;
        ts.state.cimd_fetch.resolver.fixed.lock().unwrap().insert("rebind.test".to_string(), vec!["127.0.0.1".parse().unwrap()]);
        let (status, body) = ts.token(&[("grant_type", "client_credentials"), ("client_id", &client_id)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(body["error_description"].as_str().unwrap().contains("this computer"), "{body}");
        assert_eq!(hits_of(&hits), 0);

        // Listed, the name is connected to at the checked address: the attempt fails in the
        // TLS handshake against the plain http mock, not in the check.
        let ts = start_exposed(&["rebind.test"], 5757).await;
        ts.state.cimd_fetch.resolver.fixed.lock().unwrap().insert("rebind.test".to_string(), vec!["127.0.0.1".parse().unwrap()]);
        let (_, body) = ts.token(&[("grant_type", "client_credentials"), ("client_id", &client_id)]).await;
        let message = body["error_description"].as_str().unwrap();
        assert!(message.contains("Fetching") || message.contains("Could not connect"), "{message}");
        assert!(!message.contains("public URL set"), "{message}");
    }

    #[tokio::test]
    async fn a_server_with_a_public_url_does_not_repeat_what_a_listed_document_says() {
        let (client_id, _) = serve_doc("/c.json", |doc| doc["client_id"] = "INTERNAL-SECRET-123".into()).await;
        let ts = start_exposed(&["127.0.0.1"], 5757).await;
        let (_, body) = ts.token(&[("grant_type", "client_credentials"), ("client_id", &client_id)]).await;
        let message = body["error_description"].as_str().unwrap();
        assert!(message.contains("does not equal the document URL") && !message.contains("INTERNAL-SECRET"), "{message}");
        let (_, page) = ts.authorize(&client_id, REDIRECT, &challenge()).await;
        assert!(!page.contains("INTERNAL-SECRET"), "{page}");

        let (client_id, _) = serve_doc("/c.json", |doc| doc["redirect_uris"] = serde_json::json!(["http://internal.test/secret-path"])).await;
        let (_, page) = ts.authorize(&client_id, REDIRECT, &challenge()).await;
        assert!(page.contains("is not listed") && !page.contains("secret-path"), "{page}");
    }

    #[tokio::test]
    async fn redirect_override_applies_after_the_client_redirect_is_validated() {
        let (client_id, _) = serve_doc("/c.json", |_| {}).await;
        let ts = start(|s| s.redirect_url_override = Some("http://127.0.0.1:9999/override".to_string())).await;

        let (status, _) = ts.authorize(&client_id, "http://127.0.0.1:1/not-in-doc", &challenge()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "override must not excuse an unlisted redirect_uri");

        let response = ts
            .http
            .post(format!("{}/authorize", ts.base))
            .form(&[
                ("client_id", client_id.as_str()),
                ("redirect_uri", REDIRECT),
                ("code_challenge", &challenge()),
                ("code_challenge_method", "S256"),
                ("action", "approve"),
            ])
            .send()
            .await
            .unwrap();
        let location = response.headers().get("location").unwrap().to_str().unwrap().to_string();
        assert!(location.starts_with("http://127.0.0.1:9999/override?code="), "{location}");
    }

    #[tokio::test]
    async fn dcr_register_then_public_pkce_exchange() {
        let ts = start(|_| {}).await;
        let (status, registered) = ts
            .register(&serde_json::json!({
                "client_name": "Dyn Client",
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
            }))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{registered}");
        assert!(registered.get("client_secret").is_none());
        assert_eq!(registered["token_endpoint_auth_method"], "none");
        let client_id = registered["client_id"].as_str().unwrap().to_string();

        let (status, page) = ts.authorize(&client_id, REDIRECT, &challenge()).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(page.contains("Dyn Client"));

        let code = ts.approve(&client_id, REDIRECT, &challenge()).await.unwrap();
        let (status, body) = ts
            .token(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("client_id", &client_id),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
            ])
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body["access_token"].as_str().is_some());
    }

    /// A client config as the app's own client code would send it to `ts`.
    fn e2e_client(ts: &TestServer, client_id: &str, secret: &str, mode: RegistrationMode, method: TokenAuthMethod) -> ResolvedClientConfig {
        ResolvedClientConfig {
            id: 1,
            name: "E2E".to_string(),
            grant_type: "authorization_code".to_string(),
            authorization_url: format!("{}/authorize", ts.base),
            token_url: format!("{}/token", ts.base),
            client_id: client_id.to_string(),
            client_secret: secret.to_string(),
            scopes: "read offline_access".to_string(),
            extra_params: HashMap::new(),
            disabled_params: HashSet::new(),
            disabled_token_params: HashSet::new(),
            resource_url: String::new(),
            registration_mode: mode,
            token_auth_method: method,
            serve_client_metadata: false,
            mcp_url: String::new(),
            token_for_mcp: false,
            signing_alg: String::new(),
            introspection_url: format!("{}/introspect", ts.base),
            issuer_url: ts.base.clone(),
            assertion_key: String::new(),
            assertion_audience: AssertionAudience::Endpoint,
        }
    }

    mod client_assertion_signing {
        use super::*;
        use crate::jws::{Algorithm, ClientKey};
        use serde_json::Value;

        fn keyed_config(ts: &TestServer, client_id: &str, mode: RegistrationMode, key: &ClientKey) -> ResolvedClientConfig {
            let mut config = e2e_client(ts, client_id, "", mode, TokenAuthMethod::PrivateKeyJwt);
            config.assertion_key = key.to_pem().unwrap();
            config
        }

        fn manual_key_client(ts: &TestServer, client_id: &str, key: &ClientKey) {
            insert_client(&ts.state, client_id, "", "private_key_jwt");
            ts.state
                .db
                .lock()
                .unwrap()
                .execute("UPDATE auth_server_clients SET jwks = ?1 WHERE client_id = ?2", rusqlite::params![key.jwks().to_string(), client_id])
                .unwrap();
        }

        fn ok(response: &AuthResponse) -> Value {
            assert_eq!(response.status_code, 200, "{}", response.body);
            serde_json::from_str(&response.body).unwrap()
        }

        #[tokio::test]
        async fn private_key_jwt_logs_in_refreshes_and_introspects_with_either_key_and_audience() {
            let ts = start(|_| {}).await;
            for (n, algorithm) in [Algorithm::Rs256, Algorithm::MlDsa65].into_iter().enumerate() {
                let key = ClientKey::generate(algorithm).unwrap();
                let client_id = format!("keyed-{n}");
                manual_key_client(&ts, &client_id, &key);
                for audience in [AssertionAudience::Endpoint, AssertionAudience::Issuer] {
                    let mut config = keyed_config(&ts, &client_id, RegistrationMode::Preregistered, &key);
                    config.assertion_audience = audience;
                    let (tokens, refreshed) = run_client_flow(&ts, &config).await;
                    let access = ok(&tokens)["access_token"].as_str().unwrap().to_string();
                    ok(&refreshed);

                    let introspected = crate::auth_client::introspect_token(&Net::default(), &config, &access).await.unwrap();
                    assert_eq!(ok(&introspected)["active"], true, "{audience:?}");

                    config.grant_type = "client_credentials".to_string();
                    ok(&crate::auth_client::authorize_client_credentials(&Net::default(), config).await.unwrap());
                }
            }
        }

        #[tokio::test]
        async fn client_secret_jwt_signs_with_the_configs_secret() {
            let ts = start(|_| {}).await;
            insert_client(&ts.state, "shared", "the-secret", "client_secret_basic");
            let config = e2e_client(&ts, "shared", "the-secret", RegistrationMode::Preregistered, TokenAuthMethod::ClientSecretJwt);
            let (tokens, refreshed) = run_client_flow(&ts, &config).await;
            ok(&tokens);
            ok(&refreshed);

            let wrong = e2e_client(&ts, "shared", "not-it", RegistrationMode::Preregistered, TokenAuthMethod::ClientSecretJwt);
            let mut wrong = wrong;
            wrong.grant_type = "client_credentials".to_string();
            let refused = crate::auth_client::authorize_client_credentials(&Net::default(), wrong).await.unwrap();
            assert_eq!(refused.status_code, 401);
            assert!(refused.body.contains("does not match the client's secret"), "{}", refused.body);
        }

        #[tokio::test]
        async fn a_dynamic_registration_sends_the_public_key_and_later_signs_with_it() {
            let ts = start(|_| {}).await;
            let key = ClientKey::generate(Algorithm::MlDsa65).unwrap();
            let request = client_registration::with_private_key_jwt(
                client_registration::registration_request("E2E", &callback_url(), TokenAuthMethod::PrivateKeyJwt, "", ""),
                &key.jwks(),
            );
            let response = client_registration::register_client(&Net::default(), &format!("{}/register", ts.base), &request).await.unwrap();
            assert_eq!(response.status_code, 201, "{}", response.body);
            let registered: Value = serde_json::from_str(&response.body).unwrap();
            assert!(registered.get("client_secret").is_none());

            let config = keyed_config(&ts, registered["client_id"].as_str().unwrap(), RegistrationMode::Dcr, &key);
            let (tokens, refreshed) = run_client_flow(&ts, &config).await;
            ok(&tokens);
            ok(&refreshed);
        }

        #[tokio::test]
        async fn a_metadata_document_client_declares_its_key_and_signs_with_it() {
            let ts = start(|_| {}).await;
            let key = ClientKey::generate(Algorithm::Rs256).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client_id = format!("http://127.0.0.1:{}/client-metadata/1", listener.local_addr().unwrap().port());
            let doc = client_registration::with_private_key_jwt(
                client_registration::client_metadata_document(&client_id, "E2E", &callback_url(), "read offline_access", ""),
                &key.jwks(),
            );
            let router = axum::Router::new().route("/client-metadata/1", axum::routing::get(move || {
                let doc = doc.clone();
                async move { Json(doc) }
            }));
            tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

            let config = keyed_config(&ts, &client_id, RegistrationMode::Cimd, &key);
            let (tokens, refreshed) = run_client_flow(&ts, &config).await;
            ok(&tokens);
            ok(&refreshed);
        }

        #[tokio::test]
        async fn a_config_without_a_key_or_issuer_says_what_is_missing() {
            let ts = start(|_| {}).await;
            let mut config = e2e_client(&ts, "c", "", RegistrationMode::Preregistered, TokenAuthMethod::PrivateKeyJwt);
            config.grant_type = "client_credentials".to_string();
            let error = crate::auth_client::authorize_client_credentials(&Net::default(), config).await.unwrap_err();
            assert!(error.contains("generate or import one"), "{error}");

            let mut config = keyed_config(&ts, "c", RegistrationMode::Preregistered, &ClientKey::generate(Algorithm::MlDsa65).unwrap());
            config.grant_type = "client_credentials".to_string();
            config.assertion_audience = AssertionAudience::Issuer;
            config.issuer_url = String::new();
            let error = crate::auth_client::authorize_client_credentials(&Net::default(), config).await.unwrap_err();
            assert!(error.contains("no issuer URL"), "{error}");
        }
    }

    /// Authorizes with the simulated browser step, then exchanges the code and refreshes using
    /// the client code under test. Returns the token and refresh responses.
    async fn run_client_flow(ts: &TestServer, config: &ResolvedClientConfig) -> (AuthResponse, AuthResponse) {
        let redirect = callback_url();
        let code = ts.approve(&config.client_id, &redirect, &challenge()).await.unwrap();
        let request = code_exchange_request(config, &code, &redirect, VERIFIER).unwrap();
        let tokens = post_token_request(&Net::default(), &config.token_url, &request).await.unwrap();
        let body: serde_json::Value = serde_json::from_str(&tokens.body).unwrap();
        let refresh = body["refresh_token"].as_str().expect("offline_access was requested").to_string();
        let refreshed = refresh_token_flow(&Net::default(), config, refresh, None, HashSet::new()).await.unwrap();
        (tokens, refreshed)
    }

    #[tokio::test]
    async fn client_code_completes_a_cimd_flow_as_a_public_client_with_pkce() {
        let ts = start(|_| {}).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_id = format!("http://127.0.0.1:{}/client-metadata/1", listener.local_addr().unwrap().port());
        let doc = client_registration::client_metadata_document(&client_id, "E2E", &callback_url(), "read offline_access", "");
        let router = axum::Router::new().route("/client-metadata/1", axum::routing::get(move || {
            let doc = doc.clone();
            async move { Json(doc) }
        }));
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        // The secret field is filled in on purpose: a CIMD client must not send it.
        let config = e2e_client(&ts, &client_id, "stray-secret", RegistrationMode::Cimd, TokenAuthMethod::None);
        let (status, page) = ts.authorize(&client_id, &callback_url(), &challenge()).await;
        assert_eq!(status, StatusCode::OK, "{page}");

        let (tokens, refreshed) = run_client_flow(&ts, &config).await;
        assert_eq!(tokens.status_code, 200, "{}", tokens.body);
        assert_eq!(refreshed.status_code, 200, "{}", refreshed.body);
    }

    #[tokio::test]
    async fn client_code_completes_a_dcr_flow_as_a_public_client() {
        let ts = start(|_| {}).await;
        let request = client_registration::registration_request("E2E", &callback_url(), TokenAuthMethod::None, "", "");
        let response = client_registration::register_client(&Net::default(), &format!("{}/register", ts.base), &request).await.unwrap();
        assert_eq!(response.status_code, 201, "{}", response.body);
        let registered: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert!(registered.get("client_secret").is_none());
        let client_id = registered["client_id"].as_str().unwrap();

        let config = e2e_client(&ts, client_id, "", RegistrationMode::Dcr, TokenAuthMethod::None);
        let (tokens, refreshed) = run_client_flow(&ts, &config).await;
        assert_eq!(tokens.status_code, 200, "{}", tokens.body);
        assert_eq!(refreshed.status_code, 200, "{}", refreshed.body);
    }

    #[tokio::test]
    async fn client_code_completes_a_dcr_flow_as_a_confidential_client_with_basic_auth() {
        let ts = start(|_| {}).await;
        let request = client_registration::registration_request("E2E", &callback_url(), TokenAuthMethod::ClientSecretBasic, "", "");
        let response = client_registration::register_client(&Net::default(), &format!("{}/register", ts.base), &request).await.unwrap();
        assert_eq!(response.status_code, 201, "{}", response.body);
        let registered: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        let client_id = registered["client_id"].as_str().unwrap();
        let secret = registered["client_secret"].as_str().expect("a confidential client gets a secret");

        let config = e2e_client(&ts, client_id, secret, RegistrationMode::Dcr, TokenAuthMethod::ClientSecretBasic);
        let (tokens, refreshed) = run_client_flow(&ts, &config).await;
        assert_eq!(tokens.status_code, 200, "{}", tokens.body);
        assert_eq!(refreshed.status_code, 200, "{}", refreshed.body);

        // The same client without its secret is refused, so the flow above did authenticate.
        let secretless = e2e_client(&ts, client_id, secret, RegistrationMode::Dcr, TokenAuthMethod::None);
        let code = ts.approve(client_id, &callback_url(), &challenge()).await.unwrap();
        let refused = post_token_request(&Net::default(), &secretless.token_url, &code_exchange_request(&secretless, &code, &callback_url(), VERIFIER).unwrap())
            .await
            .unwrap();
        assert_eq!(refused.status_code, 401, "{}", refused.body);
    }

    #[tokio::test]
    async fn client_code_introspects_with_each_credential_style() {
        let ts = start(|_| {}).await;
        for method in [TokenAuthMethod::ClientSecretBasic, TokenAuthMethod::ClientSecretPost, TokenAuthMethod::None] {
            let request = client_registration::registration_request("E2E", &callback_url(), method, "", "");
            let response = client_registration::register_client(&Net::default(), &format!("{}/register", ts.base), &request).await.unwrap();
            let registered: serde_json::Value = serde_json::from_str(&response.body).unwrap();
            let client_id = registered["client_id"].as_str().unwrap();
            let secret = registered["client_secret"].as_str().unwrap_or("");
            let config = e2e_client(&ts, client_id, secret, RegistrationMode::Dcr, method);
            let (tokens, _) = run_client_flow(&ts, &config).await;
            let body: serde_json::Value = serde_json::from_str(&tokens.body).unwrap();

            let answer = crate::auth_client::introspect_token(&Net::default(), &config, body["access_token"].as_str().unwrap()).await.unwrap();
            assert_eq!(answer.status_code, 200, "{method:?}: {}", answer.body);
            let answer: serde_json::Value = serde_json::from_str(&answer.body).unwrap();
            assert_eq!((&answer["active"], &answer["client_id"]), (&serde_json::json!(true), &serde_json::json!(client_id)), "{method:?}");
        }

        let mut config = e2e_client(&ts, "c", "s", RegistrationMode::Preregistered, TokenAuthMethod::None);
        config.introspection_url = " ".to_string();
        let error = crate::auth_client::introspect_token(&Net::default(), &config, "t").await.unwrap_err();
        assert!(error.contains("no introspection URL"), "{error}");
    }

    #[tokio::test]
    async fn public_client_without_code_verifier_is_rejected() {
        let ts = start(|_| {}).await;
        let (_, registered) = ts
            .register(&serde_json::json!({ "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none" }))
            .await;
        let client_id = registered["client_id"].as_str().unwrap().to_string();

        let code = ts.approve(&client_id, REDIRECT, &challenge()).await.unwrap();
        let (status, body) = ts
            .token(&[("grant_type", "authorization_code"), ("code", &code), ("client_id", &client_id), ("redirect_uri", REDIRECT)])
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_request");
        assert!(body["error_description"].as_str().unwrap().contains("code_verifier"));
    }

    #[tokio::test]
    async fn public_client_with_a_challengeless_code_is_rejected_at_the_token_endpoint() {
        let ts = start(|_| {}).await;
        let (_, registered) = ts
            .register(&serde_json::json!({ "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none" }))
            .await;
        let client_id = registered["client_id"].as_str().unwrap().to_string();
        ts.state.auth_codes.lock().unwrap().insert(
            "plain-code".to_string(),
            AuthCodeEntry { client_id: client_id.clone(), ..pkce_entry(None) },
        );

        let (status, body) = ts
            .token(&[("grant_type", "authorization_code"), ("code", "plain-code"), ("client_id", &client_id), ("code_verifier", VERIFIER)])
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn public_client_with_wrong_code_verifier_is_rejected() {
        let ts = start(|_| {}).await;
        let (_, registered) = ts
            .register(&serde_json::json!({ "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none" }))
            .await;
        let client_id = registered["client_id"].as_str().unwrap().to_string();
        let code = ts.approve(&client_id, REDIRECT, &challenge()).await.unwrap();
        let (status, body) = ts
            .token(&[("grant_type", "authorization_code"), ("code", &code), ("client_id", &client_id), ("code_verifier", "wrong")])
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn dcr_clients_need_an_exact_registered_redirect_uri_and_a_challenge() {
        let ts = start(|_| {}).await;
        let (_, registered) = ts
            .register(&serde_json::json!({ "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none" }))
            .await;
        let client_id = registered["client_id"].as_str().unwrap().to_string();

        let (status, page) = ts.authorize(&client_id, &format!("{}/", REDIRECT), &challenge()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(page.contains("does not exactly match"), "{page}");
        assert!(ts.approve(&client_id, "http://evil.example/cb", &challenge()).await.is_err());

        let (status, page) = ts.authorize(&client_id, REDIRECT, "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(page.contains("code_challenge"), "{page}");
    }

    #[tokio::test]
    async fn dcr_confidential_client_authenticates_with_its_secret() {
        let ts = start(|_| {}).await;
        let (status, registered) = ts
            .register(&serde_json::json!({ "redirect_uris": [REDIRECT] }))
            .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(registered["token_endpoint_auth_method"], "client_secret_basic");
        assert_eq!(registered["client_secret_expires_at"], 0);
        let client_id = registered["client_id"].as_str().unwrap();
        let secret = registered["client_secret"].as_str().unwrap();

        let (status, _) = ts
            .token_with(&[("grant_type", "client_credentials")], Some((client_id, secret)))
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, body) = ts
            .token_with(&[("grant_type", "client_credentials")], Some((client_id, "wrong")))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid_client");
        // A confidential client cannot skip its secret by sending only the ID.
        let (status, _) = ts.token(&[("grant_type", "client_credentials"), ("client_id", client_id)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn client_credentials_is_refused_for_public_clients() {
        let ts = start(|_| {}).await;
        let (_, registered) = ts
            .register(&serde_json::json!({ "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none" }))
            .await;
        let client_id = registered["client_id"].as_str().unwrap();
        let (status, body) = ts.token(&[("grant_type", "client_credentials"), ("client_id", client_id)]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "unauthorized_client");
    }

    #[tokio::test]
    async fn register_rejects_invalid_metadata_with_rfc_7591_errors() {
        let ts = start(|_| {}).await;
        let (status, body) = ts.register(&serde_json::json!({ "redirect_uris": ["javascript:alert(1)"] })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_redirect_uri");

        let (status, body) = ts
            .register(&serde_json::json!({ "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "private_key_jwt" }))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_client_metadata");

        let response = ts.http.post(format!("{}/register", ts.base)).body("{not json").send().await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["error"], "invalid_client_metadata");

        let count: i64 = ts.state.db.lock().unwrap()
            .query_row("SELECT COUNT(*) FROM auth_server_clients", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0, "rejected registrations are not stored");
    }

    #[tokio::test]
    async fn register_is_not_found_when_dcr_is_disabled() {
        let ts = start(|s| s.dcr_enabled = false).await;
        let response = ts
            .http
            .post(format!("{}/register", ts.base))
            .json(&serde_json::json!({ "redirect_uris": [REDIRECT] }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn served_metadata_reflects_the_enabled_methods() {
        let ts = start(|s| s.dcr_enabled = false).await;
        let metadata: serde_json::Value = ts
            .http
            .get(format!("{}/.well-known/oauth-authorization-server", ts.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(metadata["client_id_metadata_document_supported"], true);
        assert!(metadata.get("registration_endpoint").is_none());
    }

    fn insert_client(state: &ServerState, client_id: &str, secret: &str, method: &str) {
        state
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO auth_server_clients (client_id, client_secret, auth_server_id, token_endpoint_auth_method) VALUES (?1, ?2, 1, ?3)",
                rusqlite::params![client_id, secret, method],
            )
            .unwrap();
    }

    #[tokio::test]
    async fn authenticate_client_distinguishes_confidential_and_public_clients() {
        let state = harness::test_state(1);
        insert_client(&state, "manual", "s3cret", "client_secret_basic");
        insert_client(&state, "open", "", "none");

        let body = body_params(&[("client_id", "manual"), ("client_secret", "s3cret")]);
        assert_eq!(
            authenticate_client(&state, &HeaderMap::new(), &body, Endpoint::Token).await.unwrap(),
            AuthenticatedClient { client_id: "manual".to_string(), kind: ClientKind::Confidential, signing_alg: None }
        );

        let encoded = base64::engine::general_purpose::STANDARD.encode("manual:s3cret");
        let basic = headers_with_authorization(&format!("Basic {}", encoded));
        assert_eq!(authenticate_client(&state, &basic, &[], Endpoint::Token).await.unwrap().kind, ClientKind::Confidential);

        let public = body_params(&[("client_id", "open")]);
        assert_eq!(
            authenticate_client(&state, &HeaderMap::new(), &public, Endpoint::Token).await.unwrap(),
            AuthenticatedClient { client_id: "open".to_string(), kind: ClientKind::Public, signing_alg: None }
        );
        // A public client that also sends a secret is still identified by its ID alone.
        let with_secret = body_params(&[("client_id", "open"), ("client_secret", "ignored")]);
        assert_eq!(authenticate_client(&state, &HeaderMap::new(), &with_secret, Endpoint::Token).await.unwrap().kind, ClientKind::Public);
    }

    #[tokio::test]
    async fn authenticate_client_rejects_bad_credentials_with_invalid_client() {
        let state = harness::test_state(1);
        insert_client(&state, "manual", "s3cret", "client_secret_basic");

        let cases = [
            body_params(&[("client_id", "manual"), ("client_secret", "wrong")]),
            body_params(&[("client_id", "manual")]),
            body_params(&[("client_id", "ghost"), ("client_secret", "s3cret")]),
            body_params(&[("client_id", "ghost")]),
            body_params(&[]),
        ];
        for params in cases {
            let (status, Json(error)) = authenticate_client(&state, &HeaderMap::new(), &params, Endpoint::Token).await.unwrap_err();
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{params:?}");
            assert_eq!(error.error, "invalid_client");
        }
        let description = |params: Vec<(String, String)>| {
            let state = &state;
            async move { authenticate_client(state, &HeaderMap::new(), &params, Endpoint::Token).await.unwrap_err().1.0.error_description }
        };
        assert_eq!(description(vec![]).await, "Client credentials not provided");
        assert_eq!(description(body_params(&[("client_id", "ghost")])).await, "Unknown client_id");
        assert_eq!(description(body_params(&[("client_id", "manual"), ("client_secret", "wrong")])).await, "Invalid client_secret");
        assert!(description(body_params(&[("client_id", "manual")])).await.contains("confidential"));
        assert!(description(body_params(&[("client_id", "http://example.com/doc")])).await.contains("must use https"));
    }

    #[tokio::test]
    async fn authenticate_client_ignores_other_servers_clients() {
        let state = harness::test_state(1);
        state
            .db
            .lock()
            .unwrap()
            .execute_batch(
                "INSERT INTO server_configs (config_name, auth_server_url, token_url) VALUES ('other', 'http://localhost:2', 'http://localhost:2/token');
                 INSERT INTO auth_server_clients (client_id, client_secret, auth_server_id) VALUES ('theirs', 's', 2);",
            )
            .unwrap();
        let params = body_params(&[("client_id", "theirs"), ("client_secret", "s")]);
        assert!(authenticate_client(&state, &HeaderMap::new(), &params, Endpoint::Token).await.is_err());
    }

    fn mcp_token(ts: &TestServer, aud: &str, username: Option<&str>) -> String {
        let client = AuthenticatedClient { client_id: "client-1".to_string(), kind: ClientKind::Confidential, signing_alg: None };
        create_jwt_access_token(&ts.state, &client, "openid", Some(aud), username).ok().unwrap()
    }

    fn mcp_url(ts: &TestServer) -> String {
        format!("{}/mcp", ts.base)
    }

    async fn mcp_call(
        ts: &TestServer,
        token: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: &serde_json::Value,
    ) -> reqwest::Response {
        let mut request = ts.http.post(mcp_url(ts)).json(body);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        for (name, value) in extra_headers {
            request = request.header(*name, *value);
        }
        request.send().await.unwrap()
    }

    fn rpc(method: &str, params: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
    }

    #[tokio::test]
    async fn mcp_is_not_found_when_disabled() {
        let ts = start(|_| {}).await;
        let token = mcp_token(&ts, &format!("{}/mcp", ts.state.issuer_url), None);
        let post = mcp_call(&ts, Some(&token), &[], &rpc("ping", serde_json::json!({}))).await;
        assert_eq!(post.status(), StatusCode::NOT_FOUND);
        assert_eq!(ts.http.get(mcp_url(&ts)).send().await.unwrap().status(), StatusCode::NOT_FOUND);
        let prm = ts.http.get(format!("{}/.well-known/oauth-protected-resource/mcp", ts.base)).send().await.unwrap();
        assert_eq!(prm.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn mcp_without_a_token_is_challenged_with_the_mcp_metadata_url() {
        let ts = start(|s| s.mcp_enabled = true).await;
        let response = mcp_call(&ts, None, &[], &rpc("ping", serde_json::json!({}))).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let challenge = response.headers()[axum::http::header::WWW_AUTHENTICATE].to_str().unwrap().to_string();
        let values = vec![challenge];
        assert_eq!(
            crate::discovery::bearer_param(&values, "resource_metadata").as_deref(),
            Some(format!("{}/.well-known/oauth-protected-resource/mcp", ts.state.issuer_url).as_str())
        );
        assert_eq!(crate::discovery::bearer_param(&values, "error"), None);
    }

    #[tokio::test]
    async fn mcp_rejects_a_token_for_the_other_resource() {
        let ts = start(|s| s.mcp_enabled = true).await;
        let token = mcp_token(&ts, &format!("{}/resource", ts.state.issuer_url), None);
        let response = mcp_call(&ts, Some(&token), &[], &rpc("ping", serde_json::json!({}))).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let challenge = response.headers()[axum::http::header::WWW_AUTHENTICATE].to_str().unwrap().to_string();
        assert!(challenge.contains("error=\"invalid_token\""));
        let body: serde_json::Value = response.json().await.unwrap();
        assert!(body["error_description"].as_str().unwrap().contains("does not match"));
    }

    #[tokio::test]
    async fn sample_resource_rejects_an_mcp_token() {
        let ts = start(|s| s.mcp_enabled = true).await;
        let token = mcp_token(&ts, &format!("{}/mcp", ts.state.issuer_url), None);
        let response = ts.http.get(format!("{}/resource", ts.base)).bearer_auth(&token).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn mcp_serves_initialize_tools_list_and_tools_call_with_a_valid_token() {
        let ts = start(|s| s.mcp_enabled = true).await;
        let token = mcp_token(&ts, &format!("{}/mcp", ts.state.issuer_url), None);

        let init = mcp_call(&ts, Some(&token), &[], &rpc("initialize", serde_json::json!({ "protocolVersion": "2025-06-18" }))).await;
        assert_eq!(init.status(), StatusCode::OK);
        assert!(init.headers()[axum::http::header::CONTENT_TYPE].to_str().unwrap().starts_with("application/json"));
        let init: serde_json::Value = init.json().await.unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-06-18");

        let versioned = [("mcp-protocol-version", "2025-06-18")];
        let list: serde_json::Value =
            mcp_call(&ts, Some(&token), &versioned, &rpc("tools/list", serde_json::json!({}))).await.json().await.unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 2);

        let call: serde_json::Value = mcp_call(
            &ts,
            Some(&token),
            &versioned,
            &rpc("tools/call", serde_json::json!({ "name": "whoami" })),
        )
        .await
        .json()
        .await
        .unwrap();
        let text = call["result"]["content"][0]["text"].as_str().unwrap();
        let who: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(who["sub"], "client-1");
        assert_eq!(who["aud"], format!("{}/mcp", ts.state.issuer_url));
    }

    #[tokio::test]
    async fn mcp_whoami_reports_the_user_on_user_based_servers() {
        let ts = start(|s| {
            s.mcp_enabled = true;
            s.user_based = true;
        })
        .await;
        ts.state
            .db
            .lock()
            .unwrap()
            .execute("INSERT INTO server_users (auth_server_id, username, password, user_data) VALUES (1, 'ada', 'pw', 'ada data')", [])
            .unwrap();
        let token = mcp_token(&ts, &format!("{}/mcp", ts.state.issuer_url), Some("ada"));
        let call: serde_json::Value =
            mcp_call(&ts, Some(&token), &[], &rpc("tools/call", serde_json::json!({ "name": "whoami" }))).await.json().await.unwrap();
        let who: serde_json::Value = serde_json::from_str(call["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(who, serde_json::json!({ "username": "ada", "userData": "ada data" }));
    }

    #[tokio::test]
    async fn mcp_rejects_foreign_origins_and_accepts_loopback_ones() {
        let ts = start(|s| s.mcp_enabled = true).await;
        let token = mcp_token(&ts, &format!("{}/mcp", ts.state.issuer_url), None);
        let ping = rpc("ping", serde_json::json!({}));
        let bad = mcp_call(&ts, Some(&token), &[("origin", "https://evil.example")], &ping).await;
        assert_eq!(bad.status(), StatusCode::FORBIDDEN);
        let good = mcp_call(&ts, Some(&token), &[("origin", "http://localhost:6274")], &ping).await;
        assert_eq!(good.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn mcp_rejects_unsupported_protocol_versions() {
        let ts = start(|s| s.mcp_enabled = true).await;
        let token = mcp_token(&ts, &format!("{}/mcp", ts.state.issuer_url), None);
        let response =
            mcp_call(&ts, Some(&token), &[("mcp-protocol-version", "2024-11-05")], &rpc("ping", serde_json::json!({}))).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn mcp_notifications_get_202_and_bad_json_gets_a_parse_error() {
        let ts = start(|s| s.mcp_enabled = true).await;
        let token = mcp_token(&ts, &format!("{}/mcp", ts.state.issuer_url), None);
        let notification = serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        let accepted = mcp_call(&ts, Some(&token), &[], &notification).await;
        assert_eq!(accepted.status(), StatusCode::ACCEPTED);
        assert!(accepted.bytes().await.unwrap().is_empty());

        let garbage = ts.http.post(mcp_url(&ts)).bearer_auth(&token).body("{nope").send().await.unwrap();
        assert_eq!(garbage.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = garbage.json().await.unwrap();
        assert_eq!(body["error"]["code"], -32700);
    }

    #[tokio::test]
    async fn mcp_get_and_delete_are_method_not_allowed() {
        let ts = start(|s| s.mcp_enabled = true).await;
        let token = mcp_token(&ts, &format!("{}/mcp", ts.state.issuer_url), None);
        let get = ts.http.get(mcp_url(&ts)).bearer_auth(&token).send().await.unwrap();
        assert_eq!(get.status(), StatusCode::METHOD_NOT_ALLOWED);
        let delete = ts.http.delete(mcp_url(&ts)).bearer_auth(&token).send().await.unwrap();
        assert_eq!(delete.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn mcp_get_without_a_token_gets_the_challenge() {
        let ts = start(|s| s.mcp_enabled = true).await;
        let response = ts.http.get(mcp_url(&ts)).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let challenge = response.headers()[axum::http::header::WWW_AUTHENTICATE].to_str().unwrap().to_string();
        assert!(challenge.contains("/.well-known/oauth-protected-resource/mcp"), "{challenge}");
    }

    async fn resource_of(ts: &TestServer, path: &str) -> Option<String> {
        let response = ts.http.get(format!("{}{}", ts.base, path)).send().await.unwrap();
        let body: serde_json::Value = response.json().await.ok()?;
        body["resource"].as_str().map(str::to_string)
    }

    #[tokio::test]
    async fn root_protected_resource_metadata_follows_the_mcp_setting() {
        let off = start(|_| {}).await;
        let root = "/.well-known/oauth-protected-resource";
        assert_eq!(resource_of(&off, root).await, Some(format!("{}/resource", off.state.issuer_url)));

        let on = start(|s| s.mcp_enabled = true).await;
        assert_eq!(resource_of(&on, root).await, Some(format!("{}/mcp", on.state.issuer_url)));
        assert_eq!(
            resource_of(&on, "/.well-known/oauth-protected-resource/mcp").await,
            Some(format!("{}/mcp", on.state.issuer_url))
        );
        assert_eq!(
            resource_of(&on, "/.well-known/oauth-protected-resource/resource").await,
            Some(format!("{}/resource", on.state.issuer_url))
        );
    }

    const PUBLIC_URL: &str = "https://tunnel.example";

    /// Starts a server that advertises `PUBLIC_URL`, set up the way `auth_server::start` does.
    async fn start_public(configure: impl FnOnce(&mut ServerState)) -> TestServer {
        start(|s| {
            s.issuer_url = auth_server::issuer_url(0, PUBLIC_URL);
            s.token_url = auth_server::advertised_token_url(&s.token_url, PUBLIC_URL);
            configure(s);
        })
        .await
    }

    async fn get_json(ts: &TestServer, path: &str) -> serde_json::Value {
        ts.http.get(format!("{}{}", ts.base, path)).send().await.unwrap().json().await.unwrap()
    }

    async fn challenge_metadata_url(response: reqwest::Response) -> Option<String> {
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let values = vec![response.headers()[axum::http::header::WWW_AUTHENTICATE].to_str().unwrap().to_string()];
        crate::discovery::bearer_param(&values, "resource_metadata")
    }

    /// Checks every URL the server advertises against `issuer`, the one it was started with.
    async fn assert_advertises(ts: &TestServer, issuer: &str) {
        let metadata = get_json(ts, "/.well-known/oauth-authorization-server").await;
        assert_eq!(metadata["issuer"], issuer);
        assert_eq!(metadata["authorization_endpoint"], format!("{issuer}/authorize"));
        assert_eq!(metadata["token_endpoint"], format!("{issuer}/token"));
        assert_eq!(metadata["registration_endpoint"], format!("{issuer}/register"));

        for (path, resource) in [
            ("/.well-known/oauth-protected-resource/resource", "/resource"),
            ("/.well-known/oauth-protected-resource/mcp", "/mcp"),
            ("/.well-known/oauth-protected-resource", "/mcp"),
        ] {
            let prm = get_json(ts, path).await;
            assert_eq!(prm["resource"], format!("{issuer}{resource}"), "{path}");
            assert_eq!(prm["authorization_servers"], serde_json::json!([issuer]), "{path}");
        }

        let resource = ts.http.get(format!("{}/resource", ts.base)).send().await.unwrap();
        assert_eq!(
            challenge_metadata_url(resource).await,
            Some(format!("{issuer}/.well-known/oauth-protected-resource/resource"))
        );
        let mcp = mcp_call(ts, None, &[], &rpc("ping", serde_json::json!({}))).await;
        assert_eq!(challenge_metadata_url(mcp).await, Some(format!("{issuer}/.well-known/oauth-protected-resource/mcp")));
    }

    #[tokio::test]
    async fn the_loopback_issuer_is_advertised_without_a_public_url() {
        let ts = start(|s| s.mcp_enabled = true).await;
        assert_eq!(ts.state.issuer_url, ts.base);
        assert_advertises(&ts, &ts.base).await;
    }

    #[tokio::test]
    async fn a_public_url_is_advertised_everywhere() {
        let ts = start_public(|s| s.mcp_enabled = true).await;
        assert_advertises(&ts, PUBLIC_URL).await;
    }

    /// Issues a client_credentials token for `resource` through `/token` and returns it with its claims.
    async fn issue_token(ts: &TestServer, resource: &str) -> (String, JwtClaims) {
        let (_, registered) = ts.register(&serde_json::json!({ "redirect_uris": [REDIRECT] })).await;
        let credentials = (registered["client_id"].as_str().unwrap(), registered["client_secret"].as_str().unwrap());
        let (status, body) = ts
            .token_with(&[("grant_type", "client_credentials"), ("resource", resource)], Some(credentials))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let token = body["access_token"].as_str().unwrap().to_string();
        let claims = verify_access_token(&ts.state.keys, &token, Utc::now().timestamp()).unwrap();
        (token, claims)
    }

    #[tokio::test]
    async fn tokens_carry_the_issuer_in_use_and_need_its_audience() {
        for public in [false, true] {
            let ts = if public { start_public(|s| s.mcp_enabled = true).await } else { start(|s| s.mcp_enabled = true).await };
            let issuer = if public { PUBLIC_URL.to_string() } else { ts.base.clone() };
            let ping = rpc("ping", serde_json::json!({}));

            let (token, claims) = issue_token(&ts, &format!("{issuer}/mcp")).await;
            assert_eq!(claims.iss, issuer);
            assert_eq!(claims.aud.as_deref(), Some(format!("{issuer}/mcp").as_str()));
            // Server-to-server callers send no Origin header, so the loopback Origin check passes.
            assert_eq!(mcp_call(&ts, Some(&token), &[], &ping).await.status(), StatusCode::OK, "public={public}");

            let (token, _) = issue_token(&ts, &format!("{issuer}/resource")).await;
            let response = ts.http.get(format!("{}/resource", ts.base)).bearer_auth(&token).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "public={public}");
        }
    }

    #[tokio::test]
    async fn a_public_issuer_rejects_tokens_for_the_loopback_audience() {
        let ts = start_public(|s| s.mcp_enabled = true).await;
        let (token, _) = issue_token(&ts, &format!("{}/mcp", ts.base)).await;
        let response = mcp_call(&ts, Some(&token), &[], &rpc("ping", serde_json::json!({}))).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body: serde_json::Value = response.json().await.unwrap();
        let description = body["error_description"].as_str().unwrap();
        assert!(description.contains(&format!("\"{PUBLIC_URL}/mcp\"")), "{description}");
    }

    fn openid_server(rsa: bool, ml_dsa: bool) -> impl FnOnce(&mut ServerState) {
        move |state| {
            let keys = if rsa && ml_dsa { crate::jws::test_keys::both() } else { Arc::new(KeyRing::generate(rsa, ml_dsa).unwrap()) };
            state.keys = TokenKeys::Asymmetric(keys);
        }
    }

    async fn fetch(ts: &TestServer, path: &str) -> (StatusCode, serde_json::Value) {
        let response = ts.http.get(format!("{}{}", ts.base, path)).send().await.unwrap();
        (response.status(), response.json().await.unwrap_or_default())
    }

    async fn register_public(ts: &TestServer, alg: Option<&str>) -> (StatusCode, serde_json::Value) {
        let mut body = serde_json::json!({ "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none" });
        if let Some(alg) = alg {
            body["id_token_signed_response_alg"] = serde_json::json!(alg);
        }
        ts.register(&body).await
    }

    fn location(response: &reqwest::Response) -> HashMap<String, String> {
        let target = reqwest::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
        target.query_pairs().into_owned().collect()
    }

    async fn openid_login(ts: &TestServer, client_id: &str, scope: &str, nonce: &str) -> serde_json::Value {
        let response = ts
            .http
            .post(format!("{}/authorize", ts.base))
            .form(&[
                ("client_id", client_id),
                ("redirect_uri", REDIRECT),
                ("state", "xyz"),
                ("scope", scope),
                ("code_challenge", challenge().as_str()),
                ("code_challenge_method", "S256"),
                ("nonce", nonce),
                ("action", "approve"),
            ])
            .send()
            .await
            .unwrap();
        let code = location(&response)["code"].clone();
        let resource = format!("{}/resource", ts.base);
        let (status, body) = ts
            .token(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("client_id", client_id),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
                ("resource", &resource),
            ])
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    fn jwt_part(token: &str, index: usize) -> serde_json::Value {
        let part = token.split('.').nth(index).unwrap();
        serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    }

    async fn call_resource(ts: &TestServer, token: &str) -> (StatusCode, serde_json::Value) {
        let response = ts.http.get(format!("{}/resource", ts.base)).bearer_auth(token).send().await.unwrap();
        (response.status(), response.json().await.unwrap())
    }

    #[tokio::test]
    async fn without_openid_connect_there_is_no_discovery_jwks_or_openid_scope() {
        let ts = start(|_| {}).await;
        assert_eq!(fetch(&ts, "/.well-known/openid-configuration").await.0, StatusCode::NOT_FOUND);
        assert_eq!(fetch(&ts, "/jwks").await.0, StatusCode::NOT_FOUND);
        assert_eq!(fetch(&ts, "/userinfo").await.0, StatusCode::NOT_FOUND);
        let (_, metadata) = fetch(&ts, "/.well-known/oauth-authorization-server").await;
        for name in ["jwks_uri", "userinfo_endpoint", "scopes_supported"] {
            assert!(metadata.get(name).is_none(), "{name}");
        }

        let (_, registered) = register_public(&ts, None).await;
        let response = ts
            .http
            .get(format!("{}/authorize", ts.base))
            .query(&[
                ("response_type", "code"),
                ("client_id", registered["client_id"].as_str().unwrap()),
                ("redirect_uri", REDIRECT),
                ("state", "xyz"),
                ("scope", "openid"),
                ("code_challenge", challenge().as_str()),
                ("code_challenge_method", "S256"),
            ])
            .send()
            .await
            .unwrap();
        let query = location(&response);
        assert_eq!(query["error"], "invalid_scope");
        assert_eq!(query["state"], "xyz");
        assert!(query["error_description"].contains("Turn on OpenID Connect"));
    }

    #[tokio::test]
    async fn an_openid_provider_publishes_discovery_and_its_keys() {
        let ts = start(openid_server(true, true)).await;
        let (status, discovery) = fetch(&ts, "/.well-known/openid-configuration").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(discovery["issuer"], ts.base);
        assert_eq!(discovery["jwks_uri"], format!("{}/jwks", ts.base));
        assert_eq!(discovery["subject_types_supported"], serde_json::json!(["public"]));
        assert_eq!(discovery["id_token_signing_alg_values_supported"], serde_json::json!(["RS256", "ML-DSA-65"]));
        assert_eq!(discovery["userinfo_endpoint"], format!("{}/userinfo", ts.base));
        assert_eq!(discovery["scopes_supported"], serde_json::json!(["openid", "offline_access"]));
        let (_, metadata) = fetch(&ts, "/.well-known/oauth-authorization-server").await;
        assert_eq!(metadata, discovery);

        let (status, jwks) = fetch(&ts, "/jwks").await;
        assert_eq!(status, StatusCode::OK);
        let algs: Vec<_> = jwks["keys"].as_array().unwrap().iter().map(|key| key["alg"].clone()).collect();
        assert_eq!(algs, ["RS256", "ML-DSA-65"]);
    }

    #[tokio::test]
    async fn an_openid_login_signs_both_tokens_with_the_clients_algorithm() {
        let ts = start(openid_server(true, true)).await;
        let (_, jwks) = fetch(&ts, "/jwks").await;
        for (requested, expected) in [(None, "RS256"), (Some("ML-DSA-65"), "ML-DSA-65"), (Some("RS256"), "RS256")] {
            let (status, registered) = register_public(&ts, requested).await;
            assert_eq!(status, StatusCode::CREATED, "{registered}");
            let client_id = registered["client_id"].as_str().unwrap();
            let body = openid_login(&ts, client_id, "openid offline_access", "n-1").await;

            let id_token = body["id_token"].as_str().unwrap();
            let header = jwt_part(id_token, 0);
            assert_eq!((header["alg"].as_str(), header["typ"].as_str()), (Some(expected), Some("JWT")));
            let published = jwks["keys"].as_array().unwrap().iter().find(|key| key["kid"] == header["kid"]).unwrap();
            assert_eq!(published["alg"], expected);
            let claims = jwt_part(id_token, 1);
            assert_eq!(claims["iss"], ts.base);
            assert_eq!((claims["aud"].as_str(), claims["sub"].as_str()), (Some(client_id), Some(client_id)));
            assert_eq!(claims["nonce"], "n-1");
            let auth_time = claims["auth_time"].as_i64().unwrap();

            let access_token = body["access_token"].as_str().unwrap();
            let header = jwt_part(access_token, 0);
            assert_eq!((header["alg"].as_str(), header["typ"].as_str()), (Some(expected), Some("at+jwt")));
            assert_eq!(call_resource(&ts, access_token).await.0, StatusCode::OK);
            let (status, error) = call_resource(&ts, id_token).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(error["error_description"].as_str().unwrap().contains("not \"at+jwt\""), "{error}");

            let (status, refreshed) = ts
                .token(&[("grant_type", "refresh_token"), ("refresh_token", body["refresh_token"].as_str().unwrap()), ("client_id", client_id)])
                .await;
            assert_eq!(status, StatusCode::OK, "{refreshed}");
            let claims = jwt_part(refreshed["id_token"].as_str().unwrap(), 1);
            assert!(claims.get("nonce").is_none());
            assert_eq!(claims["auth_time"], auth_time);
        }
    }

    #[tokio::test]
    async fn an_openid_provider_issues_no_id_token_without_the_openid_scope() {
        let ts = start(openid_server(false, true)).await;
        let (_, registered) = register_public(&ts, None).await;
        let body = openid_login(&ts, registered["client_id"].as_str().unwrap(), "read", "").await;
        assert!(body.get("id_token").is_none());
        assert_eq!(jwt_part(body["access_token"].as_str().unwrap(), 0)["alg"], "ML-DSA-65");
    }

    #[tokio::test]
    async fn the_id_token_names_the_signed_in_user() {
        let ts = start(|state| {
            openid_server(false, true)(state);
            state.user_based = true;
        })
        .await;
        let (_, registered) = register_public(&ts, None).await;
        let client_id = registered["client_id"].as_str().unwrap();
        let response = ts
            .http
            .post(format!("{}/authorize", ts.base))
            .form(&[
                ("client_id", client_id),
                ("redirect_uri", REDIRECT),
                ("scope", "openid"),
                ("code_challenge", challenge().as_str()),
                ("code_challenge_method", "S256"),
                ("action", "register"),
                ("username", "alice"),
                ("password", "pw"),
            ])
            .send()
            .await
            .unwrap();
        let code = location(&response)["code"].clone();
        let (_, body) = ts
            .token(&[("grant_type", "authorization_code"), ("code", &code), ("client_id", client_id), ("code_verifier", VERIFIER)])
            .await;
        let claims = jwt_part(body["id_token"].as_str().unwrap(), 1);
        assert_eq!((claims["sub"].as_str(), claims["preferred_username"].as_str()), (Some("alice"), Some("alice")));
        assert!(claims.get("nonce").is_none());
    }

    #[tokio::test]
    async fn registration_refuses_an_algorithm_the_provider_does_not_sign_with() {
        let ts = start(openid_server(false, true)).await;
        let (status, body) = register_public(&ts, Some("RS256")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_client_metadata");
        assert!(body["error_description"].as_str().unwrap().contains("supported: ML-DSA-65"));
        let (status, body) = register_public(&ts, Some("ML-DSA-65")).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(body["id_token_signed_response_alg"], "ML-DSA-65");
    }

    #[tokio::test]
    async fn an_openid_provider_rejects_hmac_tokens_and_keys_it_does_not_hold() {
        let ts = start(openid_server(true, true)).await;
        let claims = serde_json::json!({
            "iss": ts.base, "sub": "c", "aud": format!("{}/resource", ts.base), "exp": i64::MAX / 2, "iat": 0,
            "scope": "", "jti": "j", "username": null,
        });
        let hs256 = encode(&Header::default(), &claims, &EncodingKey::from_secret(b"secret")).unwrap();
        let (status, error) = call_resource(&ts, &hs256).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(error["error_description"].as_str().unwrap().contains("\"HS256\""), "{error}");

        let other = KeyRing::generate(false, true).unwrap();
        let foreign = other.sign(jws::Algorithm::MlDsa65, "at+jwt", &claims).unwrap();
        let (status, error) = call_resource(&ts, &foreign).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(error["error_description"].as_str().unwrap().contains("not in this server's JWKS"), "{error}");
    }

    #[test]
    fn expired_access_tokens_are_refused_after_the_leeway() {
        let set = crate::jws::test_keys::both();
        let token = set
            .sign(jws::Algorithm::Rs256, "at+jwt", &serde_json::json!({ "iss": "i", "sub": "s", "exp": 1000, "iat": 0, "scope": "", "jti": "j", "client_id": "s", "username": null }))
            .unwrap();
        let keys = TokenKeys::Asymmetric(set);
        assert!(verify_access_token(&keys, &token, 1000 + EXPIRY_LEEWAY_SECS).is_ok());
        assert!(verify_access_token(&keys, &token, 1001 + EXPIRY_LEEWAY_SECS).is_err_and(|e| e.contains("Expired")));
    }

    #[tokio::test]
    async fn rotated_keys_keep_verifying_tokens_they_signed_until_retired() {
        let ring = Arc::new(KeyRing::generate(false, true).unwrap());
        let shared = ring.clone();
        let ts = start(move |state| state.keys = TokenKeys::Asymmetric(shared)).await;
        let (_, registered) = register_public(&ts, None).await;
        let client_id = registered["client_id"].as_str().unwrap();
        let before = openid_login(&ts, client_id, "openid", "").await;
        let old_token = before["access_token"].as_str().unwrap();

        let now = chrono::Utc::now().timestamp();
        ring.rotate(now, now + 3600).unwrap();
        let (_, jwks) = fetch(&ts, "/jwks").await;
        assert_eq!(jwks["keys"].as_array().unwrap().len(), 2);
        assert_eq!(call_resource(&ts, old_token).await.0, StatusCode::OK);
        let after = openid_login(&ts, client_id, "openid", "").await;
        let new_token = after["access_token"].as_str().unwrap();
        assert_ne!(jwt_part(new_token, 0)["kid"], jwt_part(old_token, 0)["kid"]);

        for token in [old_token, new_token, after["id_token"].as_str().unwrap()] {
            let checks = crate::jwks_verify::verify_token(&Net::default(), &ts.base, token).await.unwrap();
            assert!(checks.iter().all(|check| check.passed), "{:?}", checks.iter().map(|c| &c.message).collect::<Vec<_>>());
        }
        assert!(ring.verify(old_token, now + 3601).is_err());
        assert!(ring.verify(new_token, now + 3601).is_ok());
    }

    #[tokio::test]
    async fn verifying_a_token_needs_a_published_jwks() {
        let ts = start(|_| {}).await;
        for issuer in [ts.base.as_str(), "", "http://127.0.0.1:1"] {
            let error = crate::jwks_verify::verify_token(&Net::default(), issuer, "a.b.c").await.unwrap_err();
            assert_eq!(error, crate::jwks_verify::JWKS_UNAVAILABLE);
        }
        assert_eq!(crate::jwks_verify::JWKS_UNAVAILABLE, "Unable to verify token - server JWKS not available");
    }

    impl TestServer {
        /// Introspects `token`, authenticating with `form` (and Basic credentials when given).
        async fn introspect(&self, form: &[(&str, &str)], basic: Option<(&str, &str)>) -> (StatusCode, HeaderMap, serde_json::Value) {
            let mut request = self.http.post(format!("{}/introspect", self.base)).form(form);
            if let Some((id, secret)) = basic {
                request = request.basic_auth(id, Some(secret));
            }
            let response = request.send().await.unwrap();
            (response.status(), response.headers().clone(), response.json().await.unwrap_or_default())
        }
    }

    /// A confidential client's access and refresh tokens from the client_credentials grant.
    async fn confidential_tokens(ts: &TestServer, client_id: &str) -> (String, String) {
        insert_client(&ts.state, client_id, "secret", "client_secret_basic");
        let (status, body) = ts
            .token(&[("grant_type", "client_credentials"), ("client_id", client_id), ("client_secret", "secret"), ("scope", "read offline_access")])
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        (body["access_token"].as_str().unwrap().to_string(), body["refresh_token"].as_str().unwrap().to_string())
    }

    #[tokio::test]
    async fn confidential_clients_introspect_any_token_the_server_issued() {
        let ts = start(|_| {}).await;
        let (access, refresh) = confidential_tokens(&ts, "issuer-client").await;
        insert_client(&ts.state, "gateway", "gw-secret", "client_secret_basic");

        let (status, headers, body) = ts.introspect(&[("token", &access)], Some(("gateway", "gw-secret"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(headers["content-type"], "application/json");
        assert_eq!(body["active"], true);
        assert_eq!(body["client_id"], "issuer-client");
        assert_eq!(body["sub"], "issuer-client");
        assert_eq!(body["scope"], "read offline_access");
        assert_eq!(body["token_type"], "Bearer");
        assert_eq!(body["iss"], ts.base);
        assert!(body["exp"].as_i64().unwrap() > body["iat"].as_i64().unwrap());
        assert!(body["jti"].is_string());
        assert!(body.get("username").is_none() && body.get("aud").is_none());

        let form = [("token", refresh.as_str()), ("client_id", "gateway"), ("client_secret", "gw-secret")];
        let (_, _, body) = ts.introspect(&form, None).await;
        assert_eq!((&body["active"], &body["token_type"], &body["client_id"]), (&serde_json::json!(true), &serde_json::json!("refresh_token"), &serde_json::json!("issuer-client")));

        for hint in ["access_token", "refresh_token", "something_else"] {
            for token in [&access, &refresh] {
                let (_, _, body) = ts.introspect(&[("token", token), ("token_type_hint", hint)], Some(("gateway", "gw-secret"))).await;
                assert_eq!(body["active"], true, "the hint only orders the lookups");
            }
        }
    }

    #[tokio::test]
    async fn public_clients_introspect_only_their_own_tokens() {
        let ts = start(|_| {}).await;
        let (_, registered) = register_public(&ts, None).await;
        let client_id = registered["client_id"].as_str().unwrap();
        let own = openid_login(&ts, client_id, "read offline_access", "").await;
        let (other_access, other_refresh) = confidential_tokens(&ts, "someone-else").await;

        for token in [own["access_token"].as_str().unwrap(), own["refresh_token"].as_str().unwrap()] {
            let (status, _, body) = ts.introspect(&[("token", token), ("client_id", client_id)], None).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!((&body["active"], &body["client_id"]), (&serde_json::json!(true), &serde_json::json!(client_id)));
        }
        for token in [&other_access, &other_refresh] {
            let (status, _, body) = ts.introspect(&[("token", token), ("client_id", client_id)], None).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, serde_json::json!({ "active": false }), "as if the token were unknown");
        }
    }

    #[tokio::test]
    async fn unknown_foreign_and_non_access_tokens_are_inactive() {
        let ts = start(|_| {}).await;
        let other = start(|state| state.keys = TokenKeys::Hmac(vec![9; 32])).await;
        let (foreign, _) = confidential_tokens(&other, "c").await;
        insert_client(&ts.state, "gateway", "gw-secret", "client_secret_basic");
        for token in ["not-a-token", "a.b.c", foreign.as_str()] {
            let (status, _, body) = ts.introspect(&[("token", token)], Some(("gateway", "gw-secret"))).await;
            assert_eq!((status, body), (StatusCode::OK, serde_json::json!({ "active": false })), "{token}");
        }

        let oidc = start(|state| state.keys = TokenKeys::Asymmetric(crate::jws::test_keys::both())).await;
        let (_, registered) = register_public(&oidc, None).await;
        let client_id = registered["client_id"].as_str().unwrap();
        let tokens = openid_login(&oidc, client_id, "openid", "").await;
        let (_, _, body) = oidc.introspect(&[("token", tokens["access_token"].as_str().unwrap()), ("client_id", client_id)], None).await;
        assert_eq!(body["active"], true);
        let (_, _, body) = oidc.introspect(&[("token", tokens["id_token"].as_str().unwrap()), ("client_id", client_id)], None).await;
        assert_eq!(body, serde_json::json!({ "active": false }), "an ID token is not an access token");
    }

    #[tokio::test]
    async fn expired_tokens_are_inactive_without_leeway() {
        let ts = start(|_| {}).await;
        let (access, refresh) = confidential_tokens(&ts, "c").await;
        let claims = verify_access_token(&ts.state.keys, &access, Utc::now().timestamp()).unwrap();
        assert!(introspect(&ts.state, &access, None, claims.exp - 1).active);
        assert_eq!(introspect(&ts.state, &access, None, claims.exp), IntrospectionResponse::default());
        let expires_at = ts.state.refresh_tokens.lock().unwrap()[&refresh].expires_at;
        assert!(introspect(&ts.state, &refresh, None, expires_at - 1).active);
        assert!(!introspect(&ts.state, &refresh, None, expires_at).active);
    }

    #[tokio::test]
    async fn introspection_needs_client_authentication_and_a_token() {
        let ts = start(|_| {}).await;
        let (access, _) = confidential_tokens(&ts, "c").await;
        for (form, basic) in [
            (vec![("token", access.as_str())], None),
            (vec![("token", access.as_str())], Some(("c", "wrong"))),
            (vec![("token", access.as_str()), ("client_id", "c")], None),
            (vec![("token", access.as_str()), ("client_id", "unknown")], None),
        ] {
            let (status, headers, body) = ts.introspect(&form, basic).await;
            assert_eq!((status, &body["error"]), (StatusCode::UNAUTHORIZED, &serde_json::json!("invalid_client")), "{form:?}");
            assert_eq!(headers["cache-control"], "no-store");
        }
        for form in [vec![], vec![("token", "")]] {
            let (status, _, body) = ts.introspect(&form, Some(("c", "secret"))).await;
            assert_eq!((status, &body["error"]), (StatusCode::BAD_REQUEST, &serde_json::json!("invalid_request")));
        }
    }

    #[tokio::test]
    async fn introspection_can_be_turned_off() {
        let ts = start(|state| state.introspection_enabled = false).await;
        let (access, _) = confidential_tokens(&ts, "c").await;
        let (status, _, _) = ts.introspect(&[("token", &access)], Some(("c", "secret"))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (_, metadata) = fetch(&ts, "/.well-known/oauth-authorization-server").await;
        assert!(metadata.get("introspection_endpoint").is_none());
    }

    #[tokio::test]
    async fn the_introspection_endpoint_follows_the_public_url() {
        let ts = start(|state| state.issuer_url = "https://tunnel.example".to_string()).await;
        let (_, metadata) = fetch(&ts, "/.well-known/oauth-authorization-server").await;
        assert_eq!(metadata["introspection_endpoint"], "https://tunnel.example/introspect");
        let (access, _) = confidential_tokens(&ts, "c").await;
        let (_, _, body) = ts.introspect(&[("token", &access)], Some(("c", "secret"))).await;
        assert_eq!(body["iss"], "https://tunnel.example");
    }

    fn long(chars: usize) -> String {
        "a".repeat(chars)
    }

    fn auth_code_entry(client_id: &str, expires_at: i64) -> AuthCodeEntry {
        AuthCodeEntry {
            client_id: client_id.to_string(),
            redirect_uri: REDIRECT.to_string(),
            scope: String::new(),
            code_challenge: None,
            code_challenge_method: None,
            username: None,
            nonce: None,
            auth_time: 0,
            expires_at,
        }
    }

    fn refresh_token_entry(expires_at: i64) -> RefreshTokenEntry {
        RefreshTokenEntry { client_id: "c".to_string(), scope: String::new(), username: None, auth_time: 0, expires_at }
    }

    #[tokio::test]
    async fn bodies_over_the_limit_are_refused_with_413_on_every_endpoint() {
        let ts = start(|state| state.mcp_enabled = true).await;
        let oversized = long(limits::MAX_REQUEST_BODY_BYTES + 1);
        for (path, content_type) in [
            ("/register", "application/json"),
            ("/token", "application/x-www-form-urlencoded"),
            ("/authorize", "application/x-www-form-urlencoded"),
            ("/introspect", "application/x-www-form-urlencoded"),
            ("/mcp", "application/json"),
        ] {
            let response = ts
                .http
                .post(format!("{}{}", ts.base, path))
                .header("content-type", content_type)
                .body(oversized.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        }
        // The same endpoints still take ordinary bodies.
        let (status, _) = ts.register(&serde_json::json!({ "redirect_uris": [REDIRECT] })).await;
        assert_eq!(status, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn registration_stops_at_the_per_server_limit_and_ignores_clients_added_in_the_app() {
        let ts = start(|_| {}).await;
        {
            let conn = ts.state.db.lock().unwrap();
            for _ in 0..5 {
                auth_server::add_client(&conn, 1).unwrap();
            }
            let registration = dcr::validate_registration(&serde_json::json!({ "redirect_uris": [REDIRECT] })).unwrap();
            for _ in 0..limits::MAX_DYNAMIC_CLIENTS_PER_SERVER - 1 {
                auth_server::add_dynamic_client(&conn, 1, &registration).unwrap();
            }
        }
        let (status, registered) = ts.register(&serde_json::json!({ "redirect_uris": [REDIRECT] })).await;
        assert_eq!(status, StatusCode::CREATED, "{registered}");

        let (status, refused) = ts.register(&serde_json::json!({ "redirect_uris": [REDIRECT] })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(refused["error"], "invalid_client_metadata");
        let description = refused["error_description"].as_str().unwrap();
        assert!(description.contains("500 registered clients") && description.contains("added in the app"), "{description}");

        // Room made in the app is room for registration again.
        ts.state.db.lock().unwrap().execute("DELETE FROM auth_server_clients WHERE registration = 'dynamic' AND id = (SELECT MIN(id) FROM auth_server_clients WHERE registration = 'dynamic')", []).unwrap();
        let (status, _) = ts.register(&serde_json::json!({ "redirect_uris": [REDIRECT] })).await;
        assert_eq!(status, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn registration_refuses_oversized_fields_with_rfc_7591_errors() {
        let ts = start(|_| {}).await;
        let too_many = vec![REDIRECT; limits::MAX_REDIRECT_URIS + 1];
        let (status, body) = ts.register(&serde_json::json!({ "redirect_uris": too_many })).await;
        assert_eq!((status, &body["error"]), (StatusCode::BAD_REQUEST, &serde_json::json!("invalid_redirect_uri")));

        let (status, body) = ts.register(&serde_json::json!({ "redirect_uris": [REDIRECT], "scope": long(limits::MAX_SCOPE_CHARS + 1) })).await;
        assert_eq!((status, &body["error"]), (StatusCode::BAD_REQUEST, &serde_json::json!("invalid_client_metadata")));
        let count: i64 = ts.state.db.lock().unwrap().query_row("SELECT COUNT(*) FROM auth_server_clients", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 0);
    }

    async fn post_login_form(ts: &TestServer, action: &str, username: &str, password: &str, user_data: &str) -> (StatusCode, String, Option<String>) {
        let response = ts
            .http
            .post(format!("{}/authorize", ts.base))
            .form(&[
                ("client_id", "browser-client"),
                ("redirect_uri", REDIRECT),
                ("state", "xyz"),
                ("scope", "read"),
                ("action", action),
                ("username", username),
                ("password", password),
                ("user_data", user_data),
            ])
            .send()
            .await
            .unwrap();
        let status = response.status();
        let location = response.headers().get("location").map(|v| v.to_str().unwrap().to_string());
        (status, response.text().await.unwrap(), location)
    }

    async fn user_based_server() -> TestServer {
        let ts = start(|state| state.user_based = true).await;
        insert_client(&ts.state, "browser-client", "secret", "client_secret_basic");
        ts
    }

    fn user_count(ts: &TestServer) -> i64 {
        ts.state.db.lock().unwrap().query_row("SELECT COUNT(*) FROM server_users", [], |r| r.get(0)).unwrap()
    }

    #[tokio::test]
    async fn creating_users_from_the_login_page_stops_at_the_per_server_limit() {
        let ts = user_based_server().await;
        {
            let conn = ts.state.db.lock().unwrap();
            for i in 0..5 {
                auth_server::add_user(&conn, 1, &format!("added-in-app-{i}"), "pw", None).unwrap();
            }
            for i in 0..limits::MAX_SELF_REGISTERED_USERS_PER_SERVER - 1 {
                auth_server::add_self_registered_user(&conn, 1, &format!("self-{i}"), "pw", None).unwrap();
            }
        }
        let (status, _, location) = post_login_form(&ts, "register", "last-one", "pw", "").await;
        assert!(status.is_redirection() && location.unwrap().contains("code="));

        let before = user_count(&ts);
        let (status, page, location) = post_login_form(&ts, "register", "one-too-many", "pw", "").await;
        assert_eq!((status, location), (StatusCode::OK, None));
        assert!(page.contains("500 users created from the login page") && page.contains("Users added in the app do not count"), "{page}");
        assert_eq!(user_count(&ts), before);

        // Signing in with an existing user still works, and the app can still add users.
        let (status, _, location) = post_login_form(&ts, "login", "last-one", "pw", "").await;
        assert!(status.is_redirection() && location.unwrap().contains("code="));
        auth_server::add_user(&ts.state.db.lock().unwrap(), 1, "added-later", "pw", None).unwrap();
    }

    #[tokio::test]
    async fn login_page_fields_are_limited_and_the_error_is_shown_escaped() {
        let ts = user_based_server().await;
        for (username, password, user_data, expected) in [
            (long(limits::MAX_USERNAME_CHARS + 1), "pw".to_string(), String::new(), "The username is longer than the 256 characters"),
            ("ada".to_string(), long(limits::MAX_PASSWORD_CHARS + 1), String::new(), "The password is longer than the 1024 characters"),
            ("ada".to_string(), "pw".to_string(), long(limits::MAX_USER_DATA_CHARS + 1), "The user data is longer than the 10000 characters"),
        ] {
            let (status, page, location) = post_login_form(&ts, "register", &username, &password, &user_data).await;
            assert_eq!((status, location), (StatusCode::OK, None));
            assert!(page.contains(expected), "{expected}: {page}");
        }
        assert_eq!(user_count(&ts), 0);

        let (_, page, _) = post_login_form(&ts, "login", &long(limits::MAX_USERNAME_CHARS + 1), "pw", "").await;
        assert!(page.contains("The username is longer than"));

        let at_limit = post_login_form(&ts, "register", &long(limits::MAX_USERNAME_CHARS), &long(limits::MAX_PASSWORD_CHARS), &long(limits::MAX_USER_DATA_CHARS)).await;
        assert!(at_limit.0.is_redirection());
        assert_eq!(user_count(&ts), 1);
    }

    #[test]
    fn limit_messages_reach_the_login_page_escaped() {
        let page = render_login_page(&sample_request(), user_field_problem("<b>", &long(limits::MAX_PASSWORD_CHARS + 1), None).as_deref());
        assert!(page.contains("The password is longer than"));
        let message = format!("{}<script>", limits::too_long("A <field>", 3));
        let page = render_login_page(&sample_request(), Some(&message));
        assert!(page.contains("A &lt;field&gt; is longer") && page.contains("&lt;script&gt;"));
        assert!(!page.contains("<script>"));
    }

    #[tokio::test]
    async fn oversized_authorization_parameters_are_refused_before_anything_is_stored() {
        let ts = start(|_| {}).await;
        let (_, registered) = register_public(&ts, None).await;
        let client_id = registered["client_id"].as_str().unwrap().to_string();
        let fields = [
            ("redirect_uri", limits::MAX_REDIRECT_URI_CHARS),
            ("state", limits::MAX_STATE_CHARS),
            ("scope", limits::MAX_SCOPE_CHARS),
            ("code_challenge", limits::MAX_CODE_CHALLENGE_CHARS),
            ("code_challenge_method", limits::MAX_CODE_CHALLENGE_METHOD_CHARS),
            ("nonce", limits::MAX_NONCE_CHARS),
            ("client_id", limits::MAX_CLIENT_ID_CHARS),
        ];
        for (field, limit) in fields {
            let mut form: Vec<(&str, String)> = vec![
                ("response_type", "code".to_string()),
                ("client_id", client_id.clone()),
                ("redirect_uri", REDIRECT.to_string()),
                ("code_challenge", challenge()),
                ("code_challenge_method", "S256".to_string()),
                ("action", "approve".to_string()),
            ];
            form.retain(|(name, _)| *name != field);
            form.push((field, long(limit + 1)));

            let response = ts.http.get(format!("{}/authorize", ts.base)).query(&form).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "GET {field}");
            let page = response.text().await.unwrap();
            assert!(page.contains(&format!("The {field} parameter is longer than the {limit} characters")), "{field}: {page}");
            assert!(!page.contains(&long(limit + 1)), "the page does not echo the value");

            let response = ts.http.post(format!("{}/authorize", ts.base)).form(&form).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "POST {field}");
        }
        assert!(ts.state.auth_codes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn parameters_at_the_limits_are_accepted() {
        let ts = start(|_| {}).await;
        let (_, registered) = register_public(&ts, None).await;
        let client_id = registered["client_id"].as_str().unwrap();
        let response = ts
            .http
            .post(format!("{}/authorize", ts.base))
            .form(&[
                ("client_id", client_id),
                ("redirect_uri", REDIRECT),
                ("state", &long(limits::MAX_STATE_CHARS)),
                ("scope", &long(limits::MAX_SCOPE_CHARS)),
                ("code_challenge", &challenge()),
                ("code_challenge_method", "S256"),
                ("nonce", &long(limits::MAX_NONCE_CHARS)),
                ("action", "approve"),
            ])
            .send()
            .await
            .unwrap();
        assert!(response.status().is_redirection());
        assert_eq!(ts.state.auth_codes.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn client_credentials_refuses_an_oversized_scope_without_storing_a_refresh_token() {
        let ts = start(|_| {}).await;
        insert_client(&ts.state, "c", "secret", "client_secret_basic");
        let scope = format!("offline_access {}", long(limits::MAX_SCOPE_CHARS));
        let (status, body) = ts
            .token(&[("grant_type", "client_credentials"), ("client_id", "c"), ("client_secret", "secret"), ("scope", &scope)])
            .await;
        assert_eq!((status, &body["error"]), (StatusCode::BAD_REQUEST, &serde_json::json!("invalid_scope")));
        assert!(ts.state.refresh_tokens.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_full_auth_code_store_drops_expired_codes_then_the_oldest() {
        let ts = start(|_| {}).await;
        let (_, registered) = register_public(&ts, None).await;
        let client_id = registered["client_id"].as_str().unwrap().to_string();
        let now = Utc::now().timestamp();
        {
            let mut codes = ts.state.auth_codes.lock().unwrap();
            for i in 0..limits::MAX_AUTH_CODES - 1 {
                codes.insert(format!("live-{i}"), auth_code_entry("other", now + 100 + i as i64));
            }
            codes.insert("expired".to_string(), auth_code_entry("other", now - 1));
        }

        // The expired code is what makes room; nothing live is lost.
        let first = ts.approve(&client_id, REDIRECT, &challenge()).await.unwrap();
        {
            let codes = ts.state.auth_codes.lock().unwrap();
            assert_eq!(codes.len(), limits::MAX_AUTH_CODES);
            assert!(!codes.contains_key("expired") && codes.contains_key("live-0") && codes.contains_key(&first));
        }

        // Now full of live codes: the oldest goes.
        let second = ts.approve(&client_id, REDIRECT, &challenge()).await.unwrap();
        let codes = ts.state.auth_codes.lock().unwrap();
        assert_eq!(codes.len(), limits::MAX_AUTH_CODES);
        assert!(!codes.contains_key("live-0") && codes.contains_key("live-1"));
        assert!(codes.contains_key(&first) && codes.contains_key(&second));
    }

    #[tokio::test]
    async fn a_full_refresh_token_store_drops_expired_tokens_then_the_oldest() {
        let ts = start(|_| {}).await;
        insert_client(&ts.state, "c", "secret", "client_secret_basic");
        let now = Utc::now().timestamp();
        {
            let mut tokens = ts.state.refresh_tokens.lock().unwrap();
            for i in 0..limits::MAX_REFRESH_TOKENS - 1 {
                tokens.insert(format!("live-{i}"), refresh_token_entry(now + 100 + i as i64));
            }
            tokens.insert("expired".to_string(), refresh_token_entry(now - 1));
        }
        let issue = || async {
            let (status, body) = ts
                .token(&[("grant_type", "client_credentials"), ("client_id", "c"), ("client_secret", "secret"), ("scope", "offline_access")])
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body["refresh_token"].as_str().unwrap().to_string()
        };

        let first = issue().await;
        {
            let tokens = ts.state.refresh_tokens.lock().unwrap();
            assert_eq!(tokens.len(), limits::MAX_REFRESH_TOKENS);
            assert!(!tokens.contains_key("expired") && tokens.contains_key("live-0") && tokens.contains_key(&first));
        }
        let second = issue().await;
        let tokens = ts.state.refresh_tokens.lock().unwrap();
        assert_eq!(tokens.len(), limits::MAX_REFRESH_TOKENS);
        assert!(!tokens.contains_key("live-0") && tokens.contains_key(&first) && tokens.contains_key(&second));
    }

    #[tokio::test]
    async fn the_metadata_document_cache_is_capped_while_the_server_runs() {
        let ts = start(|_| {}).await;
        for i in 0..limits::MAX_CIMD_CACHE_ENTRIES + 1 {
            ts.state.cimd_cache.put(&format!("https://c{i}.example/doc"), doc_for("x"), std::time::Duration::from_secs(600 + i as u64));
        }
        assert_eq!(ts.state.cimd_cache.get("https://c0.example/doc"), None);
        assert!(ts.state.cimd_cache.get(&format!("https://c{}.example/doc", limits::MAX_CIMD_CACHE_ENTRIES)).is_some());
    }

    #[test]
    fn openid_discovery_urls_follow_the_public_url() {
        let keys = crate::jws::test_keys::both();
        let json = serde_json::to_value(build_metadata("https://t.example", "https://t.example/token", false, false, false, Some(&keys))).unwrap();
        assert_eq!(json["jwks_uri"], "https://t.example/jwks");
        assert_eq!(json["userinfo_endpoint"], "https://t.example/userinfo");
    }

    async fn userinfo(ts: &TestServer, token: Option<&str>, post: bool) -> (StatusCode, String, serde_json::Value) {
        let url = format!("{}/userinfo", ts.base);
        let mut request = if post { ts.http.post(url) } else { ts.http.get(url) };
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.unwrap();
        let challenge = response.headers().get("www-authenticate").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
        (response.status(), challenge, response.json().await.unwrap_or_default())
    }

    #[tokio::test]
    async fn userinfo_answers_for_an_openid_access_token() {
        let ts = start(openid_server(true, false)).await;
        let (_, registered) = register_public(&ts, None).await;
        let client_id = registered["client_id"].as_str().unwrap();
        let body = openid_login(&ts, client_id, "openid", "").await;
        let token = body["access_token"].as_str().unwrap();
        let sub = jwt_part(body["id_token"].as_str().unwrap(), 1)["sub"].clone();
        for post in [false, true] {
            let (status, _, info) = userinfo(&ts, Some(token), post).await;
            assert_eq!(status, StatusCode::OK, "{info}");
            assert_eq!(info, serde_json::json!({ "sub": sub }));
        }

        let (status, challenge, _) = userinfo(&ts, None, false).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(challenge.starts_with("Bearer") && !challenge.contains("error="), "{challenge}");
        let (status, challenge, _) = userinfo(&ts, Some("not.a.token"), false).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(challenge.contains("error=\"invalid_token\""), "{challenge}");
        let (status, challenge, _) = userinfo(&ts, Some(body["id_token"].as_str().unwrap()), false).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "an ID token is no access token: {challenge}");

        let without = openid_login(&ts, client_id, "read", "").await;
        let (status, challenge, _) = userinfo(&ts, Some(without["access_token"].as_str().unwrap()), false).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(challenge.contains("error=\"insufficient_scope\""), "{challenge}");
    }

    #[tokio::test]
    async fn userinfo_names_the_signed_in_user_and_their_data() {
        let ts = start(|state| {
            openid_server(true, false)(state);
            state.user_based = true;
        })
        .await;
        let (_, registered) = register_public(&ts, None).await;
        let client_id = registered["client_id"].as_str().unwrap();
        let response = ts
            .http
            .post(format!("{}/authorize", ts.base))
            .form(&[
                ("client_id", client_id),
                ("redirect_uri", REDIRECT),
                ("scope", "openid"),
                ("code_challenge", challenge().as_str()),
                ("code_challenge_method", "S256"),
                ("action", "register"),
                ("username", "alice"),
                ("password", "pw"),
            ])
            .send()
            .await
            .unwrap();
        let code = location(&response)["code"].clone();
        let (_, body) = ts
            .token(&[("grant_type", "authorization_code"), ("code", &code), ("client_id", client_id), ("code_verifier", VERIFIER)])
            .await;
        let (status, _, info) = userinfo(&ts, body["access_token"].as_str(), false).await;
        assert_eq!(status, StatusCode::OK, "{info}");
        assert_eq!(info, serde_json::json!({ "sub": "alice", "preferred_username": "alice", "user_data": "example data for user alice" }));
    }

    mod client_assertions {
        use super::*;
        use crate::client_assertion::ASSERTION_TYPE;
        use crate::jws::{test_keys, Algorithm};
        use jsonwebtoken::EncodingKey;
        use serde_json::{json, Value};
        use std::sync::atomic::Ordering;

        fn claims(client_id: &str, aud: &str, jti: &str) -> Value {
            let now = Utc::now().timestamp();
            json!({ "iss": client_id, "sub": client_id, "aud": aud, "iat": now, "exp": now + 60, "jti": jti })
        }

        fn signed(algorithm: Algorithm, claims: &Value) -> String {
            test_keys::both().sign(algorithm, "JWT", claims).unwrap()
        }

        fn hs256(claims: &Value, secret: &str) -> String {
            let input = format!("{}.{}", jws::b64(br#"{"alg":"HS256","typ":"JWT"}"#), jws::b64(claims.to_string().as_bytes()));
            let key = EncodingKey::from_secret(secret.as_bytes());
            let signature = jsonwebtoken::crypto::sign(input.as_bytes(), &key, jsonwebtoken::Algorithm::HS256).unwrap();
            format!("{}.{}", input, signature)
        }

        fn set_keys(state: &ServerState, client_id: &str, jwks: &str, jwks_uri: &str) {
            state
                .db
                .lock()
                .unwrap()
                .execute(
                    "UPDATE auth_server_clients SET jwks = ?1, jwks_uri = ?2 WHERE client_id = ?3",
                    rusqlite::params![jwks, jwks_uri, client_id],
                )
                .unwrap();
        }

        fn key_client(ts: &TestServer, client_id: &str) {
            insert_client(&ts.state, client_id, "", "private_key_jwt");
            set_keys(&ts.state, client_id, &test_keys::both().jwks(0).to_string(), "");
        }

        fn description(body: &Value) -> &str {
            body["error_description"].as_str().unwrap_or_default()
        }

        impl TestServer {
            fn token_url(&self) -> String {
                format!("{}/token", self.base)
            }

            async fn with_assertion(&self, assertion: &str, extra: &[(&str, &str)]) -> (StatusCode, Value) {
                let mut form = vec![
                    ("grant_type", "client_credentials"),
                    ("client_assertion_type", ASSERTION_TYPE),
                    ("client_assertion", assertion),
                ];
                form.extend_from_slice(extra);
                self.token(&form).await
            }
        }

        #[tokio::test]
        async fn private_key_jwt_works_with_rsa_and_ml_dsa_keys() {
            let ts = start(|_| {}).await;
            key_client(&ts, "keyed");
            for (algorithm, jti) in [(Algorithm::Rs256, "a"), (Algorithm::MlDsa65, "b")] {
                let assertion = signed(algorithm, &claims("keyed", &ts.token_url(), jti));
                let (status, body) = ts.with_assertion(&assertion, &[]).await;
                assert_eq!(status, StatusCode::OK, "{}: {body}", algorithm.name());
                let token = body["access_token"].as_str().unwrap();
                let claims = verify_access_token(&ts.state.keys, token, Utc::now().timestamp()).unwrap();
                assert_eq!(claims.client_id, "keyed");
            }
        }

        #[tokio::test]
        async fn an_assertion_is_accepted_once() {
            let ts = start(|_| {}).await;
            key_client(&ts, "keyed");
            let assertion = signed(Algorithm::Rs256, &claims("keyed", &ts.token_url(), "once"));
            assert_eq!(ts.with_assertion(&assertion, &[]).await.0, StatusCode::OK);
            let (status, body) = ts.with_assertion(&assertion, &[]).await;
            assert_eq!((status, body["error"].as_str()), (StatusCode::UNAUTHORIZED, Some("invalid_client")));
            assert!(description(&body).contains("already used"), "{body}");
        }

        #[tokio::test]
        async fn the_issuer_is_an_audience_too_and_others_are_named_when_refused() {
            let ts = start(|_| {}).await;
            key_client(&ts, "keyed");
            let to_issuer = signed(Algorithm::MlDsa65, &claims("keyed", &ts.base, "i"));
            assert_eq!(ts.with_assertion(&to_issuer, &[]).await.0, StatusCode::OK);

            let elsewhere = signed(Algorithm::MlDsa65, &claims("keyed", "https://other.example/token", "e"));
            let (status, body) = ts.with_assertion(&elsewhere, &[]).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(description(&body).contains(&ts.token_url()) && description(&body).contains("other.example"), "{body}");
        }

        #[tokio::test]
        async fn client_secret_jwt_uses_the_clients_secret() {
            let ts = start(|_| {}).await;
            insert_client(&ts.state, "shared", "the-secret", "client_secret_basic");
            let good = hs256(&claims("shared", &ts.token_url(), "1"), "the-secret");
            let (status, body) = ts.with_assertion(&good, &[("client_id", "shared")]).await;
            assert_eq!(status, StatusCode::OK, "{body}");

            let bad = hs256(&claims("shared", &ts.token_url(), "2"), "guess");
            let (status, body) = ts.with_assertion(&bad, &[]).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(description(&body).contains("does not match the client's secret"), "{body}");
        }

        #[tokio::test]
        async fn failures_say_what_is_wrong() {
            let ts = start(|_| {}).await;
            insert_client(&ts.state, "plain", "s", "client_secret_basic");
            key_client(&ts, "keyed");
            let rs = |client: &str, jti: &str| signed(Algorithm::Rs256, &claims(client, &ts.token_url(), jti));

            let (status, body) = ts.with_assertion(&rs("plain", "1"), &[]).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(description(&body).contains("no public keys registered"), "{body}");

            let (status, body) = ts.with_assertion(&rs("nobody", "2"), &[]).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(description(&body).contains("not a client of this server"), "{body}");

            let (status, body) = ts.with_assertion(&rs("keyed", "3"), &[("client_id", "keyed"), ("client_secret", "x")]).await;
            assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_request")), "{body}");

            let (status, body) = ts.token(&[("grant_type", "client_credentials"), ("client_id", "keyed")]).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(description(&body).contains("private_key_jwt, but the request has no client_assertion"), "{body}");

            let (status, body) = ts.token(&[("grant_type", "client_credentials"), ("client_assertion", &rs("keyed", "4"))]).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(description(&body).contains("no client_assertion_type"), "{body}");
        }

        #[tokio::test]
        async fn keys_are_fetched_from_the_jwks_url_and_cached() {
            let jwks = test_keys::both().jwks(0).to_string().into_bytes();
            let (mock, hits) = start_mock(vec![MockRoute { path: "/jwks.json", status: StatusCode::OK, headers: vec![], body: jwks }]).await;
            let ts = start(|_| {}).await;
            insert_client(&ts.state, "remote", "", "private_key_jwt");
            set_keys(&ts.state, "remote", "", &format!("{}/jwks.json", mock));

            for jti in ["1", "2"] {
                let assertion = signed(Algorithm::MlDsa65, &claims("remote", &ts.token_url(), jti));
                let (status, body) = ts.with_assertion(&assertion, &[]).await;
                assert_eq!(status, StatusCode::OK, "{body}");
            }
            assert_eq!(hits.load(Ordering::SeqCst), 1, "the second assertion uses the cached JWKS");
        }

        #[tokio::test]
        async fn an_unusable_jwks_url_is_reported() {
            let empty = br#"{"keys":[]}"#.to_vec();
            let (mock, _) = start_mock(vec![MockRoute { path: "/empty.json", status: StatusCode::OK, headers: vec![], body: empty }]).await;
            let ts = start(|_| {}).await;
            insert_client(&ts.state, "remote", "", "private_key_jwt");
            set_keys(&ts.state, "remote", "", &format!("{}/empty.json", mock));
            let assertion = signed(Algorithm::Rs256, &claims("remote", &ts.token_url(), "1"));
            let (status, body) = ts.with_assertion(&assertion, &[]).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(description(&body).contains("has no keys"), "{body}");
        }

        #[tokio::test]
        async fn dynamic_clients_register_keys_and_get_no_secret() {
            let ts = start(|_| {}).await;
            let response = ts
                .http
                .post(format!("{}/register", ts.base))
                .json(&json!({
                    "grant_types": ["client_credentials"],
                    "token_endpoint_auth_method": "private_key_jwt",
                    "jwks": test_keys::both().jwks(0)
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);
            let registered: Value = response.json().await.unwrap();
            assert!(registered.get("client_secret").is_none(), "{registered}");
            assert_eq!(registered["token_endpoint_auth_method"], "private_key_jwt");
            assert!(registered["jwks"]["keys"].is_array());

            let client_id = registered["client_id"].as_str().unwrap();
            let assertion = signed(Algorithm::MlDsa65, &claims(client_id, &ts.token_url(), "1"));
            let (status, body) = ts.with_assertion(&assertion, &[]).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }

        #[tokio::test]
        async fn metadata_document_clients_sign_with_the_documents_keys() {
            let (client_id, _) = serve_doc("/client.json", |doc| {
                doc["token_endpoint_auth_method"] = json!("private_key_jwt");
                doc["jwks"] = test_keys::both().jwks(0);
            })
            .await;
            let ts = start(|_| {}).await;
            let introspect_url = format!("{}/introspect", ts.base);

            let assertion = signed(Algorithm::Rs256, &claims(&client_id, &introspect_url, "1"));
            let form = [("token", "abc"), ("client_assertion_type", ASSERTION_TYPE), ("client_assertion", assertion.as_str())];
            let (status, _, body) = ts.introspect(&form, None).await;
            assert_eq!((status, body), (StatusCode::OK, json!({ "active": false })));

            let (status, _, body) = ts.introspect(&[("token", "abc"), ("client_id", &client_id)], None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(description(&body).contains("must carry a client_assertion"), "{body}");

            let shared = hs256(&claims(&client_id, &introspect_url, "2"), "anything");
            let form = [("token", "abc"), ("client_assertion_type", ASSERTION_TYPE), ("client_assertion", shared.as_str())];
            let (status, _, body) = ts.introspect(&form, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(description(&body).contains("needs a shared secret"), "{body}");
        }

        #[tokio::test]
        async fn metadata_advertises_the_assertion_methods_and_algorithms() {
            let ts = start(|_| {}).await;
            let url = format!("{}/.well-known/oauth-authorization-server", ts.base);
            let metadata: Value = ts.http.get(url).send().await.unwrap().json().await.unwrap();
            for field in ["token_endpoint_auth_methods_supported", "introspection_endpoint_auth_methods_supported"] {
                let methods = metadata[field].as_array().unwrap();
                assert!(methods.contains(&json!("private_key_jwt")) && methods.contains(&json!("client_secret_jwt")), "{field}");
            }
            for field in ["token_endpoint_auth_signing_alg_values_supported", "introspection_endpoint_auth_signing_alg_values_supported"] {
                let algs = metadata[field].as_array().unwrap();
                assert!(algs.contains(&json!("RS256")) && algs.contains(&json!("ML-DSA-65")) && algs.contains(&json!("HS256")), "{field}");
            }
        }

        #[test]
        fn assertions_are_redacted_by_name() {
            assert!(crate::redact::is_secret_name("client_assertion"));
            assert!(!crate::redact::is_secret_name("client_assertion_type"));
        }
    }
}
