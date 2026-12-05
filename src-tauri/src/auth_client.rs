// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! Client-side OAuth: client config CRUD and flow execution against any
//! server (local or external) — client_credentials, browser-based
//! authorization_code with PKCE and a fixed-port callback listener, and
//! refresh_token. Also calls a configured protected resource with an access token.

use base64::Engine;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Digest};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use axum::{
    extract::{Extension, Path, Query, State as AxumState},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get as axum_get,
    Router as AxumRouter,
};

use crate::client_registration::{
    self, AssertionAudience, AssertionSigner, ClientCredentials, CredentialStyle, RegistrationMode, TokenAuthMethod,
};
use crate::jws::ClientKey;
use crate::net::{self, Net, Redirects};
use crate::oauth_server::html_escape;
use crate::request_log::{self, BrowserEnding, CallbackProblem, FlowHandle};

pub const CALLBACK_PORT: u16 = 5757;

/// A launched browser that exits sooner than this most likely handed the URL to an
/// already-running instance of the same profile, so its exit says nothing about the page.
const BROWSER_HANDOFF_WINDOW: std::time::Duration = std::time::Duration::from_secs(3);
const LOGIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5 * 60);
const STATE_MISMATCH: &str = "State parameter mismatch";
/// How long a new login waits for a cancelled one to give up the callback port.
const CLEANUP_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

pub type BrowserOpener = Arc<dyn Fn(&str) -> Result<Option<LaunchedBrowser>, String> + Send + Sync>;

/// The surroundings of a browser login.
#[derive(Clone)]
pub struct LoginSettings {
    pub callback_port: u16,
    pub open_browser: BrowserOpener,
    pub timeout: std::time::Duration,
}

impl Default for LoginSettings {
    fn default() -> Self {
        Self { callback_port: CALLBACK_PORT, open_browser: default_browser(), timeout: LOGIN_TIMEOUT }
    }
}

#[cfg(not(test))]
fn default_browser() -> BrowserOpener {
    Arc::new(open_browser)
}

#[cfg(test)]
fn default_browser() -> BrowserOpener {
    Arc::new(|_| Err("Tests open no browser".to_string()))
}

#[derive(Clone, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ClientConfig {
    pub id: i64,
    pub name: String,
    pub issuer_url: String,
    pub authorization_url: String,
    pub token_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: String,
    pub grant_type: String,
    pub extra_params: String,
    pub disabled_params: String,
    pub disabled_token_params: String,
    pub scopes_supported: String,
    pub refresh_token: String,
    pub disabled_refresh_params: String,
    pub resource_url: String,
    pub registration_mode: RegistrationMode,
    pub token_auth_method: TokenAuthMethod,
    pub serve_client_metadata: bool,
    /// Empty when the config has no MCP endpoint.
    pub mcp_url: String,
    /// With both URLs set, whether tokens are requested for the MCP URL.
    pub token_for_mcp: bool,
    /// The `id_token_signed_response_alg` a DCR registration or CIMD document asks for; empty for none.
    pub signing_alg: String,
    /// Space-separated `id_token_signing_alg_values_supported` from discovery.
    pub signing_algs_supported: String,
    /// The RFC 7662 endpoint the Introspect button sends tokens to; empty for none.
    pub introspection_url: String,
    /// What client assertions name as their `aud`.
    pub assertion_audience: AssertionAudience,
    /// The algorithm of the key `private_key_jwt` signs with; empty when the config has no key.
    pub assertion_key_alg: String,
    /// The public half of that key as a JWK Set (compact JSON); empty when there is no key.
    pub assertion_jwks: String,
    /// Where the callback listener serves that JWK Set while it is up; empty when there is no key.
    pub assertion_jwks_url: String,
}

/// Field payload shared by the create and update client-config commands.
#[derive(Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ClientConfigInput {
    pub name: String,
    pub issuer_url: String,
    pub authorization_url: String,
    pub token_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: String,
    pub grant_type: String,
    pub extra_params: String,
    pub disabled_params: String,
    pub disabled_token_params: String,
    pub scopes_supported: String,
    pub disabled_refresh_params: String,
    pub resource_url: String,
    pub registration_mode: RegistrationMode,
    /// The method a DCR client registered with; it only matters in `dcr` mode.
    pub token_auth_method: TokenAuthMethod,
    /// In `cimd` mode, whether the callback listener serves this config's metadata document.
    pub serve_client_metadata: bool,
    /// Empty when the config has no MCP endpoint.
    pub mcp_url: String,
    /// With both URLs set, whether tokens are requested for the MCP URL.
    pub token_for_mcp: bool,
    /// The `id_token_signed_response_alg` a DCR registration or CIMD document asks for; empty for none.
    pub signing_alg: String,
    /// Space-separated `id_token_signing_alg_values_supported` from discovery.
    pub signing_algs_supported: String,
    /// The RFC 7662 endpoint the Introspect button sends tokens to; empty for none.
    pub introspection_url: String,
    /// What client assertions name as their `aud`.
    pub assertion_audience: AssertionAudience,
}

/// A client config resolved from the database with its JSON blobs parsed.
pub struct ResolvedClientConfig {
    pub id: i64,
    pub name: String,
    pub grant_type: String,
    pub authorization_url: String,
    pub token_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: String,
    pub extra_params: HashMap<String, String>,
    pub disabled_params: HashSet<String>,
    pub disabled_token_params: HashSet<String>,
    /// Empty when the config has no protected resource.
    pub resource_url: String,
    pub registration_mode: RegistrationMode,
    pub token_auth_method: TokenAuthMethod,
    pub serve_client_metadata: bool,
    /// Empty when the config has no MCP endpoint.
    pub mcp_url: String,
    /// With both URLs set, whether tokens are requested for the MCP URL.
    pub token_for_mcp: bool,
    /// Asked for in the generated client metadata document; empty for none
    pub signing_alg: String,
    /// Empty when the config has no introspection endpoint.
    pub introspection_url: String,
    pub issuer_url: String,
    /// The PKCS#8 PEM `private_key_jwt` signs with; empty for none.
    pub assertion_key: String,
    pub assertion_audience: AssertionAudience,
}

impl ResolvedClientConfig {
    /// The URL tokens are requested for. A token has one audience, so a config with both URLs
    /// picks one; empty when it has neither.
    pub fn token_resource(&self) -> &str {
        if !self.mcp_url.is_empty() && (self.token_for_mcp || self.resource_url.is_empty()) {
            &self.mcp_url
        } else {
            &self.resource_url
        }
    }

    pub fn credential_style(&self) -> CredentialStyle {
        client_registration::credential_style(self.registration_mode, self.token_auth_method)
    }

    /// The config's key for `private_key_jwt`, when it has one.
    pub fn client_key(&self) -> Result<Option<ClientKey>, String> {
        if self.assertion_key.is_empty() {
            return Ok(None);
        }
        ClientKey::from_pem(&self.assertion_key).map(Some).map_err(|e| format!("The configuration's private key cannot be used: {}", e))
    }

    /// The credentials of a request to `endpoint_url`. Assertion styles sign a new assertion
    /// for each request.
    pub fn credentials(&self, endpoint_url: &str, disabled: &HashSet<String>) -> Result<ClientCredentials, String> {
        let style = self.credential_style();
        let mut credentials = client_registration::client_credentials(style, &self.client_id, &self.client_secret, disabled);
        let key = match style {
            CredentialStyle::KeyJwt => Some(self.client_key()?.ok_or_else(|| {
                "private_key_jwt signs with this configuration's private key, but it has none: generate or import one on its card".to_string()
            })?),
            CredentialStyle::SecretJwt => None,
            CredentialStyle::Public | CredentialStyle::Post | CredentialStyle::Basic => return Ok(credentials),
        };
        let signer = match &key {
            Some(key) => AssertionSigner::Key(key),
            None => AssertionSigner::Secret(&self.client_secret),
        };
        let audience = match self.assertion_audience {
            AssertionAudience::Endpoint => endpoint_url.trim(),
            AssertionAudience::Issuer => match self.issuer_url.trim() {
                "" => return Err("The client assertion's audience is the issuer, but this configuration has no issuer URL".to_string()),
                issuer => issuer,
            },
        };
        let assertion = client_registration::client_assertion(signer, &self.client_id, audience, chrono::Utc::now().timestamp())?;
        client_registration::add_assertion(&mut credentials, assertion, disabled);
        Ok(credentials)
    }
}

/// The key a stored PEM holds, as the UI shows it: its algorithm and public JWK Set.
fn key_summary(pem: &str) -> (String, String) {
    match ClientKey::from_pem(pem) {
        Ok(key) => (key.algorithm().name().to_string(), key.jwks().to_string()),
        Err(_) if pem.is_empty() => (String::new(), String::new()),
        Err(_) => ("unreadable".to_string(), String::new()),
    }
}

/// Saves a key for `private_key_jwt`; an empty PEM removes it.
pub fn set_assertion_key(conn: &Connection, id: i64, pem: &str) -> Result<(), String> {
    log::info!("set_assertion_key: id={}, removed={}", id, pem.is_empty());
    let changed = conn
        .execute("UPDATE oauth_client_configs SET assertion_key = ?1 WHERE id = ?2", rusqlite::params![pem, id])
        .map_err(|e| e.to_string())?;
    if changed == 0 {
        return Err(format!("There is no client configuration with id {}", id));
    }
    Ok(())
}

/// What the callback listener serves for one config: its metadata document and its public key.
#[derive(Clone)]
struct LocalDocument {
    config_id: i64,
    /// Only for a CIMD config that serves its document here
    document: Option<String>,
    /// Only for a `private_key_jwt` config with a key
    jwks: Option<String>,
}

/// A token endpoint request: form body plus an optional Basic authorization header.
pub struct TokenRequest {
    pub params: Vec<(String, String)>,
    pub basic: Option<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct AuthResponse {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Who started a login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartedBy {
    User,
    Tool,
}

struct PendingLogin {
    /// Tells logins of the same config apart.
    serial: u64,
    config_id: i64,
    config_name: String,
    started_by: StartedBy,
    /// Taken by the first cancellation; the login keeps its place until it has cleaned up.
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
}

#[derive(Default)]
struct PendingState {
    serial: u64,
    current: Option<PendingLogin>,
}

/// The browser login that is running. There is one at a time, because there is one callback port.
#[derive(Clone, Default)]
pub struct PendingLogins {
    state: Arc<Mutex<PendingState>>,
    ended: Arc<tokio::sync::Notify>,
}

/// A login's place, given up on drop however the login ends.
pub struct PendingGuard {
    logins: PendingLogins,
    serial: u64,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        let mut state = self.logins.lock();
        if state.current.as_ref().is_some_and(|login| login.serial == self.serial) {
            state.current = None;
        }
        drop(state);
        self.logins.ended.notify_waiters();
    }
}

impl PendingLogins {
    fn lock(&self) -> std::sync::MutexGuard<'_, PendingState> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Why a login of this config cannot start now.
    pub fn conflict(&self, config_id: i64) -> Option<String> {
        let state = self.lock();
        let login = state.current.as_ref().filter(|login| login.cancel.is_some())?;
        Some(if login.config_id == config_id {
            "An authorization is already in progress for this configuration. Cancel it first.".to_string()
        } else {
            let by = match login.started_by {
                StartedBy::User => "",
                StartedBy::Tool => " an AI tool started",
            };
            format!("Only one browser login can run at a time. A login{by} for \"{}\" is in progress. Finish or cancel it first.", login.config_name)
        })
    }

    /// Takes the place, waiting a moment for a cancelled login to clean up.
    pub async fn begin(
        &self,
        config_id: i64,
        config_name: &str,
        started_by: StartedBy,
    ) -> Result<(PendingGuard, tokio::sync::oneshot::Receiver<()>), String> {
        let deadline = tokio::time::Instant::now() + CLEANUP_WAIT;
        loop {
            let ended = self.ended.notified();
            if let Some(conflict) = self.conflict(config_id) {
                return Err(conflict);
            }
            if let Some(taken) = self.take(config_id, config_name, started_by) {
                return Ok(taken);
            }
            if tokio::time::timeout_at(deadline, ended).await.is_err() {
                return Err("The previous login has not finished cancelling. Try again.".to_string());
            }
        }
    }

    fn take(&self, config_id: i64, config_name: &str, started_by: StartedBy) -> Option<(PendingGuard, tokio::sync::oneshot::Receiver<()>)> {
        let mut state = self.lock();
        if state.current.is_some() {
            return None;
        }
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        state.serial += 1;
        let serial = state.serial;
        state.current =
            Some(PendingLogin { serial, config_id, config_name: config_name.to_string(), started_by, cancel: Some(cancel) });
        Some((PendingGuard { logins: self.clone(), serial }, cancelled))
    }

    /// Cancels the running login if it is one of this config, whoever started it.
    pub fn cancel(&self, config_id: i64) {
        log::info!("cancel_authorization: id={}", config_id);
        let mut state = self.lock();
        let login = state.current.as_mut().filter(|login| login.config_id == config_id);
        if let Some(cancel) = login.and_then(|login| login.cancel.take()) {
            let _ = cancel.send(());
            log::info!("authorization cancelled for id={}", config_id);
        }
    }
}

/// Why a login ended without a token response.
#[derive(Debug, PartialEq)]
pub enum LoginError {
    Cancelled,
    TimedOut(String),
    Failed(String),
}

impl LoginError {
    pub fn message(&self) -> &str {
        match self {
            LoginError::Cancelled => "Authorization cancelled",
            LoginError::TimedOut(error) | LoginError::Failed(error) => error,
        }
    }

    pub fn into_message(self) -> String {
        match self {
            LoginError::Cancelled => "Authorization cancelled".to_string(),
            LoginError::TimedOut(message) | LoginError::Failed(message) => message,
        }
    }
}

impl From<String> for LoginError {
    fn from(message: String) -> Self {
        LoginError::Failed(message)
    }
}

/// How far a browser login has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginPhase {
    WaitingForUser,
    Exchanging,
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

type CodeResultSender = tokio::sync::oneshot::Sender<Result<String, String>>;

#[derive(Clone)]
struct CallbackState {
    tx: Arc<Mutex<Option<CodeResultSender>>>,
    /// None when the `state` parameter was disabled for this request, in which
    /// case the callback must not require it to be echoed back.
    expected_state: Option<String>,
    auth_url: String,
    /// Present only while a CIMD config with "serve locally" runs its flow.
    client_document: Option<LocalDocument>,
}

pub fn get_all(conn: &Connection) -> Result<Vec<ClientConfig>, String> {
    log::info!("get_client_configs called");
    let mut stmt = conn
        .prepare("SELECT id, name, issuer_url, authorization_url, token_url, client_id, client_secret, scopes, grant_type, extra_params, disabled_params, disabled_token_params, scopes_supported, refresh_token, disabled_refresh_params, resource_url, registration_mode, token_auth_method, serve_client_metadata, mcp_url, token_for_mcp, signing_alg, signing_algs_supported, introspection_url, assertion_audience, assertion_key FROM oauth_client_configs")
        .map_err(|e| {
            log::error!("failed to prepare query: {}", e);
            e.to_string()
        })?;
    let configs = stmt
        .query_map([], |row| {
            Ok(ClientConfig {
                id: row.get(0)?,
                name: row.get(1)?,
                issuer_url: row.get(2)?,
                authorization_url: row.get(3)?,
                token_url: row.get(4)?,
                client_id: row.get(5)?,
                client_secret: row.get(6)?,
                scopes: row.get(7)?,
                grant_type: row.get(8)?,
                extra_params: row.get(9)?,
                disabled_params: row.get(10)?,
                disabled_token_params: row.get(11)?,
                scopes_supported: row.get(12)?,
                refresh_token: row.get(13)?,
                disabled_refresh_params: row.get(14)?,
                resource_url: row.get(15)?,
                registration_mode: RegistrationMode::from_db(&row.get::<_, String>(16)?),
                token_auth_method: TokenAuthMethod::from_db(&row.get::<_, String>(17)?),
                serve_client_metadata: row.get(18)?,
                mcp_url: row.get(19)?,
                token_for_mcp: row.get(20)?,
                signing_alg: row.get(21)?,
                signing_algs_supported: row.get(22)?,
                introspection_url: row.get(23)?,
                assertion_audience: AssertionAudience::from_db(&row.get::<_, String>(24)?),
                assertion_key_alg: String::new(),
                assertion_jwks: row.get(25)?,
                assertion_jwks_url: String::new(),
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let configs = configs
        .into_iter()
        .map(|mut config| {
            // The private key stays in the backend; the UI gets what it can show and copy.
            let (alg, jwks) = key_summary(&config.assertion_jwks);
            if !jwks.is_empty() {
                config.assertion_jwks_url = client_registration::local_jwks_url(config.id);
            }
            config.assertion_key_alg = alg;
            config.assertion_jwks = jwks;
            config
        })
        .collect::<Vec<_>>();
    log::info!("get_client_configs returning {} configs", configs.len());
    Ok(configs)
}

/// The client ID of a config whose metadata document this app serves: the server fetches the
/// document from the client ID, so no other value can work.
fn local_client_id(id: i64, config: &ClientConfigInput) -> Option<String> {
    (config.registration_mode == RegistrationMode::Cimd && config.serve_client_metadata)
        .then(|| client_registration::local_document_url(id))
}

fn validated_name(config: &ClientConfigInput) -> Result<&str, String> {
    let name = config.name.trim();
    if name.is_empty() {
        return Err("Client configuration name is required".to_string());
    }
    Ok(name)
}

/// Returns the new config's id.
pub fn create(conn: &Connection, config: &ClientConfigInput) -> Result<i64, String> {
    let name = validated_name(config)?;
    log::info!("create_client_config: name={}", name);
    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO oauth_client_configs (name, issuer_url, authorization_url, token_url, client_id, client_secret, scopes, grant_type, extra_params, disabled_params, disabled_token_params, scopes_supported, disabled_refresh_params, resource_url, registration_mode, token_auth_method, serve_client_metadata, mcp_url, token_for_mcp, signing_alg, signing_algs_supported, introspection_url, assertion_audience) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)",
        rusqlite::params![name, config.issuer_url, config.authorization_url, config.token_url, config.client_id, config.client_secret, config.scopes, config.grant_type, config.extra_params, config.disabled_params, config.disabled_token_params, config.scopes_supported, config.disabled_refresh_params, config.resource_url, config.registration_mode.as_str(), config.token_auth_method.as_str(), config.serve_client_metadata, config.mcp_url, config.token_for_mcp, config.signing_alg.trim(), config.signing_algs_supported, config.introspection_url.trim(), config.assertion_audience.as_str()],
    )
    .map_err(|e| {
        log::error!("failed to insert client config: {}", e);
        e.to_string()
    })?;
    let id = tx.last_insert_rowid();
    // The local document URL contains the row id, so it can only be written after the insert.
    if let Some(client_id) = local_client_id(id, config) {
        tx.execute(
            "UPDATE oauth_client_configs SET client_id = ?1 WHERE id = ?2",
            rusqlite::params![client_id, id],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    log::info!("client config inserted successfully");
    Ok(id)
}

pub fn update(conn: &Connection, id: i64, config: &ClientConfigInput) -> Result<(), String> {
    let name = validated_name(config)?;
    log::info!("update_client_config: id={}", id);
    let local_id = local_client_id(id, config);
    let client_id = local_id.as_deref().unwrap_or(&config.client_id);
    conn.execute(
        "UPDATE oauth_client_configs SET name = ?1, issuer_url = ?2, authorization_url = ?3, token_url = ?4, client_id = ?5, client_secret = ?6, scopes = ?7, grant_type = ?8, extra_params = ?9, disabled_params = ?10, disabled_token_params = ?11, scopes_supported = ?12, disabled_refresh_params = ?13, resource_url = ?14, registration_mode = ?15, token_auth_method = ?16, serve_client_metadata = ?17, mcp_url = ?18, token_for_mcp = ?19, signing_alg = ?20, signing_algs_supported = ?21, introspection_url = ?22, assertion_audience = ?23 WHERE id = ?24",
        rusqlite::params![name, config.issuer_url, config.authorization_url, config.token_url, client_id, config.client_secret, config.scopes, config.grant_type, config.extra_params, config.disabled_params, config.disabled_token_params, config.scopes_supported, config.disabled_refresh_params, config.resource_url, config.registration_mode.as_str(), config.token_auth_method.as_str(), config.serve_client_metadata, config.mcp_url, config.token_for_mcp, config.signing_alg.trim(), config.signing_algs_supported, config.introspection_url.trim(), config.assertion_audience.as_str(), id],
    )
    .map_err(|e| {
        log::error!("failed to update client config: {}", e);
        e.to_string()
    })?;
    log::info!("client config updated successfully");
    Ok(())
}

pub fn delete(conn: &Connection, id: i64) -> Result<(), String> {
    log::info!("delete_client_config: id={}", id);
    conn.execute(
        "DELETE FROM oauth_client_configs WHERE id = ?1",
        rusqlite::params![id],
    )
    .map_err(|e| {
        log::error!("failed to delete client config: {}", e);
        e.to_string()
    })?;
    log::info!("client config deleted successfully");
    Ok(())
}

pub fn exists(conn: &Connection, id: i64) -> Result<bool, String> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM oauth_client_configs WHERE id = ?1)",
        rusqlite::params![id],
        |row| row.get(0),
    )
    .map_err(|e| e.to_string())
}

pub fn callback_url() -> String {
    callback_url_on(CALLBACK_PORT)
}

fn callback_url_on(port: u16) -> String {
    format!("http://localhost:{}/callback", port)
}

fn parse_disabled_set(json: &str) -> HashSet<String> {
    let map: HashMap<String, bool> = serde_json::from_str(json).unwrap_or_default();
    map.into_iter().filter(|(_, v)| *v).map(|(k, _)| k).collect()
}

pub fn issuer_url(conn: &Connection, id: i64) -> Result<String, String> {
    conn.query_row("SELECT issuer_url FROM oauth_client_configs WHERE id = ?1", rusqlite::params![id], |row| row.get(0))
        .map_err(|e| e.to_string())
}

pub fn lookup_config(conn: &Connection, id: i64) -> Result<ResolvedClientConfig, String> {
    let (name, grant_type, authorization_url, token_url, client_id, client_secret, scopes, extra_params_str, disabled_params_str, disabled_token_params_str, resource_url, registration_mode, token_auth_method, serve_client_metadata, mcp_url, token_for_mcp, signing_alg, introspection_url, issuer_url, assertion_key, assertion_audience) = conn
        .query_row(
            "SELECT name, grant_type, authorization_url, token_url, client_id, client_secret, scopes, extra_params, disabled_params, disabled_token_params, resource_url, registration_mode, token_auth_method, serve_client_metadata, mcp_url, token_for_mcp, signing_alg, introspection_url, issuer_url, assertion_key, assertion_audience FROM oauth_client_configs WHERE id = ?1",
            rusqlite::params![id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, String>(10)?,
                    row.get::<_, String>(11)?,
                    row.get::<_, String>(12)?,
                    row.get::<_, bool>(13)?,
                    row.get::<_, String>(14)?,
                    row.get::<_, bool>(15)?,
                    row.get::<_, String>(16)?,
                    row.get::<_, String>(17)?,
                    row.get::<_, String>(18)?,
                    row.get::<_, String>(19)?,
                    row.get::<_, String>(20)?,
                ))
            },
        )
        .map_err(|e| e.to_string())?;

    let extra_params: HashMap<String, String> = if extra_params_str.is_empty() {
        HashMap::new()
    } else {
        serde_json::from_str(&extra_params_str).unwrap_or_default()
    };

    Ok(ResolvedClientConfig {
        id,
        name,
        grant_type,
        authorization_url,
        token_url,
        client_id,
        client_secret,
        scopes,
        extra_params,
        disabled_params: parse_disabled_set(&disabled_params_str),
        disabled_token_params: parse_disabled_set(&disabled_token_params_str),
        resource_url,
        registration_mode: RegistrationMode::from_db(&registration_mode),
        token_auth_method: TokenAuthMethod::from_db(&token_auth_method),
        serve_client_metadata,
        mcp_url,
        token_for_mcp,
        signing_alg,
        introspection_url,
        issuer_url,
        assertion_key,
        assertion_audience: AssertionAudience::from_db(&assertion_audience),
    })
}

/// The RFC 8707 `resource` value sent by default. None when the config has no target URL,
/// the user unchecked `resource`, or a `resource` extra param is sent in its place.
fn default_resource_param(
    resource_url: &str,
    extra_params: &HashMap<String, String>,
    disabled: &HashSet<String>,
) -> Option<String> {
    let enabled = !resource_url.is_empty() && !disabled.contains("resource") && !extra_params.contains_key("resource");
    enabled.then(|| resource_url.to_string())
}

/// The `resource` value for a refresh request. Refresh requests send no extra params, so
/// an explicit `resource` extra param supplies the value here instead of the config's URL.
pub fn refresh_resource_param(config: &ResolvedClientConfig, disabled: &HashSet<String>) -> Option<String> {
    let resource = config.token_resource();
    if resource.is_empty() || disabled.contains("resource") {
        return None;
    }
    Some(config.extra_params.get("resource").cloned().unwrap_or_else(|| resource.to_string()))
}

pub async fn authorize_client_credentials(net: &Net, config: ResolvedClientConfig) -> Result<AuthResponse, String> {
    let disabled = &config.disabled_params;
    let credentials = config.credentials(&config.token_url, disabled)?;
    let mut params = vec![
        ("grant_type".to_string(), "client_credentials".to_string()),
    ];
    params.extend(credentials.body);

    if !config.scopes.is_empty() && !disabled.contains("scope") {
        params.push(("scope".to_string(), config.scopes.clone()));
    }

    if let Some(resource) = default_resource_param(config.token_resource(), &config.extra_params, disabled) {
        params.push(("resource".to_string(), resource));
    }

    for (k, v) in &config.extra_params {
        if !disabled.contains(k) {
            params.push((k.clone(), v.clone()));
        }
    }

    post_with_local_document(net, &config, &TokenRequest { params, basic: credentials.basic }).await
}

/// Posts a form to the token endpoint and reports whatever comes back, errors and redirects
/// included: following one would hand the credentials to whatever address it names.
pub async fn post_token_request(net: &Net, token_url: &str, request: &TokenRequest) -> Result<AuthResponse, String> {
    let client = net.client(token_url, Redirects::None, net.timeout).await?;
    let build = |client: &reqwest::Client| {
        let builder = client.post(token_url).form(&request.params);
        match &request.basic {
            Some((id, secret)) => builder.basic_auth(id, Some(secret)),
            None => builder,
        }
    };
    let response = client.send(build).await.map_err(|e| request_error_detail(&e))?;
    build_auth_response(response).await
}

/// reqwest's message stops at "error sending request"; the cause is at the end of its source chain.
pub fn request_error_detail(error: &reqwest::Error) -> String {
    let mut cause: &dyn std::error::Error = error;
    while let Some(source) = cause.source() {
        cause = source;
    }
    if std::ptr::addr_eq(cause, error as &dyn std::error::Error) {
        error.to_string()
    } else {
        format!("{}: {}", error, cause)
    }
}

/// A local host and port a request is about to go to.
pub struct LoopbackTarget {
    host: String,
    pub port: u16,
}

/// The target of `url` when it is on this machine. Remote targets are left to the request
/// itself, since a browser or proxy may reach hosts this process cannot.
pub fn loopback_target(url: &str) -> Option<LoopbackTarget> {
    let parsed = reqwest::Url::parse(url.trim()).ok()?;
    let host = match parsed.host_str()? {
        "localhost" => "localhost",
        "127.0.0.1" => "127.0.0.1",
        "[::1]" => "::1",
        _ => return None,
    };
    Some(LoopbackTarget { host: host.to_string(), port: parsed.port_or_known_default()? })
}

/// True only when the connection is actively refused; a slow target gets the benefit of the doubt.
pub async fn connection_refused(target: &LoopbackTarget) -> bool {
    let connect = tokio::net::TcpStream::connect((target.host.as_str(), target.port));
    matches!(tokio::time::timeout(std::time::Duration::from_secs(2), connect).await, Ok(Err(_)))
}

pub fn unreachable_message(url: &str, port: u16, server_name: Option<&str>) -> String {
    match server_name {
        Some(name) => format!("Nothing is answering at {}. Server \"{}\" on port {} is stopped: start it and try again.", url.trim(), name, port),
        None => format!("Nothing is answering at {}. Check that a server is running on port {}.", url.trim(), port),
    }
}

/// The token request that exchanges an authorization code; the config's Token Parameters apply.
pub fn code_exchange_request(
    config: &ResolvedClientConfig,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<TokenRequest, String> {
    let disabled = &config.disabled_token_params;
    let ClientCredentials { body, basic } = config.credentials(&config.token_url, disabled)?;
    let mut params = vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), code.to_string()),
    ];
    if !disabled.contains("redirect_uri") {
        params.push(("redirect_uri".to_string(), redirect_uri.to_string()));
    }
    params.extend(body);
    if !disabled.contains("code_verifier") {
        params.push(("code_verifier".to_string(), code_verifier.to_string()));
    }
    if let Some(resource) = default_resource_param(config.token_resource(), &config.extra_params, disabled) {
        params.push(("resource".to_string(), resource));
    }
    for (k, v) in &config.extra_params {
        if !disabled.contains(k) {
            params.push((k.clone(), v.clone()));
        }
    }
    Ok(TokenRequest { params, basic })
}

fn generate_pkce() -> (String, String) {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let verifier_bytes: Vec<u8> = (0..32).map(|_| rng.gen::<u8>()).collect();
    let code_verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&verifier_bytes);

    let mut hasher = Sha256::new();
    hasher.update(code_verifier.as_bytes());
    let digest = hasher.finalize();
    let code_challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);

    (code_verifier, code_challenge)
}

/// Browsers run `javascript:` and similar URLs instead of opening them, so only web addresses
/// may be used for a login.
fn check_web_scheme(raw: &str) -> Result<(), String> {
    match reqwest::Url::parse(raw) {
        Ok(url) if matches!(url.scheme(), "http" | "https") => Ok(()),
        _ => Err("The authorization URL must be an absolute http or https URL".to_string()),
    }
}

/// Whether an authorization URL an AI tool brought up can be opened: absolute http(s), with a
/// host and no credentials, and only characters that URLs are made of.
pub fn check_authorization_url(raw: &str) -> Result<(), String> {
    let refuse = |why: &str| Err(format!("The authorization URL cannot be opened: {why}"));
    if !raw.chars().all(|c| c.is_ascii_alphanumeric() || "-._~:/?#[]@!$&()*+,;=%".contains(c)) {
        return refuse("it contains characters that are not valid in a URL");
    }
    let lower = raw.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return refuse("it is not an absolute http or https URL");
    }
    match reqwest::Url::parse(raw) {
        Ok(url) if !url.username().is_empty() || url.password().is_some() => refuse("it contains a user name or password"),
        Ok(url) if url.host_str().is_some_and(|host| !host.is_empty()) => Ok(()),
        _ => refuse("it has no valid host"),
    }
}

/// What a browser login needs besides its config.
pub struct Login<'a> {
    pub net: &'a Net,
    pub settings: &'a LoginSettings,
    pub started_by: StartedBy,
    pub cancelled: tokio::sync::oneshot::Receiver<()>,
    pub on_phase: &'a (dyn Fn(LoginPhase) + Send + Sync),
}

/// Aborts the task when dropped, so that nothing it holds outlives its owner.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Shuts down the callback listener and waits until the port is free.
async fn stop_listener(shutdown: tokio::sync::oneshot::Sender<()>, mut server: AbortOnDrop) {
    let _ = shutdown.send(());
    // A connection the browser keeps open must not hold up the result.
    if tokio::time::timeout(std::time::Duration::from_secs(2), &mut server.0).await.is_err() {
        server.0.abort();
        let _ = (&mut server.0).await;
    }
}

/// The flow's one-time secrets (code verifier and authorization code) are added to `secrets`, so
/// the caller can hide them in whatever it keeps of the outcome.
pub async fn authorize_code_flow(
    config: ResolvedClientConfig,
    login: Login<'_>,
    secrets: &mut Vec<String>,
) -> Result<AuthResponse, LoginError> {
    let Login { net, settings, started_by, mut cancelled, on_phase } = login;
    let disabled = &config.disabled_params;
    let state_param = uuid::Uuid::new_v4().to_string();

    let (code_verifier, code_challenge) = generate_pkce();
    secrets.push(code_verifier.clone());
    log::info!("PKCE: generated code_verifier and code_challenge (S256)");

    let port = settings.callback_port;
    let redirect_uri = callback_url_on(port);
    let send_state = !disabled.contains("state");

    let auth_url = {
        let mut query = form_urlencoded::Serializer::new(String::new());
        if !disabled.contains("response_type") {
            query.append_pair("response_type", "code");
        }
        if !disabled.contains("client_id") {
            query.append_pair("client_id", &config.client_id);
        }
        if !disabled.contains("redirect_uri") {
            query.append_pair("redirect_uri", &redirect_uri);
        }
        if send_state {
            query.append_pair("state", &state_param);
        }
        if !config.scopes.is_empty() && !disabled.contains("scope") {
            query.append_pair("scope", &config.scopes);
        }
        if !disabled.contains("code_challenge") {
            query.append_pair("code_challenge", &code_challenge);
        }
        if !disabled.contains("code_challenge_method") {
            query.append_pair("code_challenge_method", "S256");
        }
        if let Some(resource) = default_resource_param(config.token_resource(), &config.extra_params, disabled) {
            query.append_pair("resource", &resource);
        }
        for (k, v) in &config.extra_params {
            if !disabled.contains(k) {
                query.append_pair(k, v);
            }
        }
        format!("{}?{}", config.authorization_url, query.finish())
    };
    if started_by == StartedBy::Tool {
        check_authorization_url(&auth_url)?;
    } else {
        check_web_scheme(&auth_url)?;
    }

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| format!("Failed to bind callback server on port {}: {}", port, e))?;
    log::info!("Auth code callback server on port {}", port);

    let (tx, rx) = tokio::sync::oneshot::channel();
    let callback_state = CallbackState {
        tx: Arc::new(Mutex::new(Some(tx))),
        expected_state: if send_state { Some(state_param) } else { None },
        auth_url: auth_url.clone(),
        client_document: local_client_document(&config),
    };
    let router = request_log::record_listener(callback_router(callback_state), net.flow().cloned());

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = AbortOnDrop(tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .ok();
    }));

    let trampoline_url = format!("http://localhost:{}/start", port);
    let waiting = net.flow().map(|flow| flow.browser_opened(&auth_url));
    let end_wait = |ending: BrowserEnding, error: Option<&str>| {
        if let Some(waiting) = waiting {
            waiting.end(ending, error);
        }
    };
    let browser = match (settings.open_browser)(&trampoline_url) {
        Ok(browser) => browser,
        Err(error) => {
            end_wait(BrowserEnding::Failed, Some(&error));
            return Err(error.into());
        }
    };
    log::info!("Opened browser for authorization");
    on_phase(LoginPhase::WaitingForUser);

    let (ending, code) = tokio::select! {
        // A callback that arrives together with the browser closing wins.
        biased;
        _ = &mut cancelled => (BrowserEnding::Cancelled, Err(LoginError::Cancelled)),
        result = rx => match result {
            Ok(Ok(code)) => (BrowserEnding::Callback, Ok(code)),
            Ok(Err(e)) => {
                let ending = if e == STATE_MISMATCH { BrowserEnding::StateMismatch } else { BrowserEnding::Callback };
                (ending, Err(LoginError::Failed(format!("Authorization failed: {}", e))))
            }
            Err(_) => (BrowserEnding::Failed, Err(LoginError::Failed("Callback channel closed unexpectedly".to_string()))),
        },
        _ = browser_closed(browser, BROWSER_HANDOFF_WINDOW) => {
            (BrowserEnding::BrowserClosed, Err(LoginError::Failed("Browser closed before authorization completed".to_string())))
        }
        _ = tokio::time::sleep(settings.timeout) => {
            let error = format!("Authorization timed out ({} minutes)", settings.timeout.as_secs() / 60);
            (BrowserEnding::TimedOut, Err(LoginError::TimedOut(error)))
        }
    };
    end_wait(ending, code.as_ref().err().map(LoginError::message));
    let result = match code {
        Ok(code) => {
            log::info!("Received auth code, exchanging for tokens");
            secrets.push(code.clone());
            on_phase(LoginPhase::Exchanging);
            // The listener stays up through the exchange: the authorization server may re-fetch
            // the client metadata document while it handles the token request.
            match code_exchange_request(&config, &code, &redirect_uri, &code_verifier) {
                Ok(request) => tokio::select! {
                    biased;
                    _ = &mut cancelled => Err(LoginError::Cancelled),
                    response = post_token_request(net, &config.token_url, &request) => response.map_err(LoginError::Failed),
                },
                Err(error) => Err(LoginError::Failed(error)),
            }
        }
        Err(error) => Err(error),
    };
    stop_listener(shutdown_tx, server).await;
    result
}

/// The public keys a config's metadata document or registration declares: Some for a
/// `private_key_jwt` config, which must then have a key.
pub fn document_jwks(config: &ResolvedClientConfig) -> Result<Option<serde_json::Value>, String> {
    if config.credential_style() != CredentialStyle::KeyJwt {
        return Ok(None);
    }
    match config.client_key()? {
        Some(key) => Ok(Some(key.jwks())),
        None => Err("private_key_jwt needs this configuration's key: generate or import one on its card".to_string()),
    }
}

/// What to serve for a config: the document of a CIMD config that opted in to serving it
/// locally, and the public key of a `private_key_jwt` config. None when there is neither.
fn local_client_document(config: &ResolvedClientConfig) -> Option<LocalDocument> {
    let jwks = document_jwks(config).ok().flatten();
    let document = (config.registration_mode == RegistrationMode::Cimd && config.serve_client_metadata).then(|| {
        let doc = client_registration::client_metadata_document(&config.client_id, &config.name, &callback_url(), &config.scopes, &config.signing_alg);
        match &jwks {
            Some(jwks) => client_registration::with_private_key_jwt(doc, jwks),
            None => doc,
        }
        .to_string()
    });
    if document.is_none() && jwks.is_none() {
        return None;
    }
    Some(LocalDocument { config_id: config.id, document, jwks: jwks.map(|jwks| jwks.to_string()) })
}

fn callback_router(state: CallbackState) -> AxumRouter {
    let document = state.client_document.clone();
    AxumRouter::new()
        .route("/start", axum_get(trampoline_handler))
        .route("/callback", axum_get(callback_handler))
        .with_state(state)
        .merge(document_router(document))
}

fn document_router(document: Option<LocalDocument>) -> AxumRouter {
    AxumRouter::new()
        .route("/client-metadata/:id", axum_get(client_metadata_handler))
        .route("/client-jwks/:id", axum_get(client_jwks_handler))
        .with_state(document)
}

fn json_no_store(body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            // Both follow the config, so a server must not reuse a stale copy.
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

async fn client_metadata_handler(
    AxumState(document): AxumState<Option<LocalDocument>>,
    Path(id): Path<i64>,
) -> Response {
    match document.filter(|doc| doc.config_id == id).and_then(|doc| doc.document) {
        Some(body) => json_no_store(body),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn client_jwks_handler(AxumState(document): AxumState<Option<LocalDocument>>, Path(id): Path<i64>) -> Response {
    match document.filter(|doc| doc.config_id == id).and_then(|doc| doc.jwks) {
        Some(body) => json_no_store(body),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The authorization URL can come from a remote server's metadata, so it only ever appears as
/// an escaped attribute, and the policy blocks any script but the page's own.
async fn trampoline_handler(AxumState(state): AxumState<CallbackState>) -> Response {
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let policy = format!("default-src 'none'; script-src 'nonce-{nonce}'; base-uri 'none'; frame-ancestors 'none'");
    let page = start_page(&state.auth_url, &nonce);
    ([(header::CONTENT_SECURITY_POLICY, policy)], Html(page)).into_response()
}

fn start_page(auth_url: &str, nonce: &str) -> String {
    let auth_url = html_escape(auth_url);
    format!(
        r#"<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Starting OAuth flow...</title></head>
<body>
<p>Opening authorization flow...</p>
<p><a id="continue" href="{auth_url}">Continue</a></p>
<script nonce="{nonce}">
setTimeout(() => {{
    window.location.href = document.getElementById('continue').href;
}}, 400);
</script>
</body>
</html>"#
    )
}

async fn callback_handler(
    AxumState(state): AxumState<CallbackState>,
    Query(params): Query<CallbackQuery>,
) -> Response {
    let result = if let Some(error) = params.error {
        let desc = params.error_description.unwrap_or_default();
        Err(format!("{}: {}", error, desc))
    } else if let Some(code) = params.code {
        match &state.expected_state {
            Some(expected) if params.state.as_deref() != Some(expected.as_str()) => {
                Err(STATE_MISMATCH.to_string())
            }
            _ => Ok(code),
        }
    } else {
        Err("No code or error in callback".to_string())
    };

    let problem = result.as_ref().err().cloned();
    if let Ok(mut guard) = state.tx.lock() {
        if let Some(tx) = guard.take() {
            let _ = tx.send(result);
        }
    }

    match problem {
        None => Html("<html><body style=\"font-family:sans-serif;text-align:center;padding:60px\"><h1>Authorization Successful</h1><p>You can close this tab and return to the diagnostic tool.</p></body></html>".to_string()).into_response(),
        Some(problem) => (Extension(CallbackProblem(problem)), Html("<html><body style=\"font-family:sans-serif;text-align:center;padding:60px\"><h1>Authorization Failed</h1><p>Check the diagnostic tool for details.</p></body></html>".to_string())).into_response(),
    }
}

pub(crate) async fn build_auth_response(response: net::Response) -> Result<AuthResponse, String> {
    let status_code = response.status().as_u16();
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("<binary>").to_string()))
        .collect();
    let body = net::read_text(response).await?;

    log::info!("authorize_client response: status={}", status_code);
    Ok(AuthResponse {
        status_code,
        headers,
        body,
    })
}

pub fn save_refresh_token(conn: &Connection, id: i64, refresh_token: &str) -> Result<(), String> {
    conn.execute(
        "UPDATE oauth_client_configs SET refresh_token = ?1 WHERE id = ?2",
        rusqlite::params![refresh_token, id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn lookup_refresh_token(conn: &Connection, id: i64) -> Result<String, String> {
    conn.query_row(
        "SELECT refresh_token FROM oauth_client_configs WHERE id = ?1",
        rusqlite::params![id],
        |row| row.get(0),
    )
    .map_err(|e| e.to_string())
}

pub fn lookup_disabled_refresh_params(conn: &Connection, id: i64) -> Result<HashSet<String>, String> {
    let raw: String = conn.query_row(
        "SELECT disabled_refresh_params FROM oauth_client_configs WHERE id = ?1",
        rusqlite::params![id],
        |row| row.get(0),
    )
    .map_err(|e| e.to_string())?;
    Ok(parse_disabled_set(&raw))
}

pub async fn refresh_token_flow(
    net: &Net,
    config: &ResolvedClientConfig,
    refresh_token: String,
    resource: Option<String>,
    disabled_params: HashSet<String>,
) -> Result<AuthResponse, String> {
    let mut params = vec![];
    if !disabled_params.contains("grant_type") {
        params.push(("grant_type".to_string(), "refresh_token".to_string()));
    }
    if !disabled_params.contains("refresh_token") {
        params.push(("refresh_token".to_string(), refresh_token))
    }
    let credentials = config.credentials(&config.token_url, &disabled_params)?;
    params.extend(credentials.body);
    if !config.scopes.is_empty() && !disabled_params.contains("scope") {
        params.push(("scope".to_string(), config.scopes.clone()));
    }
    if let Some(resource) = resource {
        params.push(("resource".to_string(), resource));
    }

    post_with_local_document(net, config, &TokenRequest { params, basic: credentials.basic }).await
}

/// Posts a token request that happens outside an authorization flow, when no callback listener
/// is up. The server authenticates a metadata-document client by fetching its document, so a
/// locally served one has to be reachable for the length of the request.
async fn post_with_local_document(net: &Net, config: &ResolvedClientConfig, request: &TokenRequest) -> Result<AuthResponse, String> {
    post_to_with_local_document(net, config, &config.token_url, request).await
}

async fn post_to_with_local_document(
    net: &Net,
    config: &ResolvedClientConfig,
    url: &str,
    request: &TokenRequest,
) -> Result<AuthResponse, String> {
    let post = post_token_request(net, url, request);
    let Some(document) = local_client_document(config) else {
        return post.await;
    };
    let listener = match tokio::net::TcpListener::bind(format!("127.0.0.1:{}", CALLBACK_PORT)).await {
        Ok(listener) => listener,
        // A server that has the public key itself does not need it served.
        Err(_) if document.document.is_none() => return post.await,
        Err(e) => {
            return Err(format!("Could not serve the client metadata document on port {} (is an authorization running?): {}", CALLBACK_PORT, e));
        }
    };
    while_serving_document(listener, document, net.flow().cloned(), post).await
}

async fn while_serving_document<F: std::future::Future>(
    listener: tokio::net::TcpListener,
    document: LocalDocument,
    flow: Option<FlowHandle>,
    work: F,
) -> F::Output {
    let router = request_log::record_listener(document_router(Some(document)), flow);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = AbortOnDrop(tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .ok();
    }));
    let output = work.await;
    stop_listener(shutdown_tx, server).await;
    output
}

/// Asks the config's RFC 7662 introspection endpoint about `token`, authenticating the way the
/// config's token requests do. Any HTTP answer, errors included, is the response.
pub async fn introspect_token(net: &Net, config: &ResolvedClientConfig, token: &str) -> Result<AuthResponse, String> {
    let url = config.introspection_url.trim();
    if url.is_empty() {
        return Err("This configuration has no introspection URL. Pull the server's metadata or enter one.".to_string());
    }
    let credentials = config.credentials(url, &HashSet::new())?;
    let mut params = vec![
        ("token".to_string(), token.to_string()),
        ("token_type_hint".to_string(), "access_token".to_string()),
    ];
    params.extend(credentials.body);
    post_to_with_local_document(net, config, url, &TokenRequest { params, basic: credentials.basic }).await
}

/// GETs the config's resource URL with the access token, reporting whatever the resource
/// answers (including 401s) as a response rather than an error. A redirect to another origin is
/// the response too, so that the token stays with the origin it was meant for.
pub async fn call_resource(net: &Net, resource_url: &str, access_token: &str) -> Result<AuthResponse, String> {
    if resource_url.trim().is_empty() {
        return Err("This configuration has no resource URL".to_string());
    }
    let client = net.client(resource_url, Redirects::SameOrigin, net.timeout).await?;
    let response = client
        .send(|client| client.get(resource_url.trim()).bearer_auth(access_token))
        .await
        .map_err(|e| format!("Failed to call resource: {}", request_error_detail(&e)))?;

    build_auth_response(response).await
}

#[cfg(target_os = "macos")]
const CHROME_PATHS: &[&str] = &["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"];

#[cfg(target_os = "windows")]
const CHROME_PATHS: &[&str] = &[
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
];

#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
const CHROME_PATHS: &[&str] = &["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"];

pub struct LaunchedBrowser {
    child: tokio::process::Child,
    launched_at: std::time::Instant,
}

#[cfg(test)]
impl LaunchedBrowser {
    /// One that was launched before the handoff window.
    pub fn launched_earlier(child: tokio::process::Child) -> Self {
        Self { child, launched_at: std::time::Instant::now() - BROWSER_HANDOFF_WINDOW * 2 }
    }
}

/// Resolves when the launched browser process exits. Never resolves when the browser
/// is untracked or its exit looks like a handoff to an existing instance.
async fn browser_closed(browser: Option<LaunchedBrowser>, handoff_window: std::time::Duration) {
    let Some(LaunchedBrowser { mut child, launched_at }) = browser else {
        return std::future::pending().await;
    };
    let exited = child.wait().await.is_ok();
    if !exited || launched_at.elapsed() < handoff_window {
        std::future::pending::<()>().await;
    }
}

/// Prefer Chrome with an isolated profile and devtools (useful for inspecting the
/// flow); fall back to the OS default browser when Chrome isn't available.
/// Returns the Chrome process so its exit can be observed; the fallback browser is
/// not trackable and yields `None`.
#[cfg_attr(test, allow(dead_code))]
fn open_browser(url: &str) -> Result<Option<LaunchedBrowser>, String> {
    let tmp_dir = std::env::temp_dir().join("oauth-diag-chrome");
    for chrome in CHROME_PATHS {
        let spawned = tokio::process::Command::new(chrome)
            .arg("--auto-open-devtools-for-tabs")
            .arg(format!("--user-data-dir={}", tmp_dir.display()))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg(url)
            .spawn();
        if let Ok(child) = spawned {
            return Ok(Some(LaunchedBrowser {
                child,
                launched_at: std::time::Instant::now(),
            }));
        }
    }

    #[cfg(target_os = "macos")]
    let fallback = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let fallback = std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    let fallback = std::process::Command::new("xdg-open").arg(url).spawn();

    fallback
        .map(|_| None)
        .map_err(|e| format!("Failed to open a browser: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_target_only_matches_this_machine() {
        assert_eq!(loopback_target("http://localhost:9500/token").unwrap().port, 9500);
        assert_eq!(loopback_target(" http://127.0.0.1/x ").unwrap().port, 80);
        assert_eq!(loopback_target("http://[::1]:9/x").unwrap().host, "::1");
        assert!(loopback_target("https://auth.example.com/token").is_none());
        assert!(loopback_target("").is_none());
    }

    #[tokio::test]
    async fn connection_refused_tells_open_and_closed_ports_apart() {
        let mut refused = false;
        // Another test can take a port as soon as it is closed, so one refusal is enough.
        for _ in 0..10 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = loopback_target(&format!("http://{}/token", listener.local_addr().unwrap())).unwrap();
            assert!(!connection_refused(&target).await);
            drop(listener);
            refused |= connection_refused(&target).await;
        }
        assert!(refused);
    }

    #[tokio::test]
    async fn request_errors_include_their_cause() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let error = reqwest::get(format!("http://127.0.0.1:{}/", port)).await.unwrap_err();
        assert!(request_error_detail(&error).to_lowercase().contains("refused"), "{}", request_error_detail(&error));
    }

    #[test]
    fn unreachable_message_names_a_configured_server() {
        assert!(unreachable_message("http://localhost:1/t", 1, Some("mine")).contains("\"mine\" on port 1 is stopped"));
        assert!(unreachable_message("http://localhost:1/t", 1, None).contains("running on port 1"));
    }

    #[test]
    fn configs_require_a_name() {
        let conn = crate::db::open_test_connection();
        let unnamed = ClientConfigInput { name: "  ".to_string(), ..sample_input() };
        assert!(create(&conn, &unnamed).is_err());
        create(&conn, &sample_input()).unwrap();
        assert!(update(&conn, 1, &unnamed).is_err());
    }

    #[test]
    fn create_returns_the_new_id() {
        let conn = crate::db::open_test_connection();
        let local = ClientConfigInput {
            registration_mode: RegistrationMode::Cimd,
            serve_client_metadata: true,
            ..sample_input()
        };
        let first = create(&conn, &sample_input()).unwrap();
        let second = create(&conn, &local).unwrap();
        assert_ne!(first, second);
        assert_eq!(lookup_config(&conn, second).unwrap().client_id, client_registration::local_document_url(second));

        delete(&conn, second).unwrap();
        assert!(exists(&conn, first).unwrap());
        assert!(!exists(&conn, second).unwrap());
        let third = create(&conn, &sample_input()).unwrap();
        assert!(third > second, "ids of deleted configs must not be reused");
    }

    #[cfg(unix)]
    fn launched(command: &str, args: &[&str]) -> LaunchedBrowser {
        LaunchedBrowser {
            child: tokio::process::Command::new(command).args(args).spawn().unwrap(),
            launched_at: std::time::Instant::now(),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn browser_closed_resolves_when_process_exits_after_handoff_window() {
        let browser = launched("sleep", &["0.3"]);
        let closed = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            browser_closed(Some(browser), std::time::Duration::from_millis(100)),
        )
        .await;
        assert!(closed.is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn browser_closed_ignores_exit_within_handoff_window() {
        let browser = launched("true", &[]);
        let closed = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            browser_closed(Some(browser), std::time::Duration::from_secs(60)),
        )
        .await;
        assert!(closed.is_err());
    }

    #[tokio::test]
    async fn browser_closed_never_resolves_for_untracked_browser() {
        let closed = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            browser_closed(None, std::time::Duration::ZERO),
        )
        .await;
        assert!(closed.is_err());
    }

    fn sample_input() -> ClientConfigInput {
        ClientConfigInput {
            name: "my client".to_string(),
            issuer_url: "http://localhost:9500".to_string(),
            authorization_url: "http://localhost:9500/authorize".to_string(),
            token_url: "http://localhost:9500/token".to_string(),
            client_id: "client-abc".to_string(),
            client_secret: "secret-xyz".to_string(),
            scopes: "openid offline_access".to_string(),
            grant_type: "authorization_code".to_string(),
            extra_params: r#"{"audience":"api"}"#.to_string(),
            disabled_params: r#"{"scope":true,"state":false}"#.to_string(),
            disabled_token_params: r#"{"client_secret":true}"#.to_string(),
            scopes_supported: "openid profile".to_string(),
            disabled_refresh_params: r#"{"scope":true}"#.to_string(),
            resource_url: "https://mcp.example.com/mcp".to_string(),
            registration_mode: RegistrationMode::Dcr,
            token_auth_method: TokenAuthMethod::ClientSecretBasic,
            serve_client_metadata: true,
            mcp_url: "https://mcp.example.com/mcp-endpoint".to_string(),
            token_for_mcp: true,
            signing_alg: "ML-DSA-65".to_string(),
            signing_algs_supported: "RS256 ML-DSA-65".to_string(),
            introspection_url: "http://localhost:9500/introspect".to_string(),
            assertion_audience: AssertionAudience::Endpoint,
        }
    }

    fn only_id(conn: &Connection) -> i64 {
        get_all(conn).unwrap()[0].id
    }

    #[test]
    fn parse_disabled_set_keeps_only_true_keys() {
        let set = parse_disabled_set(r#"{"a":true,"b":false,"c":true}"#);
        assert_eq!(set, HashSet::from(["a".to_string(), "c".to_string()]));
    }

    #[test]
    fn parse_disabled_set_defaults_to_empty_on_bad_input() {
        assert!(parse_disabled_set("{}").is_empty());
        assert!(parse_disabled_set("").is_empty());
        assert!(parse_disabled_set("{not json").is_empty());
    }

    #[test]
    fn generate_pkce_produces_valid_s256_pair() {
        let (verifier, challenge) = generate_pkce();

        // 32 random bytes base64url-encoded without padding is always 43 chars.
        assert_eq!(verifier.len(), 43);
        let url_safe = |s: &str| {
            s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        };
        assert!(url_safe(&verifier));
        assert!(url_safe(&challenge));

        let mut hasher = Sha256::new();
        hasher.update(verifier.as_bytes());
        let expected = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize());
        assert_eq!(challenge, expected);

        let (second_verifier, _) = generate_pkce();
        assert_ne!(verifier, second_verifier);
    }

    #[test]
    fn callback_url_uses_fixed_port() {
        assert_eq!(callback_url(), "http://localhost:5757/callback");
    }

    #[test]
    fn create_and_get_all_roundtrip() {
        let conn = crate::db::open_test_connection();
        create(&conn, &sample_input()).unwrap();

        let configs = get_all(&conn).unwrap();
        assert_eq!(configs.len(), 1);
        let config = &configs[0];
        assert_eq!(config.name, "my client");
        assert_eq!(config.issuer_url, "http://localhost:9500");
        assert_eq!(config.authorization_url, "http://localhost:9500/authorize");
        assert_eq!(config.token_url, "http://localhost:9500/token");
        assert_eq!(config.client_id, "client-abc");
        assert_eq!(config.client_secret, "secret-xyz");
        assert_eq!(config.scopes, "openid offline_access");
        assert_eq!(config.grant_type, "authorization_code");
        assert_eq!(config.extra_params, r#"{"audience":"api"}"#);
        assert_eq!(config.disabled_params, r#"{"scope":true,"state":false}"#);
        assert_eq!(config.disabled_token_params, r#"{"client_secret":true}"#);
        assert_eq!(config.scopes_supported, "openid profile");
        assert_eq!(config.refresh_token, "");
        assert_eq!(config.disabled_refresh_params, r#"{"scope":true}"#);
        assert_eq!(config.resource_url, "https://mcp.example.com/mcp");
        assert_eq!(config.registration_mode, RegistrationMode::Dcr);
        assert_eq!(config.token_auth_method, TokenAuthMethod::ClientSecretBasic);
        assert!(config.serve_client_metadata);
        assert_eq!(config.mcp_url, "https://mcp.example.com/mcp-endpoint");
        assert!(config.token_for_mcp);
        assert_eq!(config.introspection_url, "http://localhost:9500/introspect");
        assert_eq!(lookup_config(&conn, config.id).unwrap().introspection_url, "http://localhost:9500/introspect");
    }

    #[test]
    fn update_changes_fields() {
        let conn = crate::db::open_test_connection();
        create(&conn, &sample_input()).unwrap();
        let id = only_id(&conn);

        let mut updated = sample_input();
        updated.name = "renamed".to_string();
        updated.grant_type = "client_credentials".to_string();
        updated.resource_url = String::new();
        updated.registration_mode = RegistrationMode::Cimd;
        updated.serve_client_metadata = false;
        updated.mcp_url = String::new();
        updated.token_for_mcp = false;
        updated.introspection_url = "  https://as.example/introspect ".to_string();
        update(&conn, id, &updated).unwrap();

        let config = &get_all(&conn).unwrap()[0];
        assert_eq!(config.name, "renamed");
        assert_eq!(config.grant_type, "client_credentials");
        assert_eq!(config.resource_url, "");
        assert_eq!(config.registration_mode, RegistrationMode::Cimd);
        assert!(!config.serve_client_metadata);
        assert_eq!(config.mcp_url, "");
        assert!(!config.token_for_mcp);
        assert_eq!(config.introspection_url, "https://as.example/introspect");
    }

    #[test]
    fn a_locally_served_cimd_config_gets_its_document_url_as_client_id() {
        let conn = crate::db::open_test_connection();
        let mut input = sample_input();
        input.registration_mode = RegistrationMode::Cimd;
        create(&conn, &input).unwrap();
        let id = only_id(&conn);
        assert_eq!(get_all(&conn).unwrap()[0].client_id, client_registration::local_document_url(id));

        input.client_id = "typed-over".to_string();
        update(&conn, id, &input).unwrap();
        assert_eq!(get_all(&conn).unwrap()[0].client_id, client_registration::local_document_url(id));
    }

    #[test]
    fn a_cimd_config_hosted_elsewhere_keeps_its_client_id() {
        let conn = crate::db::open_test_connection();
        let mut input = sample_input();
        input.registration_mode = RegistrationMode::Cimd;
        input.serve_client_metadata = false;
        input.client_id = "https://client.example.com/meta.json".to_string();
        create(&conn, &input).unwrap();
        assert_eq!(get_all(&conn).unwrap()[0].client_id, "https://client.example.com/meta.json");
    }

    #[test]
    fn delete_removes_config() {
        let conn = crate::db::open_test_connection();
        create(&conn, &sample_input()).unwrap();
        delete(&conn, only_id(&conn)).unwrap();
        assert!(get_all(&conn).unwrap().is_empty());
    }

    #[test]
    fn lookup_config_parses_json_blobs() {
        let conn = crate::db::open_test_connection();
        create(&conn, &sample_input()).unwrap();

        let resolved = lookup_config(&conn, only_id(&conn)).unwrap();
        assert_eq!(resolved.grant_type, "authorization_code");
        assert_eq!(
            resolved.extra_params,
            HashMap::from([("audience".to_string(), "api".to_string())])
        );
        // Only keys with value true make it into the disabled sets.
        assert_eq!(resolved.disabled_params, HashSet::from(["scope".to_string()]));
        assert_eq!(
            resolved.disabled_token_params,
            HashSet::from(["client_secret".to_string()])
        );
        assert_eq!(resolved.resource_url, "https://mcp.example.com/mcp");
        assert_eq!(resolved.name, "my client");
        assert_eq!(resolved.id, only_id(&conn));
        assert_eq!(resolved.registration_mode, RegistrationMode::Dcr);
        assert_eq!(resolved.credential_style(), CredentialStyle::Basic);
        assert!(resolved.serve_client_metadata);
    }

    #[test]
    fn lookup_config_handles_empty_blobs() {
        let conn = crate::db::open_test_connection();
        let mut input = sample_input();
        input.extra_params = String::new();
        input.disabled_params = String::new();
        input.disabled_token_params = String::new();
        create(&conn, &input).unwrap();

        let resolved = lookup_config(&conn, only_id(&conn)).unwrap();
        assert!(resolved.extra_params.is_empty());
        assert!(resolved.disabled_params.is_empty());
        assert!(resolved.disabled_token_params.is_empty());
    }

    #[test]
    fn lookup_config_unknown_id_is_error() {
        let conn = crate::db::open_test_connection();
        assert!(lookup_config(&conn, 42).is_err());
    }

    #[test]
    fn save_and_lookup_refresh_token_roundtrip() {
        let conn = crate::db::open_test_connection();
        create(&conn, &sample_input()).unwrap();
        let id = only_id(&conn);

        assert_eq!(lookup_refresh_token(&conn, id).unwrap(), "");
        save_refresh_token(&conn, id, "rt-12345").unwrap();
        assert_eq!(lookup_refresh_token(&conn, id).unwrap(), "rt-12345");
    }

    #[test]
    fn lookup_disabled_refresh_params_parses_blob() {
        let conn = crate::db::open_test_connection();
        create(&conn, &sample_input()).unwrap();

        let disabled = lookup_disabled_refresh_params(&conn, only_id(&conn)).unwrap();
        assert_eq!(disabled, HashSet::from(["scope".to_string()]));
    }

    fn extras(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn disabled(names: &[&str]) -> HashSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn default_resource_param_sends_the_resource_url() {
        assert_eq!(
            default_resource_param("https://mcp.example.com/mcp", &extras(&[]), &disabled(&[])),
            Some("https://mcp.example.com/mcp".to_string())
        );
    }

    #[test]
    fn default_resource_param_is_omitted_without_a_resource_url() {
        assert_eq!(default_resource_param("", &extras(&[]), &disabled(&[])), None);
    }

    #[test]
    fn default_resource_param_is_omitted_when_unchecked() {
        assert_eq!(default_resource_param("https://r.test", &extras(&[]), &disabled(&["resource"])), None);
    }

    #[test]
    fn default_resource_param_yields_to_an_explicit_extra_param() {
        assert_eq!(
            default_resource_param("https://r.test", &extras(&[("resource", "https://other.test")]), &disabled(&[])),
            None
        );
    }

    fn resolved(resource_url: &str, extra_params: HashMap<String, String>) -> ResolvedClientConfig {
        ResolvedClientConfig {
            id: 3,
            name: "client".to_string(),
            grant_type: "authorization_code".to_string(),
            authorization_url: String::new(),
            token_url: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            scopes: String::new(),
            extra_params,
            disabled_params: HashSet::new(),
            disabled_token_params: HashSet::new(),
            resource_url: resource_url.to_string(),
            registration_mode: RegistrationMode::Preregistered,
            token_auth_method: TokenAuthMethod::None,
            serve_client_metadata: false,
            mcp_url: String::new(),
            token_for_mcp: false,
            signing_alg: String::new(),
            introspection_url: String::new(),
            issuer_url: String::new(),
            assertion_key: String::new(),
            assertion_audience: AssertionAudience::Endpoint,
        }
    }

    #[test]
    fn tokens_target_the_only_url_or_the_chosen_one() {
        let mut config = resolved("https://r.test/data", HashMap::new());
        assert_eq!(config.token_resource(), "https://r.test/data");
        config.mcp_url = "https://r.test/mcp".to_string();
        assert_eq!(config.token_resource(), "https://r.test/data");
        config.token_for_mcp = true;
        assert_eq!(config.token_resource(), "https://r.test/mcp");
        config.token_for_mcp = false;
        config.resource_url = String::new();
        assert_eq!(config.token_resource(), "https://r.test/mcp");
        config.mcp_url = String::new();
        config.token_for_mcp = true;
        assert_eq!(config.token_resource(), "");
    }

    #[test]
    fn refresh_resource_param_uses_the_resource_url_unless_an_extra_param_overrides_it() {
        let plain = resolved("https://r.test", extras(&[]));
        assert_eq!(refresh_resource_param(&plain, &disabled(&[])), Some("https://r.test".to_string()));

        let overridden = resolved("https://r.test", extras(&[("resource", "https://other.test")]));
        assert_eq!(refresh_resource_param(&overridden, &disabled(&[])), Some("https://other.test".to_string()));
    }

    #[test]
    fn refresh_resource_param_is_omitted_without_a_resource_url_or_when_unchecked() {
        assert_eq!(refresh_resource_param(&resolved("", extras(&[])), &disabled(&[])), None);
        assert_eq!(refresh_resource_param(&resolved("https://r.test", extras(&[])), &disabled(&["resource"])), None);
    }

    fn exchange_config(mode: RegistrationMode, method: TokenAuthMethod) -> ResolvedClientConfig {
        ResolvedClientConfig {
            client_id: "the-id".to_string(),
            client_secret: "the-secret".to_string(),
            registration_mode: mode,
            token_auth_method: method,
            ..resolved("", extras(&[]))
        }
    }

    fn has_param(request: &TokenRequest, name: &str) -> bool {
        request.params.iter().any(|(k, _)| k == name)
    }

    #[test]
    fn code_exchange_for_a_preregistered_client_sends_id_and_secret_in_the_body() {
        let request = code_exchange_request(&exchange_config(RegistrationMode::Preregistered, TokenAuthMethod::None), "c", "http://r", "v").unwrap();
        assert!(request.params.contains(&("client_id".to_string(), "the-id".to_string())));
        assert!(request.params.contains(&("client_secret".to_string(), "the-secret".to_string())));
        assert!(request.params.contains(&("code_verifier".to_string(), "v".to_string())));
        assert_eq!(request.basic, None);
    }

    #[test]
    fn code_exchange_for_a_cimd_client_sends_the_id_and_never_the_secret() {
        let request = code_exchange_request(&exchange_config(RegistrationMode::Cimd, TokenAuthMethod::None), "c", "http://r", "v").unwrap();
        assert!(request.params.contains(&("client_id".to_string(), "the-id".to_string())));
        assert!(!has_param(&request, "client_secret"));
        assert_eq!(request.basic, None);
        assert!(has_param(&request, "code_verifier"));
    }

    #[test]
    fn code_exchange_can_still_send_a_secret_as_a_deliberate_extra_param() {
        let mut config = exchange_config(RegistrationMode::Cimd, TokenAuthMethod::None);
        config.extra_params = extras(&[("client_secret", "odd")]);
        let request = code_exchange_request(&config, "c", "http://r", "v").unwrap();
        assert!(request.params.contains(&("client_secret".to_string(), "odd".to_string())));
    }

    #[test]
    fn code_exchange_for_a_basic_dcr_client_uses_the_authorization_header() {
        let request = code_exchange_request(&exchange_config(RegistrationMode::Dcr, TokenAuthMethod::ClientSecretBasic), "c", "http://r", "v").unwrap();
        assert!(!has_param(&request, "client_id"));
        assert!(!has_param(&request, "client_secret"));
        assert_eq!(request.basic, Some(("the-id".to_string(), "the-secret".to_string())));
    }

    #[test]
    fn code_exchange_honors_unchecked_token_params() {
        let mut config = exchange_config(RegistrationMode::Preregistered, TokenAuthMethod::None);
        config.disabled_token_params = disabled(&["code_verifier", "redirect_uri"]);
        let request = code_exchange_request(&config, "c", "http://r", "v").unwrap();
        assert!(!has_param(&request, "code_verifier"));
        assert!(!has_param(&request, "redirect_uri"));
    }

    #[tokio::test]
    async fn refresh_for_a_public_client_sends_no_secret() {
        use axum::{routing::post, Form, Router};
        let router = Router::new().route(
            "/token",
            post(|Form(form): Form<HashMap<String, String>>| async move { axum::Json(form) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let config = ResolvedClientConfig {
            token_url: format!("{base}/token"),
            ..exchange_config(RegistrationMode::Dcr, TokenAuthMethod::None)
        };
        let response = refresh_token_flow(&Net::default(), &config, "rt".to_string(), None, HashSet::new()).await.unwrap();
        let echoed: HashMap<String, String> = serde_json::from_str(&response.body).unwrap();
        assert_eq!(echoed.get("client_id").map(String::as_str), Some("the-id"));
        assert_eq!(echoed.get("refresh_token").map(String::as_str), Some("rt"));
        assert!(!echoed.contains_key("client_secret"));
    }

    fn cimd_config(serve: bool) -> ResolvedClientConfig {
        ResolvedClientConfig {
            id: 5,
            name: "Doc Client".to_string(),
            client_id: client_registration::local_document_url(5),
            scopes: "openid".to_string(),
            registration_mode: RegistrationMode::Cimd,
            serve_client_metadata: serve,
            ..resolved("", extras(&[]))
        }
    }

    #[test]
    fn local_client_document_is_served_only_for_cimd_configs_that_opt_in() {
        assert!(local_client_document(&cimd_config(false)).is_none());
        let mut other_mode = cimd_config(true);
        other_mode.registration_mode = RegistrationMode::Preregistered;
        assert!(local_client_document(&other_mode).is_none());

        let doc = local_client_document(&cimd_config(true)).unwrap();
        let body: serde_json::Value = serde_json::from_str(doc.document.as_deref().unwrap()).unwrap();
        assert!(doc.jwks.is_none());
        assert_eq!(body["client_id"], "http://127.0.0.1:5757/client-metadata/5");
        assert_eq!(body["client_name"], "Doc Client");
        assert_eq!(body["redirect_uris"][0], callback_url());
        assert_eq!(body["scope"], "openid");
    }

    #[tokio::test]
    async fn a_private_key_jwt_config_serves_its_public_key_and_declares_it_in_its_document() {
        let key = ClientKey::generate(crate::jws::Algorithm::MlDsa65).unwrap();
        let mut keyed = cimd_config(true);
        keyed.token_auth_method = TokenAuthMethod::PrivateKeyJwt;
        keyed.assertion_key = key.to_pem().unwrap();
        let base = serve_callback_router(local_client_document(&keyed)).await;

        let jwks: serde_json::Value = reqwest::get(format!("{base}/client-jwks/5")).await.unwrap().json().await.unwrap();
        assert_eq!(jwks, key.jwks());
        assert!(jwks.to_string().find("\"d\"").is_none(), "only the public key");
        let doc: serde_json::Value = reqwest::get(format!("{base}/client-metadata/5")).await.unwrap().json().await.unwrap();
        assert_eq!((doc["token_endpoint_auth_method"].as_str(), &doc["jwks"]), (Some("private_key_jwt"), &key.jwks()));
        assert_eq!(reqwest::get(format!("{base}/client-jwks/6")).await.unwrap().status(), 404);

        // Without a document of its own, a keyed config still serves its key.
        keyed.registration_mode = RegistrationMode::Preregistered;
        let served = local_client_document(&keyed).unwrap();
        assert!(served.document.is_none() && served.jwks.is_some());
        keyed.assertion_key = String::new();
        assert!(local_client_document(&keyed).is_none());
    }

    async fn serve_callback_router(client_document: Option<LocalDocument>) -> String {
        serve_listener(String::new(), client_document).await
    }

    async fn serve_login(auth_url: String) -> String {
        serve_listener(auth_url, None).await
    }

    async fn serve_listener(auth_url: String, client_document: Option<LocalDocument>) -> String {
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let router = callback_router(CallbackState {
            tx: Arc::new(Mutex::new(Some(tx))),
            expected_state: None,
            auth_url,
            client_document,
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        base
    }

    #[tokio::test]
    async fn callback_listener_serves_the_document_as_json_for_its_config_only() {
        let base = serve_callback_router(local_client_document(&cimd_config(true))).await;

        let response = reqwest::get(format!("{base}/client-metadata/5")).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["content-type"], "application/json");
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["client_name"], "Doc Client");

        assert_eq!(reqwest::get(format!("{base}/client-metadata/6")).await.unwrap().status(), 404);
    }

    #[tokio::test]
    async fn the_document_is_served_during_the_work_and_gone_afterwards() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/client-metadata/5", listener.local_addr().unwrap());
        let document = local_client_document(&cimd_config(true)).unwrap();

        let status = while_serving_document(listener, document, None, async {
            reqwest::get(&url).await.unwrap().status()
        })
        .await;

        assert_eq!(status, 200);
        assert!(reqwest::get(&url).await.is_err());
    }

    #[tokio::test]
    async fn callback_listener_without_a_document_answers_not_found() {
        let base = serve_callback_router(None).await;
        assert_eq!(reqwest::get(format!("{base}/client-metadata/5")).await.unwrap().status(), 404);
    }

    #[tokio::test]
    async fn served_document_survives_a_callback_and_stays_fetchable() {
        let base = serve_callback_router(local_client_document(&cimd_config(true))).await;
        let callback = reqwest::get(format!("{base}/callback?code=abc")).await.unwrap();
        assert_eq!(callback.status(), 200);
        assert_eq!(reqwest::get(format!("{base}/client-metadata/5")).await.unwrap().status(), 200);
    }

    #[tokio::test]
    async fn a_login_cancelled_late_does_not_touch_the_next_one() {
        let logins = PendingLogins::default();
        let (first, mut first_cancelled) = logins.begin(1, "a", StartedBy::User).await.unwrap();
        logins.cancel(1);
        assert_eq!(first_cancelled.try_recv(), Ok(()));

        // The second one starts before the first has cleaned up.
        let second = tokio::spawn({
            let logins = logins.clone();
            async move { logins.begin(1, "a", StartedBy::User).await.unwrap() }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!second.is_finished(), "it waits for the callback port");
        // Cancelling again while it waits has nothing to cancel.
        logins.cancel(1);
        drop(first);
        let (second, mut second_cancelled) = second.await.unwrap();
        assert!(second_cancelled.try_recv().is_err(), "the first one's end leaves it alone");
        assert!(logins.conflict(1).is_some(), "it keeps its place");

        // A guard that no longer holds the place must not clear it.
        drop(PendingGuard { logins: logins.clone(), serial: second.serial - 1 });
        logins.cancel(1);
        assert_eq!(second_cancelled.try_recv(), Ok(()));
        drop(second);
        assert!(logins.begin(2, "b", StartedBy::Tool).await.is_ok());
    }

    #[tokio::test]
    async fn one_login_runs_at_a_time_and_only_its_own_config_cancels_it() {
        let logins = PendingLogins::default();
        let (_place, mut cancelled) = logins.begin(1, "mine", StartedBy::Tool).await.unwrap();
        assert!(logins.begin(1, "mine", StartedBy::User).await.err().unwrap().contains("for this configuration"));
        let error = logins.begin(2, "b", StartedBy::User).await.err().unwrap();
        assert!(error.contains("AI tool") && error.contains("\"mine\""), "{error}");
        logins.cancel(2);
        assert!(cancelled.try_recv().is_err());
    }

    #[test]
    fn authorization_urls_are_checked_before_they_are_opened() {
        for good in ["https://idp.test/authorize?a=b&c=%27", "http://localhost:9500/authorize?x=1", "HTTPS://idp.test", "http://[::1]:9/a"] {
            assert_eq!(check_authorization_url(good), Ok(()), "{good}");
        }
        for bad in [
            "", "/authorize", "idp.test/authorize", "//idp.test/", "javascript:alert(1)", "file:///etc", "data:text/html,x", "https:", "https://", "https:///a b",
            "https://idp.test/'", "https://idp.test/\"", "https://idp.test/<", "https://idp.test/>", "https://idp.test/\\", "https://idp.test/ ",
            " https://idp.test/", "https://idp.test/\n", "https://idp.test/\t", "https://idp.test/`", "https://idp.test/\u{7f}", "https://idp.test/é",
            "https://idp.test/{x}", "https://u@idp.test/", "https://u:p@idp.test/", "https://idp.test:99999/",
        ] {
            assert!(check_authorization_url(bad).is_err(), "{bad:?}");
        }
    }

    fn login_config(base: &str) -> ResolvedClientConfig {
        ResolvedClientConfig {
            authorization_url: format!("{base}/authorize"),
            token_url: format!("{base}/token"),
            ..exchange_config(RegistrationMode::Preregistered, TokenAuthMethod::None)
        }
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// Settings whose browser runs `visit` with the start URL.
    fn settings(visit: impl Fn(String) + Send + Sync + 'static) -> LoginSettings {
        LoginSettings {
            callback_port: free_port(),
            open_browser: Arc::new(move |url| {
                visit(url.to_string());
                Ok(None)
            }),
            timeout: std::time::Duration::from_secs(20),
        }
    }

    async fn run_login(config: ResolvedClientConfig, settings: &LoginSettings, cancelled: tokio::sync::oneshot::Receiver<()>, net: Net) -> Result<AuthResponse, LoginError> {
        let login = Login { net: &net, settings, started_by: StartedBy::Tool, cancelled, on_phase: &|_| {} };
        authorize_code_flow(config, login, &mut Vec::new()).await
    }

    #[tokio::test]
    async fn a_dropped_login_frees_the_callback_port() {
        let opened = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = opened.clone();
        let settings = settings(move |_| seen.store(true, std::sync::atomic::Ordering::SeqCst));
        let (_cancel, cancelled) = tokio::sync::oneshot::channel();
        let task = tokio::spawn({
            let settings = settings.clone();
            async move { run_login(login_config("http://127.0.0.1:1"), &settings, cancelled, Net::default()).await }
        });
        while !opened.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(std::net::TcpListener::bind(("127.0.0.1", settings.callback_port)).is_err());
        task.abort();
        let _ = task.await;
        let mut free = false;
        for _ in 0..50 {
            free |= std::net::TcpListener::bind(("127.0.0.1", settings.callback_port)).is_ok();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(free);
    }

    const HOSTILE_URLS: [&str; 7] = [
        "https://idp.test/a'+alert(1)+'",
        "https://idp.test/\"><script>alert(1)</script>",
        "https://idp.test/</script><script>alert(1)</script>",
        "https://idp.test/a\u{2028}b\u{2029}c\\'\\\\",
        "https://idp.test/\"onmouseover=\"alert(1)",
        "https://idp.test/?a=1&b=<img src=x onerror=alert(1)>",
        "javascript:alert(1)//",
    ];

    #[test]
    fn the_start_page_holds_the_url_only_as_an_escaped_attribute() {
        for url in HOSTILE_URLS {
            let page = start_page(url, "N0NCE");
            assert!(page.contains(&format!("href=\"{}\"", html_escape(url))), "{url}");
            assert_eq!(page.matches("<script").count(), 1, "{url}");
            assert_eq!(page.matches("</script>").count(), 1, "{url}");
            assert!(page.contains("<script nonce=\"N0NCE\">"));
            assert!(!page.contains("<img"), "{url}");
            // Nothing from the URL reaches the script.
            let script = page.split("<script").nth(1).unwrap().split("</script>").next().unwrap();
            assert!(!script.contains("idp.test") && !script.contains("alert"), "{url}");
            // Nothing can end the attribute early.
            let attribute = page.split("href=\"").nth(1).unwrap().split('"').next().unwrap();
            assert_eq!(attribute, html_escape(url), "{url}");
        }
    }

    #[tokio::test]
    async fn the_start_response_carries_a_policy_with_a_new_nonce_each_time() {
        let base = serve_login(HOSTILE_URLS[2].to_string()).await;
        let mut nonces = Vec::new();
        for _ in 0..2 {
            let response = reqwest::get(format!("{base}/start")).await.unwrap();
            let policy = response.headers()["content-security-policy"].to_str().unwrap().to_string();
            assert!(policy.starts_with("default-src 'none'") && !policy.contains("unsafe-inline"), "{policy}");
            assert!(policy.contains("base-uri 'none'") && policy.contains("frame-ancestors 'none'"), "{policy}");
            let nonce = policy.split("'nonce-").nth(1).unwrap().split('\'').next().unwrap().to_string();
            let page = response.text().await.unwrap();
            assert!(page.contains(&format!("<script nonce=\"{nonce}\">")));
            assert_eq!(page.matches("<script").count(), 1);
            nonces.push(nonce);
        }
        assert_ne!(nonces[0], nonces[1]);
    }

    #[tokio::test]
    async fn a_login_a_user_starts_opens_no_browser_for_a_script_address() {
        for address in ["javascript:alert(1)//", " javascript:alert(1)", "data:text/html,x", "file:///etc/hosts", "/authorize", ""] {
            let opened = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let seen = opened.clone();
            let settings = settings(move |_| seen.store(true, std::sync::atomic::Ordering::SeqCst));
            let (_cancel, cancelled) = tokio::sync::oneshot::channel();
            let mut config = login_config("http://127.0.0.1:1");
            config.authorization_url = address.to_string();
            let net = Net::default();
            let login = Login { net: &net, settings: &settings, started_by: StartedBy::User, cancelled, on_phase: &|_| {} };
            let error = authorize_code_flow(config, login, &mut Vec::new()).await.unwrap_err();
            assert!(error.message().contains("http or https"), "{address:?}: {}", error.message());
            assert!(!opened.load(std::sync::atomic::Ordering::SeqCst), "{address:?}");
        }
    }

    #[tokio::test]
    async fn a_tools_login_opens_no_browser_for_a_bad_address() {
        let opened = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = opened.clone();
        let settings = settings(move |_| seen.store(true, std::sync::atomic::Ordering::SeqCst));
        let (_cancel, cancelled) = tokio::sync::oneshot::channel();
        let mut config = login_config("http://127.0.0.1:1");
        config.authorization_url = "http://127.0.0.1:1/'+x+'".to_string();
        assert!(matches!(run_login(config, &settings, cancelled, Net::default()).await, Err(LoginError::Failed(_))));
        assert!(!opened.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_login_that_nobody_finishes_times_out() {
        let mut settings = settings(|_| {});
        settings.timeout = std::time::Duration::from_millis(50);
        let (_cancel, cancelled) = tokio::sync::oneshot::channel();
        let error = run_login(login_config("http://127.0.0.1:1"), &settings, cancelled, Net::default()).await.unwrap_err();
        assert!(matches!(error, LoginError::TimedOut(_)));
    }

    #[tokio::test]
    async fn the_exchange_can_be_cancelled_and_times_out() {
        use axum::routing::post;
        // Accepts the request and never answers.
        let router = AxumRouter::new().route("/token", post(std::future::pending::<&'static str>));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        for cancel_it in [true, false] {
            let settings = settings(|start| {
                let callback = start.replace("localhost", "127.0.0.1").replace("/start", "/callback?code=abc");
                tokio::spawn(reqwest::get(callback));
            });
            let mut config = login_config(&base);
            config.disabled_params.insert("state".to_string());
            let (cancel, cancelled) = tokio::sync::oneshot::channel();
            let net = Net::new(std::time::Duration::from_millis(if cancel_it { 10_000 } else { 200 }), None);
            let cancelling = async {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                if cancel_it {
                    let _ = cancel.send(());
                }
                std::future::pending::<()>().await
            };
            let result = tokio::select! {
                result = run_login(config, &settings, cancelled, net) => result,
                _ = cancelling => unreachable!(),
            };
            match result.unwrap_err() {
                LoginError::Cancelled => assert!(cancel_it),
                LoginError::Failed(error) => assert!(!cancel_it && error.contains("timed out"), "{error}"),
                other => panic!("{other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_redirect_of_the_token_endpoint_is_the_response() {
        use axum::routing::{any, post};
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = hits.clone();
        let elsewhere = AxumRouter::new().fallback(any(move || {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { "" }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = format!("http://{}/steal", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, elsewhere).await.unwrap() });
        for status in [301u16, 302, 303, 307, 308] {
            let location = target.clone();
            let moved = post(move || async move { (StatusCode::from_u16(status).unwrap(), [(header::LOCATION, location)]) });
            let router = AxumRouter::new().route("/token", moved);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

            let config = || login_config(&base);
            let net = Net::default();
            let responses = [
                authorize_client_credentials(&net, config()).await.unwrap(),
                refresh_token_flow(&net, &config(), "rt".to_string(), None, HashSet::new()).await.unwrap(),
                client_registration::register_client(&net, &format!("{base}/token"), &serde_json::json!({})).await.unwrap(),
            ];
            for response in responses {
                assert_eq!(response.status_code, status);
                assert!(response.headers.contains(&("location".to_string(), target.clone())));
            }
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
