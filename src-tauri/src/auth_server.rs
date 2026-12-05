// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! Server config CRUD and lifecycle: creating/deleting server configs and
//! their clients, and starting/stopping the local OAuth servers they describe
//! (the servers themselves are implemented in `oauth_server`).

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use rand::Rng;
use rand::distributions::Alphanumeric;
use tokio::task::JoinHandle;
use tokio::sync::oneshot;

use crate::cimd::{self, ClientIdKind};
use crate::client_assertion;
use crate::dcr::ClientRegistration;
use crate::jws;
use crate::limits;
use crate::oauth_server;
use crate::request_log::RequestLog;

/// How long a stopping server's open requests may take.
const STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Ten years; keeps `now + expiry` far from overflow and the value exact in JavaScript.
pub(crate) const MAX_TOKEN_EXPIRY_SECS: i64 = 315_360_000;

/// How a client came to exist on a server.
#[derive(Serialize, specta::Type, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Registration {
    /// Added with the "Add Client" button.
    Manual,
    /// Registered through `POST /register`.
    Dynamic,
}

impl Registration {
    fn as_db(self) -> &'static str {
        match self {
            Registration::Manual => "manual",
            Registration::Dynamic => "dynamic",
        }
    }

    fn from_db(value: &str) -> Self {
        if value == "dynamic" { Registration::Dynamic } else { Registration::Manual }
    }
}

#[derive(Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct OAuthClient {
    pub id: i64,
    pub client_id: String,
    /// Empty for public clients (`token_endpoint_auth_method` "none") and `private_key_jwt` clients.
    pub client_secret: String,
    pub auth_server_id: i64,
    pub client_name: String,
    /// Registered redirect URIs; empty for manual clients, which accept any absolute http(s) URI.
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub registration: Registration,
    /// The algorithm a dynamic client registered for its tokens; empty for the server's default.
    pub id_token_signed_response_alg: String,
    /// The client's public keys for `private_key_jwt`, as compact JSON; empty for none.
    pub jwks: String,
    /// Where the server fetches the client's public keys; empty for none.
    pub jwks_uri: String,
}

#[derive(Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ServerUser {
    pub id: i64,
    pub username: String,
    pub password: String,
    pub user_data: String,
    pub auth_server_id: i64,
}

#[derive(Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ServerConfig {
    pub id: i64,
    pub config_name: String,
    pub auth_server_url: String,
    pub token_url: String,
    /// Port derived from auth_server_url; 0 when the URL cannot be parsed
    pub port: u16,
    /// The issuer the saved settings advertise: `public_url` when set, else the loopback URL
    pub issuer_url: String,
    pub running: bool,
    /// Running with settings that differ from the saved ones, which apply at the next start
    pub restart_required: bool,
    /// Running with the `/mcp` endpoint on; the saved `mcp_enabled` may not be applied yet
    pub mcp_active: bool,
    pub clients: Vec<OAuthClient>,
    pub redirect_url_override: String,
    pub access_token_expiry: i64,
    pub refresh_token_expiry: i64,
    /// When true, the authorize endpoint requires signing in as one of `users`
    pub user_based: bool,
    pub users: Vec<ServerUser>,
    /// Accept URL client IDs whose metadata document is fetched from the URL
    pub cimd_enabled: bool,
    /// Serve `POST /register`
    pub dcr_enabled: bool,
    /// Allow `http://` client ID URLs on loopback hosts
    pub cimd_allow_http: bool,
    /// Hosts, normalized by `cimd::normalize_allowed_hosts`, that a server with a public URL may
    /// fetch client metadata documents from even when they are on this computer or a private
    /// network. Without a public URL the list has no effect.
    pub cimd_allowed_hosts: Vec<String>,
    /// Serve the `/mcp` endpoint and its protected resource metadata
    pub mcp_enabled: bool,
    /// Origin clients reach the server through (a tunnel or proxy); empty when not set
    pub public_url: String,
    /// Act as an OpenID Provider: discovery, JWKS, ID tokens, asymmetrically signed tokens
    pub oidc_enabled: bool,
    /// Publish an RS256 key and sign with it (OpenID Connect only)
    pub rsa_signing: bool,
    /// Publish an ML-DSA-65 key and sign with it (OpenID Connect only)
    pub ml_dsa_signing: bool,
    /// Serve `POST /introspect` (RFC 7662)
    pub introspection_enabled: bool,
    /// The keys a running OpenID Provider publishes; empty otherwise
    pub signing_keys: Vec<jws::PublishedKey>,
}

impl ServerConfig {
    pub fn settings(&self) -> ServerSettingsInput {
        ServerSettingsInput {
            redirect_url_override: self.redirect_url_override.clone(),
            access_token_expiry: self.access_token_expiry,
            refresh_token_expiry: self.refresh_token_expiry,
            user_based: self.user_based,
            cimd_enabled: self.cimd_enabled,
            dcr_enabled: self.dcr_enabled,
            cimd_allow_http: self.cimd_allow_http,
            cimd_allowed_hosts: self.cimd_allowed_hosts.clone(),
            mcp_enabled: self.mcp_enabled,
            public_url: self.public_url.clone(),
            oidc_enabled: self.oidc_enabled,
            rsa_signing: self.rsa_signing,
            ml_dsa_signing: self.ml_dsa_signing,
            introspection_enabled: self.introspection_enabled,
        }
    }
}

/// The editable per-server settings, saved together.
#[derive(Deserialize, specta::Type, Clone, PartialEq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ServerSettingsInput {
    pub redirect_url_override: String,
    pub access_token_expiry: i64,
    pub refresh_token_expiry: i64,
    pub user_based: bool,
    pub cimd_enabled: bool,
    pub dcr_enabled: bool,
    pub cimd_allow_http: bool,
    /// See `ServerConfig::cimd_allowed_hosts`; saved in normalized form
    pub cimd_allowed_hosts: Vec<String>,
    /// Serve the `/mcp` endpoint and its protected resource metadata
    pub mcp_enabled: bool,
    /// An http(s) origin that replaces `http://localhost:<port>` as the issuer; empty when not set
    pub public_url: String,
    /// Act as an OpenID Provider. Off, access tokens are HS256 with a secret only the server knows.
    pub oidc_enabled: bool,
    /// With OpenID Connect, at least one of the two signing algorithms is on. A client's
    /// `id_token_signed_response_alg` picks between them; RS256 is the default.
    pub rsa_signing: bool,
    pub ml_dsa_signing: bool,
    /// Serve `POST /introspect` (RFC 7662)
    pub introspection_enabled: bool,
}

struct RunningServer {
    handle: JoinHandle<()>,
    shutdown_tx: oneshot::Sender<()>,
    port: u16,
    /// The settings this instance started with; saved changes do not reach it.
    applied: ServerSettingsInput,
    /// An OpenID Provider's keys, which can be rotated while it runs
    keys: Option<Arc<jws::KeyRing>>,
}

/// Matches the expiry leeway of token verification.
const KEY_RETIRE_LEEWAY_SECS: i64 = 60;

pub struct RunningServers {
    servers: HashMap<i64, RunningServer>,
    /// Present until drop.
    runtime: Option<tokio::runtime::Runtime>,
}

impl RunningServers {
    pub fn new(runtime: tokio::runtime::Runtime) -> Self {
        Self {
            servers: HashMap::new(),
            runtime: Some(runtime),
        }
    }

    pub fn handle(&self) -> tokio::runtime::Handle {
        self.runtime.as_ref().expect("the runtime lives until drop").handle().clone()
    }

    pub fn is_running(&self, id: &i64) -> bool {
        self.servers.contains_key(id)
    }

    /// Whether a running server listens on the port.
    pub fn has_port(&self, port: u16) -> bool {
        self.servers.values().any(|server| server.port == port && !server.handle.is_finished())
    }

    /// A running OpenID Provider's keys, and how long a rotated key stays published: as long
    /// as the tokens it signed are valid, with the leeway verifiers allow.
    pub fn key_ring(&self, id: i64) -> Result<(Arc<jws::KeyRing>, i64), String> {
        let server = self.servers.get(&id).ok_or_else(|| "Start the server to rotate its keys".to_string())?;
        let keys = server
            .keys
            .clone()
            .ok_or_else(|| "This server signs with HMAC, which has no keys to rotate: turn on OpenID Connect and restart it".to_string())?;
        let retire_after = server.applied.access_token_expiry.clamp(0, MAX_TOKEN_EXPIRY_SECS) + KEY_RETIRE_LEEWAY_SECS;
        Ok((keys, retire_after))
    }

    /// The public URL a running server started with.
    pub fn applied_public_url(&self, id: i64) -> Option<&str> {
        self.servers.get(&id).map(|server| server.applied.public_url.as_str())
    }
}

impl Drop for RunningServers {
    fn drop(&mut self) {
        log::info!("Shutting down all running OAuth servers");
        for (id, server) in self.servers.drain() {
            log::info!("Stopping server id={}", id);
            let _ = server.shutdown_tx.send(());
            server.handle.abort();
        }
        // A blocking shutdown panics when the last owner is dropped by async code.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// Returns the new server's id.
pub fn create(conn: &Connection, config_name: &str, auth_server_url: &str, token_url: &str) -> Result<i64, String> {
    let config_name = config_name.trim();
    if config_name.is_empty() {
        return Err("Server name is required".to_string());
    }
    log::info!(
        "create_server_config: name={}, auth_url={}, token_url={}",
        config_name, auth_server_url, token_url
    );
    // Loopback http client IDs are on for new servers so this app's locally served client
    // metadata documents work against them. The server only listens on 127.0.0.1.
    conn.execute(
        "INSERT INTO server_configs (config_name, auth_server_url, token_url, cimd_allow_http) VALUES (?1, ?2, ?3, 1)",
        rusqlite::params![config_name, auth_server_url, token_url],
    )
    .map_err(|e| {
        log::error!("failed to insert server config: {}", e);
        e.to_string()
    })?;
    log::info!("server config inserted successfully");
    Ok(conn.last_insert_rowid())
}

pub fn get_all(conn: &Connection, running: &RunningServers) -> Result<Vec<ServerConfig>, String> {
    log::info!("get_server_configs called");
    let mut stmt = conn
        .prepare("SELECT id, config_name, auth_server_url, token_url, redirect_url_override, access_token_expiry, refresh_token_expiry, user_based, cimd_enabled, dcr_enabled, cimd_allow_http, mcp_enabled, public_url, oidc_enabled, rsa_signing, ml_dsa_signing, introspection_enabled, cimd_allowed_hosts FROM server_configs")
        .map_err(|e| {
            log::error!("failed to prepare query: {}", e);
            e.to_string()
        })?;
    let mut configs: Vec<ServerConfig> = stmt
        .query_map([], |row| {
            let auth_server_url: String = row.get(2)?;
            let port = extract_port(&auth_server_url).unwrap_or(0);
            let public_url: String = row.get(12)?;
            Ok(ServerConfig {
                id: row.get(0)?,
                config_name: row.get(1)?,
                auth_server_url,
                token_url: row.get(3)?,
                port,
                issuer_url: issuer_url(port, &public_url),
                running: false,
                restart_required: false,
                mcp_active: false,
                clients: Vec::new(),
                redirect_url_override: row.get(4)?,
                access_token_expiry: row.get(5)?,
                refresh_token_expiry: row.get(6)?,
                user_based: row.get::<_, i64>(7)? != 0,
                users: Vec::new(),
                cimd_enabled: row.get::<_, i64>(8)? != 0,
                dcr_enabled: row.get::<_, i64>(9)? != 0,
                cimd_allow_http: row.get::<_, i64>(10)? != 0,
                mcp_enabled: row.get::<_, i64>(11)? != 0,
                public_url,
                oidc_enabled: row.get::<_, i64>(13)? != 0,
                rsa_signing: row.get::<_, i64>(14)? != 0,
                ml_dsa_signing: row.get::<_, i64>(15)? != 0,
                introspection_enabled: row.get::<_, i64>(16)? != 0,
                cimd_allowed_hosts: stored_hosts(&row.get::<_, String>(17)?),
                signing_keys: Vec::new(),
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;

    let mut client_stmt = conn
        .prepare("SELECT id, client_id, client_secret, auth_server_id, client_name, redirect_uris, token_endpoint_auth_method, registration, id_token_signed_response_alg, jwks, jwks_uri FROM auth_server_clients WHERE auth_server_id = ?1 ORDER BY id ASC")
        .map_err(|e| {
            log::error!("failed to prepare client query: {}", e);
            e.to_string()
        })?;

    let mut user_stmt = conn
        .prepare("SELECT id, username, password, user_data, auth_server_id FROM server_users WHERE auth_server_id = ?1 ORDER BY id ASC")
        .map_err(|e| {
            log::error!("failed to prepare user query: {}", e);
            e.to_string()
        })?;

    for server in &mut configs {
        server.users = user_stmt
            .query_map(rusqlite::params![server.id], |row| {
                Ok(ServerUser {
                    id: row.get(0)?,
                    username: row.get(1)?,
                    password: row.get(2)?,
                    user_data: row.get(3)?,
                    auth_server_id: row.get(4)?,
                })
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        server.running = running.is_running(&server.id);
        if let Some(instance) = running.servers.get(&server.id) {
            server.restart_required = instance.applied != server.settings();
            server.mcp_active = instance.applied.mcp_enabled;
            if let Some(keys) = &instance.keys {
                server.signing_keys = keys.published(chrono::Utc::now().timestamp());
            }
        }
        let clients = client_stmt
            .query_map(rusqlite::params![server.id], |row| {
                let redirect_uris: String = row.get(5)?;
                let registration: String = row.get(7)?;
                Ok(OAuthClient {
                    id: row.get(0)?,
                    client_id: row.get(1)?,
                    client_secret: row.get(2)?,
                    auth_server_id: row.get(3)?,
                    client_name: row.get(4)?,
                    redirect_uris: serde_json::from_str(&redirect_uris).unwrap_or_default(),
                    token_endpoint_auth_method: row.get(6)?,
                    registration: Registration::from_db(&registration),
                    id_token_signed_response_alg: row.get(8)?,
                    jwks: row.get(9)?,
                    jwks_uri: row.get(10)?,
                })
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        server.clients = clients;
    }

    log::info!("get_server_configs returning {} configs", configs.len());
    Ok(configs)
}

pub fn delete(conn: &Connection, running: &mut RunningServers, id: i64) -> Result<(), String> {
    log::info!("delete_server_config: id={}", id);

    if let Some(server) = running.servers.remove(&id) {
        let _ = server.shutdown_tx.send(());
        server.handle.abort();
        log::info!("stopped running server before deletion: id={}", id);
    }

    conn.execute(
        "DELETE FROM server_configs WHERE id = ?1",
        rusqlite::params![id],
    )
    .map_err(|e| {
        log::error!("failed to delete server config: {}", e);
        e.to_string()
    })?;
    log::info!("server config deleted successfully");
    Ok(())
}

fn random_alphanumeric(len: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..len).map(|_| rng.sample(Alphanumeric) as char).collect()
}

/// Returns the new client's row id, not its OAuth `client_id`.
pub fn add_client(conn: &Connection, auth_server_id: i64) -> Result<i64, String> {
    log::info!("add_client_to_server: auth_server_id={}", auth_server_id);
    let client_id = random_alphanumeric(24);
    let client_secret = random_alphanumeric(48);

    conn.execute(
        "INSERT INTO auth_server_clients (client_id, client_secret, auth_server_id) VALUES (?1, ?2, ?3)",
        rusqlite::params![client_id, client_secret, auth_server_id],
    )
    .map_err(|e| {
        log::error!("failed to insert client: {}", e);
        e.to_string()
    })?;
    log::info!("client added successfully: client_id={}", client_id);
    Ok(conn.last_insert_rowid())
}

/// Sets the algorithm the server signs this client's tokens with; empty for the server's
/// default. An algorithm whose key is off when the server runs falls back to the default too.
pub fn set_client_signing_alg(conn: &Connection, id: i64, alg: &str) -> Result<(), String> {
    if !alg.is_empty() && jws::Algorithm::from_name(alg).is_none() {
        return Err(format!("Unsupported signing algorithm \"{}\"; use RS256 or ML-DSA-65", alg));
    }
    log::info!("set_client_signing_alg: id={}, alg={}", id, alg);
    let changed = conn
        .execute("UPDATE auth_server_clients SET id_token_signed_response_alg = ?1 WHERE id = ?2", rusqlite::params![alg, id])
        .map_err(|e| e.to_string())?;
    if changed == 0 {
        return Err(format!("There is no client with id {}", id));
    }
    Ok(())
}

/// Sets the public keys a client signs its assertions with: a JWKS, or a URL the server fetches
/// one from. At most one of them; both empty removes the keys.
pub fn set_client_keys(conn: &Connection, id: i64, jwks: &str, jwks_uri: &str) -> Result<(), String> {
    let jwks = client_assertion::normalize_jwks(jwks)?;
    let jwks_uri = match jwks_uri.trim() {
        "" => String::new(),
        uri => client_assertion::check_jwks_uri(uri, true)?.to_string(),
    };
    if !jwks.is_empty() && !jwks_uri.is_empty() {
        return Err("Give either a JWKS or a JWKS URL, not both".to_string());
    }
    log::info!("set_client_keys: id={}, jwks={}, jwks_uri={}", id, !jwks.is_empty(), !jwks_uri.is_empty());
    let changed = conn
        .execute("UPDATE auth_server_clients SET jwks = ?1, jwks_uri = ?2 WHERE id = ?3", rusqlite::params![jwks, jwks_uri, id])
        .map_err(|e| e.to_string())?;
    if changed == 0 {
        return Err(format!("There is no client with id {}", id));
    }
    Ok(())
}

/// Whether the server holds as many clients registered through `/register` as it keeps.
/// Clients added in the app do not count. Check it under the same lock as the insert.
pub fn dynamic_client_limit_reached(conn: &Connection, auth_server_id: i64) -> Result<bool, String> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM auth_server_clients WHERE auth_server_id = ?1 AND registration = ?2",
            rusqlite::params![auth_server_id, Registration::Dynamic.as_db()],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())?;
    Ok(count >= limits::MAX_DYNAMIC_CLIENTS_PER_SERVER as i64)
}

/// Credentials issued by a dynamic registration.
pub struct RegisteredClient {
    pub client_id: String,
    /// None for public clients.
    pub client_secret: Option<String>,
    pub issued_at: i64,
}

/// Stores a client registered through `POST /register`. Public and `private_key_jwt` clients get no secret.
pub fn add_dynamic_client(
    conn: &Connection,
    auth_server_id: i64,
    registration: &ClientRegistration,
) -> Result<RegisteredClient, String> {
    let client_id = random_alphanumeric(24);
    let client_secret = registration.issues_secret().then(|| random_alphanumeric(48));
    let redirect_uris = serde_json::to_string(&registration.redirect_uris).map_err(|e| e.to_string())?;
    let jwks = registration.jwks.as_ref().map(|jwks| jwks.to_string()).unwrap_or_default();

    conn.execute(
        "INSERT INTO auth_server_clients (client_id, client_secret, auth_server_id, client_name, redirect_uris, token_endpoint_auth_method, registration, id_token_signed_response_alg, jwks, jwks_uri)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        rusqlite::params![
            client_id,
            client_secret.as_deref().unwrap_or(""),
            auth_server_id,
            registration.client_name,
            redirect_uris,
            registration.token_endpoint_auth_method,
            Registration::Dynamic.as_db(),
            registration.id_token_signed_response_alg.as_deref().unwrap_or(""),
            jwks,
            registration.jwks_uri.as_deref().unwrap_or(""),
        ],
    )
    .map_err(|e| {
        log::error!("failed to insert dynamic client: {}", e);
        e.to_string()
    })?;
    log::info!("dynamic client registered: client_id={}", client_id);
    Ok(RegisteredClient { client_id, client_secret, issued_at: chrono::Utc::now().timestamp() })
}

pub fn delete_client(conn: &Connection, id: i64) -> Result<(), String> {
    log::info!("delete_client: id={}", id);
    conn.execute(
        "DELETE FROM auth_server_clients WHERE id = ?1",
        rusqlite::params![id],
    )
    .map_err(|e| {
        log::error!("failed to delete client: {}", e);
        e.to_string()
    })?;
    log::info!("client deleted successfully");
    Ok(())
}

/// Text stored for a user created without explicit user data.
pub fn default_user_data(username: &str) -> String {
    format!("example data for user {}", username)
}

fn resolve_user_data(user_data: Option<&str>, username: &str) -> String {
    match user_data {
        Some(data) if !data.trim().is_empty() => data.to_string(),
        _ => default_user_data(username),
    }
}

/// Returns the new user's id. Usernames are stored trimmed; callers looking users up must trim
/// the same way.
pub fn add_user(
    conn: &Connection,
    server_id: i64,
    username: &str,
    password: &str,
    user_data: Option<&str>,
) -> Result<i64, String> {
    insert_user(conn, server_id, username, password, user_data, false)
}

/// Creates a user from the login page. These count toward `MAX_SELF_REGISTERED_USERS_PER_SERVER`,
/// which the login page's callers can reach without credentials; users added in the app do not.
pub fn add_self_registered_user(
    conn: &Connection,
    server_id: i64,
    username: &str,
    password: &str,
    user_data: Option<&str>,
) -> Result<i64, String> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM server_users WHERE auth_server_id = ?1 AND self_registered = 1",
            rusqlite::params![server_id],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())?;
    if count >= limits::MAX_SELF_REGISTERED_USERS_PER_SERVER as i64 {
        return Err(format!(
            "This server already has {} users created from the login page, which is the most it keeps. Users added in the app do not count toward this limit: delete some of the others, or add the user in the app.",
            limits::MAX_SELF_REGISTERED_USERS_PER_SERVER
        ));
    }
    insert_user(conn, server_id, username, password, user_data, true)
}

fn insert_user(
    conn: &Connection,
    server_id: i64,
    username: &str,
    password: &str,
    user_data: Option<&str>,
    self_registered: bool,
) -> Result<i64, String> {
    let username = username.trim();
    if username.is_empty() {
        return Err("Username must not be empty".to_string());
    }
    if password.is_empty() {
        return Err("Password must not be empty".to_string());
    }
    log::info!("add_user: server_id={}, username={}", server_id, username);

    let taken: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM server_users WHERE auth_server_id = ?1 AND username = ?2",
            rusqlite::params![server_id, username],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())?;
    if taken > 0 {
        return Err(format!("User '{}' already exists on this server", username));
    }

    conn.execute(
        "INSERT INTO server_users (auth_server_id, username, password, user_data, self_registered) VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![server_id, username, password, resolve_user_data(user_data, username), self_registered],
    )
    .map_err(|e| {
        log::error!("failed to insert user: {}", e);
        e.to_string()
    })?;
    Ok(conn.last_insert_rowid())
}

pub fn update_user(conn: &Connection, id: i64, password: &str, user_data: &str) -> Result<(), String> {
    log::info!("update_user: id={}", id);
    if password.is_empty() {
        return Err("Password must not be empty".to_string());
    }
    let username: String = conn
        .query_row(
            "SELECT username FROM server_users WHERE id = ?1",
            rusqlite::params![id],
            |row| row.get(0),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => "User not found".to_string(),
            other => other.to_string(),
        })?;
    conn.execute(
        "UPDATE server_users SET password = ?1, user_data = ?2 WHERE id = ?3",
        rusqlite::params![password, resolve_user_data(Some(user_data), &username), id],
    )
    .map_err(|e| {
        log::error!("failed to update user: {}", e);
        e.to_string()
    })?;
    Ok(())
}

pub fn delete_user(conn: &Connection, id: i64) -> Result<(), String> {
    log::info!("delete_user: id={}", id);
    conn.execute("DELETE FROM server_users WHERE id = ?1", rusqlite::params![id])
        .map_err(|e| {
            log::error!("failed to delete user: {}", e);
            e.to_string()
        })?;
    Ok(())
}

pub fn verify_user(conn: &Connection, server_id: i64, username: &str, password: &str) -> Result<bool, String> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM server_users WHERE auth_server_id = ?1 AND username = ?2 AND password = ?3",
            rusqlite::params![server_id, username.trim(), password],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())?;
    Ok(count > 0)
}

/// None when the user no longer exists.
pub fn lookup_user_data(conn: &Connection, server_id: i64, username: &str) -> Result<Option<String>, String> {
    match conn.query_row(
        "SELECT user_data FROM server_users WHERE auth_server_id = ?1 AND username = ?2",
        rusqlite::params![server_id, username],
        |row| row.get(0),
    ) {
        Ok(data) => Ok(Some(data)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn validate_expiry(label: &str, seconds: i64) -> Result<(), String> {
    if (0..=MAX_TOKEN_EXPIRY_SECS).contains(&seconds) {
        Ok(())
    } else {
        Err(format!("{} must be between 0 and {} seconds", label, MAX_TOKEN_EXPIRY_SECS))
    }
}

fn validate_redirect_override(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Ok(());
    }
    match reqwest::Url::parse(value) {
        Ok(url) if matches!(url.scheme(), "http" | "https") && url.has_host() => Ok(()),
        _ => Err("Redirect URL override must be an absolute http(s) URL".to_string()),
    }
}

/// The public URL as stored: empty, or an http(s) origin with no trailing slash. A path
/// is rejected because RFC 8414 and RFC 9728 insert the well-known segment between the host
/// and the path, which a proxy forwarding a path prefix to this server cannot serve.
pub(crate) fn normalize_public_url(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    let invalid = || {
        "Public URL must be an http(s) origin such as https://example.ngrok.app, with no path, query, or fragment".to_string()
    };
    let url = reqwest::Url::parse(value).map_err(|_| invalid())?;
    let origin = url.origin().ascii_serialization();
    // Anything beyond the origin (credentials, a path, `?`, `#`) makes the serialization longer.
    if !matches!(url.scheme(), "http" | "https") || url.as_str() != format!("{}/", origin) {
        return Err(invalid());
    }
    Ok(origin)
}

/// The issuer a server advertises and puts in its tokens.
pub(crate) fn issuer_url(port: u16, public_url: &str) -> String {
    if public_url.is_empty() {
        format!("http://localhost:{}", port)
    } else {
        public_url.to_string()
    }
}

/// The token endpoint a server advertises. With a public URL, clients must reach it through
/// that origin too, so the saved loopback token URL no longer applies.
pub(crate) fn advertised_token_url(token_url: &str, public_url: &str) -> String {
    if public_url.is_empty() {
        token_url.to_string()
    } else {
        format!("{}/token", public_url)
    }
}

/// The saved list. An unreadable value counts as an empty list, which allows less.
fn stored_hosts(json: &str) -> Vec<String> {
    serde_json::from_str(json).unwrap_or_default()
}

pub fn update_settings(conn: &Connection, id: i64, settings: &ServerSettingsInput) -> Result<(), String> {
    let redirect_url_override = settings.redirect_url_override.trim();
    validate_redirect_override(redirect_url_override)?;
    let public_url = normalize_public_url(&settings.public_url)?;
    let allowed_hosts = cimd::normalize_allowed_hosts(&settings.cimd_allowed_hosts)?;
    validate_expiry("Access token expiry", settings.access_token_expiry)?;
    validate_expiry("Refresh token expiry", settings.refresh_token_expiry)?;
    if settings.oidc_enabled && !settings.rsa_signing && !settings.ml_dsa_signing {
        return Err("An OpenID Connect server needs at least one signing algorithm: turn on RS256 or ML-DSA-65".to_string());
    }
    log::info!(
        "update_server_settings: id={}, redirect_override={}, access_expiry={}, refresh_expiry={}, user_based={}, cimd={}, dcr={}, cimd_allow_http={}, mcp={}, public_url={}, oidc={}, rsa={}, ml_dsa={}, introspection={}, cimd_allowed_hosts={}",
        id,
        redirect_url_override,
        settings.access_token_expiry,
        settings.refresh_token_expiry,
        settings.user_based,
        settings.cimd_enabled,
        settings.dcr_enabled,
        settings.cimd_allow_http,
        settings.mcp_enabled,
        public_url,
        settings.oidc_enabled,
        settings.rsa_signing,
        settings.ml_dsa_signing,
        settings.introspection_enabled,
        allowed_hosts.len()
    );
    conn.execute(
        "UPDATE server_configs SET redirect_url_override = ?1, access_token_expiry = ?2, refresh_token_expiry = ?3, user_based = ?4,
         cimd_enabled = ?5, dcr_enabled = ?6, cimd_allow_http = ?7, mcp_enabled = ?8, public_url = ?9,
         oidc_enabled = ?10, rsa_signing = ?11, ml_dsa_signing = ?12, introspection_enabled = ?13, cimd_allowed_hosts = ?14 WHERE id = ?15",
        rusqlite::params![
            redirect_url_override,
            settings.access_token_expiry,
            settings.refresh_token_expiry,
            settings.user_based as i64,
            settings.cimd_enabled as i64,
            settings.dcr_enabled as i64,
            settings.cimd_allow_http as i64,
            settings.mcp_enabled as i64,
            public_url,
            settings.oidc_enabled as i64,
            settings.rsa_signing as i64,
            settings.ml_dsa_signing as i64,
            settings.introspection_enabled as i64,
            serde_json::to_string(&allowed_hosts).map_err(|e| e.to_string())?,
            id
        ],
    )
    .map_err(|e| {
        log::error!("failed to update server settings: {}", e);
        e.to_string()
    })?;
    log::info!("server settings updated successfully");
    Ok(())
}

/// `conn` is the locked connection of `db`, which the server keeps for its requests.
pub fn start(
    db: &Arc<Mutex<Connection>>,
    conn: &Connection,
    running: &mut RunningServers,
    id: i64,
    app_handle: Option<tauri::AppHandle>,
    request_log: &RequestLog,
) -> Result<(), String> {
    log::info!("start_server: id={}", id);

    if running.is_running(&id) {
        return Err("Server is already running".to_string());
    }

    let (auth_server_url, token_url, applied) = conn
        .query_row(
            "SELECT auth_server_url, token_url, redirect_url_override, access_token_expiry, refresh_token_expiry, user_based, cimd_enabled, dcr_enabled, cimd_allow_http, mcp_enabled, public_url, oidc_enabled, rsa_signing, ml_dsa_signing, introspection_enabled, cimd_allowed_hosts FROM server_configs WHERE id = ?1",
            rusqlite::params![id],
            |row| {
                let flag = |index: usize| row.get::<_, i64>(index).map(|value| value != 0);
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    ServerSettingsInput {
                        redirect_url_override: row.get(2)?,
                        access_token_expiry: row.get(3)?,
                        refresh_token_expiry: row.get(4)?,
                        user_based: flag(5)?,
                        cimd_enabled: flag(6)?,
                        dcr_enabled: flag(7)?,
                        cimd_allow_http: flag(8)?,
                        mcp_enabled: flag(9)?,
                        public_url: row.get(10)?,
                        oidc_enabled: flag(11)?,
                        rsa_signing: flag(12)?,
                        ml_dsa_signing: flag(13)?,
                        introspection_enabled: flag(14)?,
                        cimd_allowed_hosts: stored_hosts(&row.get::<_, String>(15)?),
                    },
                ))
            },
        )
        .map_err(|e| e.to_string())?;

    let port = extract_port(&auth_server_url)?;
    let key_ring = if applied.oidc_enabled {
        Some(Arc::new(jws::KeyRing::generate(applied.rsa_signing, applied.ml_dsa_signing)?))
    } else {
        None
    };
    let keys = if let Some(ring) = &key_ring {
        oauth_server::TokenKeys::Asymmetric(Arc::clone(ring))
    } else {
        let mut rng = rand::thread_rng();
        oauth_server::TokenKeys::Hmac((0..32).map(|_| rng.gen::<u8>()).collect())
    };
    let redirect_url_override = applied.redirect_url_override.clone();
    let public_url = applied.public_url.clone();

    let server_state = oauth_server::ServerState {
        db: Arc::clone(db),
        server_id: id,
        port,
        issuer_url: issuer_url(port, &public_url),
        token_url: advertised_token_url(&token_url, &public_url),
        auth_codes: Arc::new(Mutex::new(HashMap::new())),
        refresh_tokens: Arc::new(Mutex::new(HashMap::new())),
        redirect_url_override: if redirect_url_override.is_empty() { None } else { Some(redirect_url_override) },
        // Rows saved before expiries were validated can hold values outside the range.
        access_token_expiry: applied.access_token_expiry.clamp(0, MAX_TOKEN_EXPIRY_SECS) as u64,
        refresh_token_expiry: applied.refresh_token_expiry.clamp(0, MAX_TOKEN_EXPIRY_SECS) as u64,
        user_based: applied.user_based,
        cimd_enabled: applied.cimd_enabled,
        dcr_enabled: applied.dcr_enabled,
        cimd_allow_http: applied.cimd_allow_http,
        mcp_enabled: applied.mcp_enabled,
        introspection_enabled: applied.introspection_enabled,
        cimd_cache: Default::default(),
        jwks_cache: Default::default(),
        assertion_jtis: Default::default(),
        http: crate::cimd::http_client(),
        cimd_fetch: crate::cimd::FetchPolicy::new(&public_url, &applied.cimd_allowed_hosts),
        keys,
        app_handle,
        request_log: request_log.clone(),
    };

    let router = oauth_server::build_router(server_state);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    // Bind before spawning so a port conflict is reported to the caller
    // instead of being logged from inside the task after "success".
    let listener = running
        .handle()
        .block_on(tokio::net::TcpListener::bind(("127.0.0.1", port)))
        .map_err(|e| format!("Failed to bind 127.0.0.1:{}: {}", port, e))?;

    let handle = running.handle().spawn(async move {
        log::info!("Starting OAuth server on 127.0.0.1:{}", port);
        if let Err(e) = axum::serve(listener, router)
            .with_graceful_shutdown(async { let _ = shutdown_rx.await; })
            .await
        {
            log::error!("OAuth server error: {}", e);
        }
    });

    running.servers.insert(id, RunningServer { handle, shutdown_tx, port, applied, keys: key_ring });
    log::info!("server started on port {}", port);
    Ok(())
}

/// A server that was told to stop and has not finished its open requests.
#[must_use]
pub struct StoppingServer {
    id: i64,
    handle: JoinHandle<()>,
    runtime: tokio::runtime::Handle,
}

impl StoppingServer {
    /// Returns once the port is free. Open requests get a moment to finish. Callers hold no
    /// locks: an open request may need the database before it can finish.
    pub fn wait(self) {
        self.wait_at_most(STOP_TIMEOUT);
    }

    fn wait_at_most(mut self, limit: std::time::Duration) {
        self.runtime.block_on(async {
            if tokio::time::timeout(limit, &mut self.handle).await.is_err() {
                log::warn!("server did not finish its open requests: id={}", self.id);
                self.handle.abort();
                let _ = (&mut self.handle).await;
            }
        });
        log::info!("server stopped: id={}", self.id);
    }
}

pub fn begin_stop(running: &mut RunningServers, id: i64) -> Result<StoppingServer, String> {
    log::info!("stop_server: id={}", id);
    let server = running.servers.remove(&id).ok_or("Server is not running")?;
    // Signal graceful shutdown so the TCP listener is released
    let _ = server.shutdown_tx.send(());
    Ok(StoppingServer { id, handle: server.handle, runtime: running.handle() })
}

/// The name of a configured server on `port`, for explaining why nothing answers there.
pub fn server_name_on_port(conn: &Connection, port: u16) -> Result<Option<String>, String> {
    let mut stmt = conn
        .prepare("SELECT config_name, auth_server_url FROM server_configs ORDER BY id ASC")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().find(|(_, url)| extract_port(url) == Ok(port)).map(|(name, _)| name))
}

#[derive(Clone, Copy)]
struct CimdAccess {
    enabled: bool,
    allow_http: bool,
}

fn restart_or_enable(saved: bool, setting: &str) -> String {
    if saved {
        "The setting is saved, so restart the server.".to_string()
    } else {
        format!("Turn on \"{}\" in its settings, save, and restart it.", setting)
    }
}

fn cimd_problem(name: &str, applied: CimdAccess, saved: CimdAccess, client_id: &str) -> Option<String> {
    let setting_label = "Client ID metadata documents";
    let is_document = |allow_http| matches!(cimd::classify_client_id(client_id, allow_http), ClientIdKind::MetadataDocument(_));
    if !is_document(true) {
        return None;
    }
    if !applied.enabled {
        return Some(format!(
            "Server \"{}\" is not accepting client metadata documents. {}",
            name,
            restart_or_enable(saved.enabled, setting_label)
        ));
    }
    (!is_document(applied.allow_http)).then(|| {
        format!(
            "Server \"{}\" does not accept this http client ID URL. {}",
            name,
            restart_or_enable(saved.allow_http, "Allow http client ID URLs on localhost")
        )
    })
}

/// Why the running server on `port` will refuse this client metadata document URL, if it will.
/// Checked before opening a browser, where the refusal could not reach this app.
pub fn local_cimd_problem(conn: &Connection, running: &RunningServers, port: u16, client_id: &str) -> Result<Option<String>, String> {
    let Some((id, server)) = running.servers.iter().find(|(_, server)| server.port == port) else {
        return Ok(None);
    };
    let (name, enabled, allow_http) = conn
        .query_row(
            "SELECT config_name, cimd_enabled, cimd_allow_http FROM server_configs WHERE id = ?1",
            rusqlite::params![id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? != 0, row.get::<_, i64>(2)? != 0)),
        )
        .map_err(|e| e.to_string())?;
    let applied = CimdAccess { enabled: server.applied.cimd_enabled, allow_http: server.applied.cimd_allow_http };
    Ok(cimd_problem(&name, applied, CimdAccess { enabled, allow_http }, client_id))
}

pub(crate) fn extract_port(url: &str) -> Result<u16, String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or_else(|| format!("Server URL '{}' must start with http:// or https://", url))?;
    let host_port = rest.split('/').next().unwrap_or("");
    let (_, port) = host_port
        .rsplit_once(':')
        .ok_or_else(|| format!("Server URL '{}' does not contain a port", url))?;
    port.parse()
        .map_err(|e| format!("Invalid port in server URL '{}': {}", url, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    fn test_runtime() -> RunningServers {
        RunningServers::new(tokio::runtime::Runtime::new().expect("create runtime"))
    }

    fn settings(redirect: &str, access: i64, refresh: i64, user_based: bool) -> ServerSettingsInput {
        ServerSettingsInput {
            redirect_url_override: redirect.to_string(),
            access_token_expiry: access,
            refresh_token_expiry: refresh,
            user_based,
            cimd_enabled: true,
            dcr_enabled: true,
            cimd_allow_http: false,
            cimd_allowed_hosts: Vec::new(),
            mcp_enabled: false,
            public_url: String::new(),
            oidc_enabled: false,
            rsa_signing: true,
            ml_dsa_signing: false,
            introspection_enabled: true,
        }
    }

    fn insert_running(running: &mut RunningServers, id: i64, port: u16, applied: ServerSettingsInput) {
        let handle = running.handle().spawn(async {});
        let (shutdown_tx, _) = oneshot::channel();
        running.servers.insert(id, RunningServer { handle, shutdown_tx, port, applied, keys: None });
    }

    #[test]
    fn a_clients_signing_algorithm_can_be_set_and_cleared() {
        let conn = db::open_test_connection();
        let running = test_runtime();
        let server = create(&conn, "s", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        let client = add_client(&conn, server).unwrap();
        let alg = |conn: &Connection| get_all(conn, &running).unwrap()[0].clients[0].id_token_signed_response_alg.clone();
        set_client_signing_alg(&conn, client, "ML-DSA-65").unwrap();
        assert_eq!(alg(&conn), "ML-DSA-65");
        set_client_signing_alg(&conn, client, "").unwrap();
        assert_eq!(alg(&conn), "");
        assert!(set_client_signing_alg(&conn, client, "HS256").is_err_and(|e| e.contains("Unsupported")));
        assert!(set_client_signing_alg(&conn, client + 1, "RS256").is_err_and(|e| e.contains("no client")));
    }

    #[test]
    fn keys_rotate_only_on_a_running_openid_provider() {
        let mut running = test_runtime();
        assert!(running.key_ring(1).is_err_and(|e| e.contains("Start the server")));
        insert_running(&mut running, 1, 9501, settings("", 600, 0, false));
        assert!(running.key_ring(1).is_err());
        let handle = running.handle().spawn(async {});
        let (shutdown_tx, _) = oneshot::channel();
        let keys = crate::jws::test_keys::both();
        running.servers.insert(2, RunningServer { handle, shutdown_tx, port: 9502, applied: settings("", 600, 0, false), keys: Some(keys.clone()) });
        let (ring, retire_after) = running.key_ring(2).unwrap();
        assert!(Arc::ptr_eq(&ring, &keys));
        assert_eq!(retire_after, 600 + KEY_RETIRE_LEEWAY_SECS);
    }

    #[test]
    fn creating_servers_clients_and_users_returns_their_ids() {
        let conn = crate::db::open_test_connection();
        let running = RunningServers::new(tokio::runtime::Runtime::new().unwrap());
        create(&conn, "first", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        let server = create(&conn, "second", "http://localhost:9501", "http://localhost:9501/token").unwrap();
        add_client(&conn, server).unwrap();
        let client = add_client(&conn, server).unwrap();
        add_user(&conn, server, "alice", "pw", None).unwrap();
        let user = add_user(&conn, server, "bob", "pw", None).unwrap();

        let servers = get_all(&conn, &running).unwrap();
        let found = servers.iter().find(|s| s.config_name == "second").unwrap();
        assert_eq!(found.id, server);
        assert_eq!(found.clients.last().unwrap().id, client);
        assert_eq!(found.users.iter().find(|u| u.username == "bob").unwrap().id, user);
    }

    #[test]
    fn create_requires_a_name_and_allows_loopback_http_client_ids() {
        let conn = db::open_test_connection();
        assert!(create(&conn, "   ", "http://localhost:9500", "http://localhost:9500/token").is_err());
        create(&conn, "  named  ", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        let server = get_all(&conn, &test_runtime()).unwrap().remove(0);
        assert_eq!(server.config_name, "named");
        assert!(server.cimd_allow_http);
    }

    #[test]
    fn update_settings_rejects_invalid_values() {
        let conn = db::open_test_connection();
        create(&conn, "server", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        for bad in [settings("", -5, 60, false), settings("", 60, -1, false), settings("", MAX_TOKEN_EXPIRY_SECS + 1, 60, false), settings("not a url", 60, 60, false), settings("ftp://host/cb", 60, 60, false)] {
            assert!(update_settings(&conn, 1, &bad).is_err(), "{bad:?}");
        }
        update_settings(&conn, 1, &settings(" http://localhost:1/cb ", 0, 60, false)).unwrap();
        let server = get_all(&conn, &test_runtime()).unwrap().remove(0);
        assert_eq!(server.redirect_url_override, "http://localhost:1/cb");
        assert_eq!(server.access_token_expiry, 0);
    }

    #[test]
    fn running_server_reports_settings_it_has_not_applied() {
        let conn = db::open_test_connection();
        create(&conn, "server", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        let mut running = test_runtime();
        let stored = get_all(&conn, &running).unwrap().remove(0).settings();
        insert_running(&mut running, 1, 9500, stored.clone());
        let server = get_all(&conn, &running).unwrap().remove(0);
        assert!(!server.restart_required && !server.mcp_active);

        update_settings(&conn, 1, &ServerSettingsInput { mcp_enabled: true, ..stored }).unwrap();
        let server = get_all(&conn, &running).unwrap().remove(0);
        assert!(server.restart_required && server.mcp_enabled && !server.mcp_active);
    }

    #[test]
    fn running_server_reports_a_public_url_it_has_not_applied() {
        let conn = db::open_test_connection();
        create(&conn, "server", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        let mut running = test_runtime();
        let stored = get_all(&conn, &running).unwrap().remove(0).settings();
        insert_running(&mut running, 1, 9500, stored.clone());

        let public = ServerSettingsInput { public_url: "https://tunnel.example".to_string(), ..stored.clone() };
        update_settings(&conn, 1, &public).unwrap();
        assert!(get_all(&conn, &running).unwrap().remove(0).restart_required);

        update_settings(&conn, 1, &stored).unwrap();
        assert!(!get_all(&conn, &running).unwrap().remove(0).restart_required);
    }

    #[test]
    fn allowed_client_id_hosts_are_saved_normalized() {
        let conn = db::open_test_connection();
        let running = test_runtime();
        let id = server_with_id(&conn, &running);
        assert!(get_all(&conn, &running).unwrap()[0].cimd_allowed_hosts.is_empty());

        let mut input = settings("", 3600, 86400, false);
        input.cimd_allowed_hosts = vec!["Intranet.Example".to_string(), "::1".to_string(), "intranet.example".to_string(), "10.0.0.5:8443".to_string()];
        update_settings(&conn, id, &input).unwrap();
        let config = &get_all(&conn, &running).unwrap()[0];
        assert_eq!(config.cimd_allowed_hosts, ["intranet.example", "[::1]", "10.0.0.5:8443"]);
        assert_eq!(config.settings().cimd_allowed_hosts, config.cimd_allowed_hosts);
    }

    #[test]
    fn invalid_allowed_client_id_hosts_change_nothing() {
        let conn = db::open_test_connection();
        let running = test_runtime();
        let id = server_with_id(&conn, &running);
        for bad in [vec!["https://x.example".to_string()], vec!["*.example".to_string()], vec![String::new()], (0..33).map(|n| format!("h{n}.example")).collect()] {
            let mut input = settings("", 7200, 86400, false);
            input.cimd_allowed_hosts = bad;
            assert!(update_settings(&conn, id, &input).is_err());
        }
        assert_eq!(get_all(&conn, &running).unwrap()[0].access_token_expiry, 3600);
    }

    #[test]
    fn running_server_reports_allowed_client_id_hosts_it_has_not_applied() {
        let conn = db::open_test_connection();
        create(&conn, "server", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        let mut running = test_runtime();
        let stored = get_all(&conn, &running).unwrap().remove(0).settings();
        insert_running(&mut running, 1, 9500, stored.clone());

        let listed = ServerSettingsInput { cimd_allowed_hosts: vec!["10.0.0.5".to_string()], ..stored.clone() };
        update_settings(&conn, 1, &listed).unwrap();
        assert!(get_all(&conn, &running).unwrap().remove(0).restart_required);

        update_settings(&conn, 1, &stored).unwrap();
        assert!(!get_all(&conn, &running).unwrap().remove(0).restart_required);
    }

    #[test]
    fn an_unreadable_saved_list_allows_nothing() {
        assert_eq!(stored_hosts("not json"), Vec::<String>::new());
        assert_eq!(stored_hosts("[\"a.example\"]"), ["a.example"]);
    }

    #[test]
    fn public_url_accepts_http_origins_and_stores_them_canonically() {
        for (input, stored) in [
            ("", ""),
            ("   ", ""),
            ("https://unused-kazuko-flukier.ngrok-free.dev", "https://unused-kazuko-flukier.ngrok-free.dev"),
            (" https://tunnel.example/ ", "https://tunnel.example"),
            ("http://tunnel.example:8080", "http://tunnel.example:8080"),
            ("HTTPS://Tunnel.Example:443/", "https://tunnel.example"),
            ("http://[::1]:9500", "http://[::1]:9500"),
        ] {
            assert_eq!(normalize_public_url(input).as_deref(), Ok(stored), "{input}");
        }
    }

    #[test]
    fn public_url_rejects_anything_but_an_http_origin() {
        for input in [
            "tunnel.example",
            "not a url",
            "ftp://tunnel.example",
            "https://tunnel.example/oauth",
            "https://tunnel.example//",
            "https://tunnel.example?x=1",
            "https://tunnel.example/?",
            "https://tunnel.example#top",
            "https://user:pw@tunnel.example",
        ] {
            assert!(normalize_public_url(input).is_err(), "{input}");
        }
    }

    #[test]
    fn public_url_replaces_the_loopback_issuer_and_token_endpoint() {
        assert_eq!(issuer_url(9500, ""), "http://localhost:9500");
        assert_eq!(advertised_token_url("http://localhost:9500/token", ""), "http://localhost:9500/token");
        assert_eq!(issuer_url(9500, "https://tunnel.example"), "https://tunnel.example");
        assert_eq!(advertised_token_url("http://localhost:9500/token", "https://tunnel.example"), "https://tunnel.example/token");
    }

    #[test]
    fn update_settings_validates_and_stores_the_public_url() {
        let conn = db::open_test_connection();
        let running = test_runtime();
        let id = server_with_id(&conn, &running);

        let with_url = |url: &str| ServerSettingsInput { public_url: url.to_string(), ..settings("", 3600, 86400, false) };
        let err = update_settings(&conn, id, &with_url("https://tunnel.example/path")).unwrap_err();
        assert!(err.contains("Public URL"), "{err}");
        assert_eq!(get_all(&conn, &running).unwrap()[0].public_url, "");

        update_settings(&conn, id, &with_url(" https://Tunnel.example/ ")).unwrap();
        let server = &get_all(&conn, &running).unwrap()[0];
        assert_eq!(server.public_url, "https://tunnel.example");
        assert_eq!(server.issuer_url, "https://tunnel.example");
        assert_eq!(server.token_url, "http://localhost:9500/token");

        update_settings(&conn, id, &with_url("")).unwrap();
        let server = &get_all(&conn, &running).unwrap()[0];
        assert_eq!(server.public_url, "");
        assert_eq!(server.issuer_url, "http://localhost:9500");
    }

    #[test]
    fn stopped_server_never_needs_a_restart() {
        let conn = db::open_test_connection();
        create(&conn, "server", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        update_settings(&conn, 1, &settings("", 60, 60, true)).unwrap();
        assert!(!get_all(&conn, &test_runtime()).unwrap().remove(0).restart_required);
    }

    #[test]
    fn server_name_on_port_matches_the_configured_port() {
        let conn = db::open_test_connection();
        create(&conn, "server", "http://localhost:9500/authorize", "http://localhost:9500/token").unwrap();
        assert_eq!(server_name_on_port(&conn, 9500).unwrap().as_deref(), Some("server"));
        assert_eq!(server_name_on_port(&conn, 9501).unwrap(), None);
    }

    #[test]
    fn local_cimd_problem_explains_the_setting_to_change() {
        let conn = db::open_test_connection();
        create(&conn, "server", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        let client_id = "http://127.0.0.1:5757/client-metadata/1";
        let mut running = test_runtime();
        assert_eq!(local_cimd_problem(&conn, &running, 9500, client_id).unwrap(), None);

        // The saved setting is on, but this instance started with it off.
        insert_running(&mut running, 1, 9500, settings("", 60, 60, false));
        let problem = local_cimd_problem(&conn, &running, 9500, client_id).unwrap().unwrap();
        assert!(problem.contains("restart the server"), "{problem}");

        update_settings(&conn, 1, &settings("", 60, 60, false)).unwrap();
        let problem = local_cimd_problem(&conn, &running, 9500, client_id).unwrap().unwrap();
        assert!(problem.contains("Allow http client ID URLs on localhost"), "{problem}");
        assert_eq!(local_cimd_problem(&conn, &running, 9500, "https://client.example/doc").unwrap(), None);
    }

    #[test]
    fn extract_port_parses_valid_urls() {
        assert_eq!(extract_port("http://localhost:9500"), Ok(9500));
        assert_eq!(extract_port("https://example.com:1234/path"), Ok(1234));
        assert_eq!(extract_port("http://localhost:9500/authorize"), Ok(9500));
    }

    #[test]
    fn extract_port_rejects_missing_scheme() {
        assert!(extract_port("localhost:9500").is_err());
        assert!(extract_port("ftp://localhost:9500").is_err());
    }

    #[test]
    fn extract_port_rejects_missing_or_invalid_port() {
        assert!(extract_port("http://localhost").is_err());
        assert!(extract_port("http://localhost:abc").is_err());
        assert!(extract_port("http://localhost:99999").is_err());
    }

    #[test]
    fn create_and_get_all_roundtrip() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();

        create(&conn, "my server", "http://localhost:9500", "http://localhost:9500/token").unwrap();

        let configs = get_all(&conn, &running).unwrap();
        assert_eq!(configs.len(), 1);
        let config = &configs[0];
        assert_eq!(config.config_name, "my server");
        assert_eq!(config.auth_server_url, "http://localhost:9500");
        assert_eq!(config.token_url, "http://localhost:9500/token");
        assert_eq!(config.port, 9500);
        assert_eq!(config.issuer_url, "http://localhost:9500");
        assert!(!config.running);
        assert!(config.clients.is_empty());
        assert_eq!(config.redirect_url_override, "");
        assert_eq!(config.access_token_expiry, 3600);
        assert_eq!(config.refresh_token_expiry, 86400);
        assert!(!config.user_based);
        assert!(config.users.is_empty());
        assert!(config.cimd_enabled);
        assert!(config.dcr_enabled);
        assert!(config.cimd_allow_http);
        assert!(!config.mcp_enabled);
        assert_eq!(config.public_url, "");
        assert!(config.introspection_enabled);
    }

    #[test]
    fn client_metadata_settings_roundtrip() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();
        let id = server_with_id(&conn, &running);

        let mut input = settings("", 3600, 86400, false);
        input.cimd_enabled = false;
        input.dcr_enabled = false;
        input.cimd_allow_http = true;
        input.mcp_enabled = true;
        input.introspection_enabled = false;
        update_settings(&conn, id, &input).unwrap();

        let config = &get_all(&conn, &running).unwrap()[0];
        assert!(!config.cimd_enabled);
        assert!(!config.dcr_enabled);
        assert!(config.cimd_allow_http);
        assert!(config.mcp_enabled);
        assert!(!config.introspection_enabled);
    }

    fn registration(method: &str) -> ClientRegistration {
        ClientRegistration {
            client_name: "Dyn".to_string(),
            redirect_uris: vec!["http://localhost:3000/cb".to_string()],
            grant_types: vec!["authorization_code".to_string()],
            response_types: vec!["code".to_string()],
            token_endpoint_auth_method: method.to_string(),
            scope: None,
            id_token_signed_response_alg: None,
            jwks: None,
            jwks_uri: None,
        }
    }

    #[test]
    fn manual_clients_are_reported_as_manual_without_redirect_uris() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();
        let id = server_with_id(&conn, &running);
        add_client(&conn, id).unwrap();

        let client = &get_all(&conn, &running).unwrap()[0].clients[0];
        assert_eq!(client.registration, Registration::Manual);
        assert!(client.redirect_uris.is_empty());
        assert_eq!(client.client_name, "");
    }

    #[test]
    fn dynamic_confidential_client_gets_a_secret_and_is_persisted() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();
        let id = server_with_id(&conn, &running);

        let issued = add_dynamic_client(&conn, id, &registration("client_secret_post")).unwrap();
        assert_eq!(issued.client_id.len(), 24);
        assert_eq!(issued.client_secret.as_deref().map(str::len), Some(48));

        let client = &get_all(&conn, &running).unwrap()[0].clients[0];
        assert_eq!(client.client_id, issued.client_id);
        assert_eq!(client.client_secret, issued.client_secret.unwrap());
        assert_eq!(client.registration, Registration::Dynamic);
        assert_eq!(client.client_name, "Dyn");
        assert_eq!(client.redirect_uris, vec!["http://localhost:3000/cb"]);
        assert_eq!(client.token_endpoint_auth_method, "client_secret_post");
    }

    #[test]
    fn dynamic_public_client_has_no_secret() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();
        let id = server_with_id(&conn, &running);

        let issued = add_dynamic_client(&conn, id, &registration("none")).unwrap();
        assert_eq!(issued.client_secret, None);
        let client = &get_all(&conn, &running).unwrap()[0].clients[0];
        assert_eq!(client.client_secret, "");
        assert_eq!(client.token_endpoint_auth_method, "none");
    }

    #[test]
    fn get_all_reports_port_zero_for_unparseable_url() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();

        create(&conn, "bad url", "not-a-url", "not-a-url/token").unwrap();

        let configs = get_all(&conn, &running).unwrap();
        assert_eq!(configs[0].port, 0);
    }

    #[test]
    fn delete_removes_config() {
        let conn = crate::db::open_test_connection();
        let mut running = test_runtime();

        create(&conn, "doomed", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        let id = get_all(&conn, &running).unwrap()[0].id;

        delete(&conn, &mut running, id).unwrap();
        assert!(get_all(&conn, &running).unwrap().is_empty());
    }

    #[test]
    fn add_client_generates_wellformed_credentials() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();

        create(&conn, "server", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        let server_id = get_all(&conn, &running).unwrap()[0].id;

        add_client(&conn, server_id).unwrap();

        let configs = get_all(&conn, &running).unwrap();
        assert_eq!(configs[0].clients.len(), 1);
        let client = &configs[0].clients[0];
        assert_eq!(client.auth_server_id, server_id);
        assert_eq!(client.client_id.len(), 24);
        assert_eq!(client.client_secret.len(), 48);
        assert!(client.client_id.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(client.client_secret.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn delete_client_removes_row() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();

        create(&conn, "server", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        let server_id = get_all(&conn, &running).unwrap()[0].id;
        add_client(&conn, server_id).unwrap();
        let client_db_id = get_all(&conn, &running).unwrap()[0].clients[0].id;

        delete_client(&conn, client_db_id).unwrap();
        assert!(get_all(&conn, &running).unwrap()[0].clients.is_empty());
    }

    #[test]
    fn update_settings_roundtrip() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();

        create(&conn, "server", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        let id = get_all(&conn, &running).unwrap()[0].id;

        update_settings(&conn, id, &settings("http://localhost:8080/cb", 120, 7200, true)).unwrap();

        let config = &get_all(&conn, &running).unwrap()[0];
        assert_eq!(config.redirect_url_override, "http://localhost:8080/cb");
        assert_eq!(config.access_token_expiry, 120);
        assert_eq!(config.refresh_token_expiry, 7200);
        assert!(config.user_based);

        update_settings(&conn, id, &settings("", 120, 7200, false)).unwrap();
        assert!(!get_all(&conn, &running).unwrap()[0].user_based);
    }

    fn server_with_id(conn: &Connection, running: &RunningServers) -> i64 {
        create(conn, "server", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        get_all(conn, running).unwrap().last().unwrap().id
    }

    #[test]
    fn add_user_defaults_user_data_when_empty() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();
        let id = server_with_id(&conn, &running);

        add_user(&conn, id, "alice", "pw", None).unwrap();
        add_user(&conn, id, "bob", "pw", Some("  ")).unwrap();
        add_user(&conn, id, "carol", "pw", Some("custom")).unwrap();

        let users = &get_all(&conn, &running).unwrap()[0].users;
        assert_eq!(users.len(), 3);
        assert_eq!(users[0].username, "alice");
        assert_eq!(users[0].password, "pw");
        assert_eq!(users[0].user_data, "example data for user alice");
        assert_eq!(users[0].auth_server_id, id);
        assert_eq!(users[1].user_data, "example data for user bob");
        assert_eq!(users[2].user_data, "custom");
    }

    #[test]
    fn add_user_rejects_duplicates_per_server_only() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();
        let first = server_with_id(&conn, &running);
        let second = server_with_id(&conn, &running);

        add_user(&conn, first, "alice", "pw", None).unwrap();
        let err = add_user(&conn, first, " alice ", "other", None).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        add_user(&conn, second, "alice", "pw", None).unwrap();
    }

    #[test]
    fn add_user_rejects_empty_username_and_password() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();
        let id = server_with_id(&conn, &running);

        assert!(add_user(&conn, id, "", "pw", None).is_err());
        assert!(add_user(&conn, id, "   ", "pw", None).is_err());
        assert!(add_user(&conn, id, "alice", "", None).is_err());
        assert!(get_all(&conn, &running).unwrap()[0].users.is_empty());
    }

    #[test]
    fn update_user_changes_password_and_data() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();
        let id = server_with_id(&conn, &running);
        add_user(&conn, id, "alice", "pw", None).unwrap();
        let user_id = get_all(&conn, &running).unwrap()[0].users[0].id;

        update_user(&conn, user_id, "new-pw", "new data").unwrap();
        let user = &get_all(&conn, &running).unwrap()[0].users[0];
        assert_eq!(user.password, "new-pw");
        assert_eq!(user.user_data, "new data");

        update_user(&conn, user_id, "new-pw", "").unwrap();
        assert_eq!(
            get_all(&conn, &running).unwrap()[0].users[0].user_data,
            "example data for user alice"
        );
        assert!(update_user(&conn, user_id, "", "x").is_err());
        assert!(update_user(&conn, user_id + 100, "pw", "x").is_err());
    }

    #[test]
    fn delete_user_removes_row() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();
        let id = server_with_id(&conn, &running);
        add_user(&conn, id, "alice", "pw", None).unwrap();
        let user_id = get_all(&conn, &running).unwrap()[0].users[0].id;

        delete_user(&conn, user_id).unwrap();
        assert!(get_all(&conn, &running).unwrap()[0].users.is_empty());
    }

    #[test]
    fn users_survive_switching_user_based_off() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();
        let id = server_with_id(&conn, &running);
        add_user(&conn, id, "alice", "pw", None).unwrap();

        update_settings(&conn, id, &settings("", 3600, 86400, true)).unwrap();
        update_settings(&conn, id, &settings("", 3600, 86400, false)).unwrap();
        assert_eq!(get_all(&conn, &running).unwrap()[0].users.len(), 1);
    }

    #[test]
    fn verify_user_and_lookup_user_data() {
        let conn = crate::db::open_test_connection();
        let running = test_runtime();
        let id = server_with_id(&conn, &running);
        let other = server_with_id(&conn, &running);
        add_user(&conn, id, "alice", "pw", Some("data")).unwrap();

        assert!(verify_user(&conn, id, "alice", "pw").unwrap());
        assert!(verify_user(&conn, id, " alice ", "pw").unwrap());
        assert!(!verify_user(&conn, id, "alice", "wrong").unwrap());
        assert!(!verify_user(&conn, id, "nobody", "pw").unwrap());
        assert!(!verify_user(&conn, other, "alice", "pw").unwrap());

        assert_eq!(lookup_user_data(&conn, id, "alice").unwrap(), Some("data".to_string()));
        assert_eq!(lookup_user_data(&conn, id, "nobody").unwrap(), None);
        assert_eq!(lookup_user_data(&conn, other, "alice").unwrap(), None);
    }

    #[test]
    fn deleting_server_cascades_to_users() {
        let conn = crate::db::open_test_connection();
        let mut running = test_runtime();
        let id = server_with_id(&conn, &running);
        add_user(&conn, id, "alice", "pw", None).unwrap();
        add_user(&conn, id, "bob", "pw", None).unwrap();

        delete(&conn, &mut running, id).unwrap();

        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM server_users", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn deleting_server_cascades_to_clients() {
        let conn = crate::db::open_test_connection();
        let mut running = test_runtime();

        create(&conn, "server", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        let id = get_all(&conn, &running).unwrap()[0].id;
        add_client(&conn, id).unwrap();
        add_client(&conn, id).unwrap();

        delete(&conn, &mut running, id).unwrap();

        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM auth_server_clients", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn a_request_that_never_ends_cannot_hold_up_stopping() {
        use std::io::Write;
        let conn = crate::db::open_test_connection();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let id = create(&conn, "s", &format!("http://localhost:{port}/authorize"), &format!("http://localhost:{port}/token")).unwrap();
        let db = Arc::new(Mutex::new(conn));
        let mut running = RunningServers::new(tokio::runtime::Runtime::new().unwrap());
        start(&db, &db.lock().unwrap(), &mut running, id, None, &RequestLog::default()).unwrap();
        assert!(running.has_port(port));
        let mut stuck = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stuck.write_all(b"POST /token HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));

        let stopping = begin_stop(&mut running, id).unwrap();
        let (done, stopped) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let at = std::time::Instant::now();
            stopping.wait_at_most(std::time::Duration::from_millis(300));
            done.send(at.elapsed()).unwrap();
        });
        let took = stopped.recv_timeout(std::time::Duration::from_secs(10)).expect("stopping is bounded");
        assert!(took >= std::time::Duration::from_millis(300), "the request was open: {took:?}");
        assert!(!running.has_port(port));
        assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_ok());
    }
}
