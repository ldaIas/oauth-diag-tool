// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The changes AI tools can ask for: planning one against the current state, deciding whether
//! the user has to approve it, and carrying it out. Planning and carrying out happen under one
//! database lock.
//!
//! A change waits for approval when it could
//! - send something already saved (client secret, token, hidden parameter value) to a URL that
//!   was not saved for it, whatever part of the URL differs, or start sending it where it was
//!   held back;
//! - redirect the logins of a configuration the user made, whose URLs the user relies on;
//! - copy a local server's client secret into a configuration that is not for that server;
//! - change a server reachable from outside, start exposing one, or redirect its codes;
//! - put a server on a local port that a saved configuration sends its requests to.
//!
//! Logins and tests follow the same path; `operations.rs` has their rules.

use reqwest::Url;
use rusqlite::Connection;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::approvals::{display, ApprovalPrompt, Fingerprint, PromptChange};
use super::arguments::MAX_PARAMS;
use super::operations::{self, Grant, Operation, PlannedRun};
use super::settings::{self, KeyHash, MIN_PORT};
use super::tools::ToolError;
use super::views::Viewer;
use super::Shared;
use crate::actions::{self, AppContext};
use crate::auth_client::{self, ClientConfig, ClientConfigInput};
use crate::auth_server::{self, OAuthClient, Registration, ServerConfig, ServerSettingsInput, StoppingServer};
use crate::cimd::{classify_client_id, ClientIdKind};
use crate::jws::KeyRing;
use crate::client_registration::{credential_style, local_document_url, AssertionAudience, CredentialStyle, RegistrationMode, TokenAuthMethod};
use crate::redact::is_secret_name;
use crate::secrets;

const FIRST_AUTO_PORT: u16 = 9500;
const MAX_URL_SHOWN: usize = 2000;
const MAX_VALUE_SHOWN: usize = 300;

#[derive(Clone, Default, PartialEq)]
pub struct DisabledPatch {
    pub first_request: BTreeMap<String, bool>,
    pub code_exchange: BTreeMap<String, bool>,
    pub refresh: BTreeMap<String, bool>,
}

/// None keeps what is saved. No `Debug`, because it can hold a secret.
#[derive(Clone, Default, PartialEq)]
pub struct ConfigPatch {
    pub name: Option<String>,
    pub issuer_url: Option<String>,
    pub authorization_url: Option<String>,
    pub token_url: Option<String>,
    pub resource_url: Option<String>,
    pub mcp_url: Option<String>,
    pub token_for_mcp: Option<bool>,
    pub grant_type: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub use_server_client_id: Option<i64>,
    pub scopes: Option<String>,
    pub registration_mode: Option<RegistrationMode>,
    pub token_auth_method: Option<TokenAuthMethod>,
    pub serve_client_metadata: Option<bool>,
    pub set_extra_params: BTreeMap<String, String>,
    pub remove_extra_params: Vec<String>,
    pub disabled: DisabledPatch,
    pub clear_client_secret: bool,
    pub clear_tokens: bool,
    pub clear_saved_secrets: bool,
}

#[derive(Clone, Default, PartialEq)]
pub struct SettingsPatch {
    pub redirect_url_override: Option<String>,
    pub access_token_expiry: Option<i64>,
    pub refresh_token_expiry: Option<i64>,
    pub user_based: Option<bool>,
    pub cimd_enabled: Option<bool>,
    pub dcr_enabled: Option<bool>,
    pub cimd_allow_http: Option<bool>,
    pub cimd_allowed_hosts: Option<Vec<String>>,
    pub mcp_enabled: Option<bool>,
    pub public_url: Option<String>,
    pub oidc_enabled: Option<bool>,
    pub rsa_signing: Option<bool>,
    pub ml_dsa_signing: Option<bool>,
    pub introspection_enabled: Option<bool>,
}

#[derive(Clone, PartialEq)]
pub enum Change {
    CreateServer { name: String, port: Option<u16> },
    UpdateServer { id: i64, patch: SettingsPatch },
    StartServer { id: i64 },
    StopServer { id: i64 },
    RestartServer { id: i64 },
    RotateServerKeys { id: i64 },
    AddServerClient { server_id: i64 },
    CreateConfig { patch: Box<ConfigPatch> },
    UpdateConfig { id: i64, patch: Box<ConfigPatch> },
    Run(Operation),
}

/// What a finished change left behind.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Target {
    Server(i64),
    ServerClient { server_id: i64, client_id: i64 },
    Config { id: i64, tokens_cleared: bool },
    /// A run that was started.
    Run(i64),
}

/// How to carry out a planned change.
pub enum Step {
    CreateServer { name: String, port: u16 },
    UpdateServer { id: i64, settings: ServerSettingsInput },
    StartServer { id: i64 },
    StopServer { id: i64 },
    RestartServer { id: i64, public_url: String },
    RotateServerKeys { id: i64 },
    AddServerClient { server_id: i64 },
    SaveConfig { id: Option<i64>, input: Box<ClientConfigInput>, clear_tokens: bool, clear_key: bool },
    Run(Box<PlannedRun>),
}

pub struct Plan {
    pub step: Step,
    pub fingerprint: Fingerprint,
    pub prompt: ApprovalPrompt,
    /// What the AI tool can do instead of waiting.
    pub alternative: Option<&'static str>,
    /// What an approval of this plan also covers later on.
    pub grants: Vec<Grant>,
}

impl Plan {
    pub fn needs_approval(&self) -> bool {
        !self.prompt.reasons.is_empty()
    }
}

/// A change after its part under the database lock.
pub struct Progress {
    target: Target,
    stopping: Option<StoppingServer>,
    /// The server to start again, with the public URL the decision was made for.
    restart: Option<(i64, String)>,
    /// Keys to replace, and for how many seconds the old ones stay published.
    rotate: Option<(Arc<KeyRing>, i64)>,
}

pub fn invalid<T>(message: impl Into<String>) -> Result<T, ToolError> {
    Err(ToolError::Arguments(message.into()))
}

pub fn fingerprint(parts: &impl Serialize) -> Result<Fingerprint, ToolError> {
    let bytes = serde_json::to_vec(parts).map_err(|e| ToolError::Internal(e.to_string()))?;
    Ok(Sha256::digest(bytes).into())
}

fn yes_no(value: bool) -> String {
    if value { "on" } else { "off" }.to_string()
}

pub fn quoted(name: &str) -> String {
    format!("\"{}\"", display(name, 100))
}

/// Scheme, host and port, with international names in their ASCII form.
fn destination(raw: &str) -> Option<String> {
    Url::parse(raw).ok().map(|url| url.origin().ascii_serialization())
}

fn line(label: &str, before: String, after: String) -> PromptChange {
    PromptChange { label: label.to_string(), before, after, destination: None, is_change: true }
}

fn url_line(viewer: &Viewer, label: &str, before: &str, after: &str) -> PromptChange {
    PromptChange {
        label: label.to_string(),
        before: display(&viewer.url(before), MAX_URL_SHOWN),
        after: display(after, MAX_URL_SHOWN),
        destination: destination(after),
        is_change: true,
    }
}

pub fn busy(ctx: &AppContext, change: &Change) -> bool {
    match change {
        Change::UpdateConfig { id, .. } => ctx.in_flight.is_busy(*id),
        Change::Run(operation) => operation.conflict(ctx).is_some(),
        _ => false,
    }
}

pub fn find_server(ctx: &AppContext, conn: &Connection, id: i64) -> Result<ServerConfig, ToolError> {
    let running = ctx.running.lock().map_err(|e| ToolError::Internal(e.to_string()))?;
    let servers = auth_server::get_all(conn, &running).map_err(ToolError::Internal)?;
    let found = servers.into_iter().find(|server| server.id == id);
    found.ok_or_else(|| ToolError::Arguments(format!("There is no server with id {id}. Call list_servers for the ids.")))
}

pub fn find_config(conn: &Connection, id: i64) -> Result<ClientConfig, ToolError> {
    let configs = auth_client::get_all(conn).map_err(ToolError::Internal)?;
    let found = configs.into_iter().find(|config| config.id == id);
    found.ok_or_else(|| {
        ToolError::Arguments(format!("There is no client configuration with id {id}. Call list_client_configs for the ids."))
    })
}

/// The key is the one that asks for the change.
pub fn plan(ctx: &Arc<AppContext>, shared: &Shared, key: &KeyHash, conn: &Connection, change: &Change) -> Result<Plan, ToolError> {
    match change {
        Change::Run(operation) => operations::plan(ctx, shared, key, conn, operation),
        Change::CreateServer { name, port } => plan_create_server(ctx, conn, name, *port),
        Change::UpdateServer { id, patch } => plan_update_server(ctx, conn, *id, patch),
        Change::StartServer { id } => plan_start(ctx, conn, *id, false),
        Change::RestartServer { id } => plan_start(ctx, conn, *id, true),
        Change::RotateServerKeys { id } => plan_rotate(ctx, conn, *id),
        Change::StopServer { id } => {
            let server = find_server(ctx, conn, *id)?;
            if !server.running {
                return invalid("The server is not running.");
            }
            unapproved(Step::StopServer { id: *id })
        }
        Change::AddServerClient { server_id } => {
            find_server(ctx, conn, *server_id)?;
            unapproved(Step::AddServerClient { server_id: *server_id })
        }
        Change::CreateConfig { patch } => plan_config(ctx, conn, None, patch),
        Change::UpdateConfig { id, patch } => {
            let saved = find_config(conn, *id)?;
            if ctx.in_flight.is_busy(*id) {
                return invalid("A login or token request is running for this configuration. Try again when it is done.");
            }
            plan_config(ctx, conn, Some(saved), patch)
        }
    }
}

fn unapproved(step: Step) -> Result<Plan, ToolError> {
    let prompt = ApprovalPrompt { title: String::new(), reasons: Vec::new(), changes: Vec::new(), notes: Vec::new() };
    Ok(Plan { step, fingerprint: [0; 32], prompt, alternative: None, grants: Vec::new() })
}

pub fn viewer(ctx: &AppContext, conn: &Connection) -> Result<Viewer, ToolError> {
    Ok(Viewer::new(&ctx.known_secrets(conn).map_err(ToolError::Internal)?))
}

/// The port of a URL on this machine.
pub fn local_port(raw: &str) -> Option<u16> {
    let url = Url::parse(raw.trim()).ok()?;
    let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    let ip = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok();
    let mapped = ip.map(|ip| ip.to_canonical());
    let local = host == "localhost" || host.ends_with(".localhost") || mapped.is_some_and(|ip| ip.is_loopback() || ip.is_unspecified());
    local.then(|| url.port_or_known_default()).flatten()
}

/// Configurations that send requests to a port of this machine, which a server there would get.
/// One an AI tool made counts only once it holds something saved.
fn configs_on_port(ctx: &AppContext, configs: &[ClientConfig], port: u16) -> Result<Vec<String>, ToolError> {
    let tool_made = ctx.tool_made_configs.lock().map_err(|e| ToolError::Internal(e.to_string()))?;
    let uses = |config: &&ClientConfig| url_fields(config).iter().any(|(_, url)| local_port(url) == Some(port));
    let matters = |config: &&ClientConfig| {
        !tool_made.contains(&config.id) || !saved_values(config, ctx.access_tokens.get(config.id).is_some()).is_empty()
    };
    Ok(configs.iter().filter(uses).filter(matters).map(|config| config.name.clone()).collect())
}

fn plan_create_server(ctx: &AppContext, conn: &Connection, name: &str, port: Option<u16>) -> Result<Plan, ToolError> {
    let configs = auth_client::get_all(conn).map_err(ToolError::Internal)?;
    let control_port = settings::load(conn).map_err(ToolError::Internal)?.port;
    let problem = |port: u16| -> Result<Option<String>, ToolError> {
        if port == control_port {
            return Ok(Some(format!("Port {port} belongs to this MCP server.")));
        }
        Ok(settings::check_port(conn, port).err())
    };
    let (port, used_by) = match port {
        Some(port) => {
            if let Some(problem) = problem(port)? {
                return invalid(problem);
            }
            (port, configs_on_port(ctx, &configs, port)?)
        }
        None => {
            let mut free = None;
            for port in FIRST_AUTO_PORT.max(MIN_PORT)..=u16::MAX {
                let listening = || std::net::TcpListener::bind(("127.0.0.1", port)).is_err();
                if problem(port)?.is_none() && configs_on_port(ctx, &configs, port)?.is_empty() && !listening() {
                    free = Some(port);
                    break;
                }
            }
            (free.ok_or_else(|| ToolError::Arguments("No port is free.".to_string()))?, Vec::new())
        }
    };
    let step = Step::CreateServer { name: name.to_string(), port };
    if used_by.is_empty() {
        return unapproved(step);
    }
    let names: Vec<String> = used_by.iter().take(5).map(|name| quoted(name)).collect();
    let prompt = ApprovalPrompt {
        title: "Create an OAuth server".to_string(),
        reasons: vec![format!(
            "Saved client configurations send their requests to port {port}, so this server would receive them: {}{}.",
            names.join(", "),
            if used_by.len() > names.len() { " and others" } else { "" }
        )],
        changes: vec![
            line("Server name", String::new(), display(name, MAX_VALUE_SHOWN)),
            line("Port", String::new(), port.to_string()),
        ],
        notes: Vec::new(),
    };
    Ok(Plan { step, fingerprint: fingerprint(&used_by)?, prompt, alternative: Some("Leave out port to get one that nothing uses."), grants: Vec::new() })
}

fn plan_update_server(ctx: &AppContext, conn: &Connection, id: i64, patch: &SettingsPatch) -> Result<Plan, ToolError> {
    let server = find_server(ctx, conn, id)?;
    let applied = applied_public_url(ctx, id)?;
    let saved = server.settings();
    let mut next = saved.clone();
    let mut changes = Vec::new();
    let viewer = viewer(ctx, conn)?;

    // A saved value with hidden parts counts as different, so that a guess of it is not confirmed.
    let differs = |old: &str, new: &str| old != new || !secrets::in_url(old).is_empty();
    let mut public_changed = false;
    let mut redirect_changed = false;
    let mut hosts_changed = false;
    if let Some(url) = &patch.public_url {
        public_changed = differs(&saved.public_url, url);
        if public_changed {
            changes.push(url_line(&viewer, "Public URL", &saved.public_url, url));
        }
        next.public_url = url.clone();
    }
    if let Some(url) = &patch.redirect_url_override {
        redirect_changed = differs(&saved.redirect_url_override, url);
        if redirect_changed {
            changes.push(url_line(&viewer, "Redirect URL override", &saved.redirect_url_override, url));
        }
        next.redirect_url_override = url.clone();
    }
    if let Some(hosts) = patch.cimd_allowed_hosts.as_ref().filter(|hosts| **hosts != saved.cimd_allowed_hosts) {
        let list = |hosts: &[String]| if hosts.is_empty() { "none".to_string() } else { hosts.join(", ") };
        changes.push(line("Allowed client ID hosts", list(&saved.cimd_allowed_hosts), list(hosts)));
        hosts_changed = true;
        next.cimd_allowed_hosts = hosts.clone();
    }
    for (label, field, value) in [
        ("Access token lifetime (seconds)", &mut next.access_token_expiry, patch.access_token_expiry),
        ("Refresh token lifetime (seconds)", &mut next.refresh_token_expiry, patch.refresh_token_expiry),
    ] {
        if let Some(value) = value.filter(|value| value != field) {
            changes.push(line(label, field.to_string(), value.to_string()));
            *field = value;
        }
    }
    for (label, field, value) in [
        ("Login as a server user", &mut next.user_based, patch.user_based),
        ("Client ID metadata documents", &mut next.cimd_enabled, patch.cimd_enabled),
        ("Dynamic client registration", &mut next.dcr_enabled, patch.dcr_enabled),
        ("http client ID URLs on localhost", &mut next.cimd_allow_http, patch.cimd_allow_http),
        ("MCP endpoint", &mut next.mcp_enabled, patch.mcp_enabled),
        ("OpenID Connect", &mut next.oidc_enabled, patch.oidc_enabled),
        ("RS256 signing key", &mut next.rsa_signing, patch.rsa_signing),
        ("ML-DSA-65 signing key", &mut next.ml_dsa_signing, patch.ml_dsa_signing),
        ("Token introspection", &mut next.introspection_enabled, patch.introspection_enabled),
    ] {
        if let Some(value) = value.filter(|value| value != field) {
            changes.push(line(label, yes_no(*field), yes_no(value)));
            *field = value;
        }
    }

    if next.oidc_enabled && !next.rsa_signing && !next.ml_dsa_signing {
        return Err(ToolError::Arguments(
            "An OpenID Connect server needs at least one signing algorithm: turn on rs256Signing or mlDsa65Signing".to_string(),
        ));
    }

    let exposed = !saved.public_url.is_empty() || applied.as_deref().is_some_and(|url| !url.is_empty());
    let mut reasons = Vec::new();
    if public_changed {
        reasons.push("The public URL decides where clients send requests for this server, and shows that it can be reached from outside.".to_string());
    }
    if redirect_changed && !next.redirect_url_override.is_empty() {
        reasons.push("The server would send its authorization codes to the redirect URL override.".to_string());
    }
    if hosts_changed {
        reasons.push("Hosts on this list can be fetched from when a client ID points to them, including services on this computer or the user's network, once the server has a public URL.".to_string());
    }
    if exposed && !changes.is_empty() {
        reasons.push("This server has a public URL, so the change reaches people outside this computer.".to_string());
    }
    let mut notes = Vec::new();
    if !next.public_url.is_empty() || exposed {
        notes.push(format!(
            "With this change: login as a server user {}, dynamic client registration {}, client ID metadata documents {}, http client ID URLs {}, MCP endpoint {}, OpenID Connect {}, token introspection {}.",
            yes_no(next.user_based), yes_no(next.dcr_enabled), yes_no(next.cimd_enabled), yes_no(next.cimd_allow_http), yes_no(next.mcp_enabled),
            yes_no(next.oidc_enabled), yes_no(next.introspection_enabled),
        ));
        notes.push(if next.cimd_allowed_hosts.is_empty() {
            "No client ID hosts are allowed beyond public addresses.".to_string()
        } else {
            format!("Allowed client ID hosts: {}", next.cimd_allowed_hosts.join(", "))
        });
        notes.push(if next.redirect_url_override.is_empty() {
            "No redirect URL override is set.".to_string()
        } else {
            format!("Redirect URL override: {}", display(&viewer.url(&next.redirect_url_override), MAX_URL_SHOWN))
        });
    }
    notes.push("Settings apply the next time the server starts.".to_string());
    let prompt = ApprovalPrompt { title: format!("Change the settings of server {}", quoted(&server.config_name)), reasons, changes, notes };
    Ok(Plan {
        fingerprint: fingerprint(&(format!("{saved:?}"), &applied, server.port, &server.config_name))?,
        step: Step::UpdateServer { id, settings: next },
        prompt,
        alternative: None,
        grants: Vec::new(),
    })
}

fn applied_public_url(ctx: &AppContext, id: i64) -> Result<Option<String>, ToolError> {
    let running = ctx.running.lock().map_err(|e| ToolError::Internal(e.to_string()))?;
    Ok(running.applied_public_url(id).map(str::to_string))
}

fn plan_start(ctx: &AppContext, conn: &Connection, id: i64, restart: bool) -> Result<Plan, ToolError> {
    let server = find_server(ctx, conn, id)?;
    match (restart, server.running) {
        (true, false) => return invalid("The server is not running. Use start_server."),
        (false, true) => return invalid("The server is already running. Use restart_server to apply saved settings."),
        _ => {}
    }
    let applied = applied_public_url(ctx, id)?;
    let public_url = server.public_url.clone();
    let step = if restart {
        Step::RestartServer { id, public_url: public_url.clone() }
    } else {
        Step::StartServer { id }
    };
    if public_url.is_empty() || applied.as_deref() == Some(public_url.as_str()) {
        return unapproved(step);
    }
    let settings = server.settings();
    let viewer = viewer(ctx, conn)?;
    let prompt = ApprovalPrompt {
        title: format!("{} server {}", if restart { "Restart" } else { "Start" }, quoted(&server.config_name)),
        reasons: vec!["This server has a public URL, so it can be reached from outside this computer while it runs.".to_string()],
        changes: vec![url_line(&viewer, "Public URL in use", applied.as_deref().unwrap_or_default(), &public_url)],
        notes: vec![format!(
            "Login as a server user {}, dynamic client registration {}, MCP endpoint {}.",
            yes_no(settings.user_based), yes_no(settings.dcr_enabled), yes_no(settings.mcp_enabled)
        )],
    };
    Ok(Plan { step, fingerprint: fingerprint(&(format!("{settings:?}"), applied, &server.config_name))?, prompt, alternative: None, grants: Vec::new() })
}

fn plan_rotate(ctx: &AppContext, conn: &Connection, id: i64) -> Result<Plan, ToolError> {
    let server = find_server(ctx, conn, id)?;
    if !server.running {
        return invalid("The server is not running. It makes new keys when it starts.");
    }
    ctx.running.lock().map_err(|e| ToolError::Internal(e.to_string()))?.key_ring(id).map_err(ToolError::Arguments)?;
    let applied = applied_public_url(ctx, id)?.unwrap_or_default();
    let step = Step::RotateServerKeys { id };
    if applied.is_empty() {
        return unapproved(step);
    }
    let viewer = viewer(ctx, conn)?;
    let prompt = ApprovalPrompt {
        title: format!("Rotate the signing keys of server {}", quoted(&server.config_name)),
        reasons: vec!["This server has a public URL, so verifiers outside this computer may rely on its keys.".to_string()],
        changes: vec![PromptChange {
            label: "Public URL in use".to_string(),
            before: String::new(),
            after: display(&viewer.url(&applied), MAX_URL_SHOWN),
            destination: destination(&applied),
            is_change: false,
        }],
        notes: vec!["New tokens are signed with new keys. The old keys stay in the JWKS until the tokens they signed have expired.".to_string()],
    };
    Ok(Plan { step, fingerprint: fingerprint(&(applied, &server.config_name))?, prompt, alternative: None, grants: Vec::new() })
}

fn url_fields(config: &ClientConfig) -> [(&'static str, &str); 5] {
    [
        ("Issuer URL", &config.issuer_url),
        ("Authorization URL", &config.authorization_url),
        ("Token URL", &config.token_url),
        ("Resource URL", &config.resource_url),
        ("MCP URL", &config.mcp_url),
    ]
}

pub fn parse_params(json: &str) -> Option<BTreeMap<String, String>> {
    if json.is_empty() {
        return Some(BTreeMap::new());
    }
    serde_json::from_str(json).ok()
}

pub fn is_hidden_param(name: &str, value: &str) -> bool {
    !value.is_empty() && (is_secret_name(name) || !secrets::in_param(name, value).is_empty())
}

/// A saved value that requests carry along, and the request parameter that carries it.
pub struct SavedValue {
    pub label: String,
    pub param: String,
}

fn saved_value(label: impl Into<String>, param: &str) -> SavedValue {
    SavedValue { label: label.into(), param: param.to_string() }
}

pub fn saved_values(config: &ClientConfig, has_access_token: bool) -> Vec<SavedValue> {
    let mut values = Vec::new();
    if !config.client_secret.is_empty() {
        values.push(saved_value("client secret", "client_secret"));
    }
    // The key itself is never sent, but the assertions it signs prove the client's identity.
    if !config.assertion_key_alg.is_empty() {
        values.push(saved_value("private key (signs client assertions)", "client_assertion"));
    }
    if !config.refresh_token.is_empty() {
        values.push(saved_value("refresh token", "refresh_token"));
    }
    if has_access_token {
        values.push(saved_value("access token", "access_token"));
    }
    for (name, value) in parse_params(&config.extra_params).unwrap_or_default() {
        if is_hidden_param(&name, &value) {
            values.push(saved_value(format!("extra parameter {}", display(&name, 100)), &name));
        }
    }
    // The resource and MCP URLs are sent as the resource parameter.
    for (label, url, param) in [
        ("hidden part of the resource URL", &config.resource_url, "resource"),
        ("hidden part of the MCP URL", &config.mcp_url, "resource"),
        ("hidden part of the client ID", &config.client_id, "client_id"),
    ] {
        if !secrets::in_url(url).is_empty() {
            values.push(saved_value(label, param));
        }
    }
    values
}

fn blank_config() -> ClientConfig {
    ClientConfig {
        id: 0,
        name: String::new(),
        issuer_url: String::new(),
        authorization_url: String::new(),
        token_url: String::new(),
        client_id: String::new(),
        client_secret: String::new(),
        scopes: String::new(),
        grant_type: "authorization_code".to_string(),
        extra_params: String::new(),
        disabled_params: "{}".to_string(),
        disabled_token_params: "{}".to_string(),
        scopes_supported: String::new(),
        refresh_token: String::new(),
        disabled_refresh_params: "{}".to_string(),
        resource_url: String::new(),
        registration_mode: RegistrationMode::Preregistered,
        token_auth_method: TokenAuthMethod::None,
        serve_client_metadata: false,
        mcp_url: String::new(),
        token_for_mcp: false,
        signing_alg: String::new(),
        signing_algs_supported: String::new(),
        introspection_url: String::new(),
        assertion_audience: AssertionAudience::Endpoint,
        assertion_key_alg: String::new(),
        assertion_jwks: String::new(),
        assertion_jwks_url: String::new(),
    }
}

fn into_input(config: ClientConfig) -> ClientConfigInput {
    ClientConfigInput {
        name: config.name,
        issuer_url: config.issuer_url,
        authorization_url: config.authorization_url,
        token_url: config.token_url,
        client_id: config.client_id,
        client_secret: config.client_secret,
        scopes: config.scopes,
        grant_type: config.grant_type,
        extra_params: config.extra_params,
        disabled_params: config.disabled_params,
        disabled_token_params: config.disabled_token_params,
        scopes_supported: config.scopes_supported,
        disabled_refresh_params: config.disabled_refresh_params,
        resource_url: config.resource_url,
        registration_mode: config.registration_mode,
        token_auth_method: config.token_auth_method,
        serve_client_metadata: config.serve_client_metadata,
        mcp_url: config.mcp_url,
        token_for_mcp: config.token_for_mcp,
        signing_alg: config.signing_alg,
        signing_algs_supported: config.signing_algs_supported,
        introspection_url: config.introspection_url,
        assertion_audience: config.assertion_audience,
    }
}

fn to_json(map: &impl Serialize) -> Result<String, ToolError> {
    serde_json::to_string(map).map_err(|e| ToolError::Internal(e.to_string()))
}

/// The disabled parameters of one request after the patch, in the column's format.
fn patch_disabled(json: &str, patch: &BTreeMap<String, bool>) -> Result<String, ToolError> {
    if patch.is_empty() {
        return Ok(json.to_string());
    }
    let mut map: BTreeMap<String, bool> = serde_json::from_str(json).unwrap_or_default();
    for (name, disabled) in patch {
        if *disabled {
            map.insert(name.clone(), true);
        } else {
            map.remove(name);
        }
    }
    if map.len() > MAX_PARAMS {
        return invalid(format!("At most {MAX_PARAMS} parameters can be disabled for a request."));
    }
    to_json(&map)
}

pub fn disabled_set(json: &str) -> BTreeSet<String> {
    let map: BTreeMap<String, bool> = serde_json::from_str(json).unwrap_or_default();
    map.into_iter().filter(|(_, disabled)| *disabled).map(|(name, _)| name).collect()
}

/// Returns the extra parameters after the patch, in the column's format.
fn patch_extra_params(saved: &str, patch: &ConfigPatch) -> Result<String, ToolError> {
    if patch.set_extra_params.is_empty() && patch.remove_extra_params.is_empty() && !patch.clear_saved_secrets {
        return Ok(saved.to_string());
    }
    let Some(mut params) = parse_params(saved) else {
        return invalid("The saved extra parameters cannot be read. Ask the user to fix them in the app.");
    };
    if patch.clear_saved_secrets {
        params.retain(|name, value| !is_hidden_param(name, value));
    }
    for name in &patch.remove_extra_params {
        params.remove(name);
    }
    params.extend(patch.set_extra_params.clone());
    if params.len() > MAX_PARAMS {
        return invalid(format!("A configuration can have at most {MAX_PARAMS} extra parameters."));
    }
    if params.is_empty() { Ok(String::new()) } else { to_json(&params) }
}

/// The client to copy and its server. A dynamically registered client belongs to whoever
/// registered it.
fn server_client(ctx: &AppContext, conn: &Connection, id: i64) -> Result<(ServerConfig, OAuthClient), ToolError> {
    let running = ctx.running.lock().map_err(|e| ToolError::Internal(e.to_string()))?;
    let servers = auth_server::get_all(conn, &running).map_err(ToolError::Internal)?;
    for mut server in servers {
        if let Some(position) = server.clients.iter().position(|client| client.id == id) {
            let client = server.clients.swap_remove(position);
            return match client.registration {
                Registration::Manual => Ok((server, client)),
                Registration::Dynamic => invalid("This client was registered from outside. Use add_server_client to make one."),
            };
        }
    }
    invalid(format!("No local server has a client with id {id}. Call list_servers for the ids, or add_server_client to make one."))
}

/// Whether a URL leads to the server: over loopback, or through its public URL.
fn is_own_url(server: &ServerConfig, raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    let origin = url.origin().ascii_serialization();
    let local = ["localhost", "127.0.0.1"].iter().any(|host| origin == format!("http://{host}:{}", server.port));
    local || (!server.public_url.is_empty() && origin == server.public_url)
}

fn plan_config(ctx: &AppContext, conn: &Connection, existing: Option<ClientConfig>, patch: &ConfigPatch) -> Result<Plan, ToolError> {
    let id = existing.as_ref().map(|config| config.id);
    if id.is_none() && patch.name.is_none() {
        return invalid("name is required");
    }
    let has_access_token = id.is_some_and(|id| ctx.access_tokens.get(id).is_some());
    let saved = existing.unwrap_or_else(blank_config);
    let clear_tokens = patch.clear_tokens || patch.clear_saved_secrets;
    let copied = patch.use_server_client_id.map(|id| server_client(ctx, conn, id)).transpose()?;
    let next = patched(&saved, patch, copied.as_ref())?;
    validate(&saved, &next, patch, id.is_none())?;

    // What was saved before and still is afterwards. A secret given or copied in this change is
    // not among it.
    let replaced_secret = patch.client_secret.is_some() || copied.is_some();
    let kept: Vec<SavedValue> = saved_values(&saved, has_access_token)
        .into_iter()
        .filter(|value| match value.param.as_str() {
            "client_secret" => !replaced_secret && !next.client_secret.is_empty(),
            "client_assertion" => !patch.clear_saved_secrets,
            "refresh_token" | "access_token" => !clear_tokens,
            _ => true,
        })
        .filter(|value| value.label != "hidden part of the resource URL" || patch.resource_url.is_none())
        .filter(|value| value.label != "hidden part of the MCP URL" || patch.mcp_url.is_none())
        .filter(|value| value.label != "hidden part of the client ID" || next.client_id == saved.client_id)
        .filter(|value| {
            !value.label.starts_with("extra parameter ")
                || (!patch.set_extra_params.contains_key(&value.param)
                    && parse_params(&next.extra_params).is_some_and(|params| params.contains_key(&value.param)))
        })
        .collect();

    let viewer = viewer(ctx, conn)?;
    let given = [&patch.issuer_url, &patch.authorization_url, &patch.token_url, &patch.resource_url, &patch.mcp_url];
    let urls = url_fields(&saved).into_iter().zip(url_fields(&next)).zip(given);
    // A saved URL with hidden parts counts as different, so that a guess of it is not confirmed.
    let changed_urls: Vec<(&str, &str, &str)> = urls
        .filter(|((before, after), given)| before.1 != after.1 || (given.is_some() && !secrets::in_url(before.1).is_empty()))
        .map(|((before, after), _)| (before.0, before.1, after.1))
        .collect();
    let new_destinations = changed_urls.iter().any(|(_, _, after)| !after.is_empty());

    let mut reasons = Vec::new();
    let mut alternative = None;
    if !kept.is_empty() {
        let labels: Vec<&str> = kept.iter().map(|value| value.label.as_str()).collect();
        if new_destinations {
            reasons.push(format!("Something already saved could be sent to a new URL: {}.", labels.join(", ")));
        }
        if starts_sending(&saved, &next, &kept) {
            reasons.push(format!("Something already saved could be sent where it was not sent before: {}.", labels.join(", ")));
        }
        if !reasons.is_empty() {
            alternative = Some("To avoid waiting, set clearSavedSecrets to true in the same call (and replace resourceUrl, mcpUrl or clientId if their hidden parts are listed).");
        }
    }
    let tool_made = ctx.tool_made_configs.lock().map_err(|e| ToolError::Internal(e.to_string()))?;
    let user_made = id.is_some_and(|id| !tool_made.contains(&id));
    drop(tool_made);
    if user_made {
        let redirects_login = saved.grant_type == "authorization_code" && !changed_urls.is_empty();
        if redirects_login {
            reasons.push("You sign in with this configuration. Its URLs decide where you sign in and who gets the resulting tokens.".to_string());
        }
        if saved.grant_type != next.grant_type {
            reasons.push("The grant type decides whether this configuration signs you in, and which URLs get its secrets.".to_string());
        }
        if redirects_login || saved.grant_type != next.grant_type {
            alternative = Some("To avoid waiting, create a new configuration instead of changing this one.");
        }
    }
    if let Some((server, _)) = &copied {
        // AI tools cannot set the introspection URL, but the user may have.
        let introspection = ("Introspection URL", next.introspection_url.as_str());
        let outside: Vec<&str> = url_fields(&next)
            .into_iter()
            .chain([introspection])
            .filter(|(_, url)| !url.is_empty() && !is_own_url(server, url))
            .map(|(label, _)| label)
            .collect();
        if !outside.is_empty() {
            reasons.push(format!(
                "The secret of a client of server {} would be saved in a configuration with URLs outside that server: {}.",
                quoted(&server.config_name),
                outside.join(", ")
            ));
            alternative = Some("To avoid waiting, use only that server's own URLs.");
        }
    }

    let mut changes = changes_of(&saved, &next, patch);
    changes.extend(changed_urls.iter().map(|(label, before, after)| url_line(&viewer, label, before, after)));
    if clear_tokens && id.is_some() {
        changes.push(line("Saved tokens", String::new(), "removed".to_string()));
    }
    if let Some((server, client)) = &copied {
        let client_id = display(&client.client_id, MAX_VALUE_SHOWN);
        changes.push(line("Client secret", String::new(), format!("copied from client {client_id} of server {}", quoted(&server.config_name))));
    }
    let title = match id {
        Some(_) => format!("Change client configuration {}", quoted(&saved.name)),
        None => "Create a client configuration".to_string(),
    };
    let mut notes = Vec::new();
    if let Some(target) = Some(next.token_url.as_str()).filter(|url| !url.is_empty()) {
        notes.push(format!("Token requests go to {}.", destination(target).unwrap_or_default()));
    }
    let source = copied.as_ref().map(|(server, client)| (server.port, &server.public_url, &client.client_id, &client.client_secret));
    let access_token = id.and_then(|id| ctx.access_tokens.get(id));
    Ok(Plan {
        fingerprint: fingerprint(&(&saved, access_token, source, user_made))?,
        step: Step::SaveConfig {
            id,
            input: Box::new(into_input(next)),
            clear_tokens: clear_tokens && id.is_some(),
            clear_key: patch.clear_saved_secrets && !saved.assertion_key_alg.is_empty(),
        },
        prompt: ApprovalPrompt { title, reasons, changes, notes },
        alternative,
        grants: Vec::new(),
    })
}

fn patched(saved: &ClientConfig, patch: &ConfigPatch, copied: Option<&(ServerConfig, OAuthClient)>) -> Result<ClientConfig, ToolError> {
    let mut next = saved.clone();
    let set = |field: &mut String, value: &Option<String>| {
        if let Some(value) = value {
            *field = value.clone();
        }
    };
    set(&mut next.name, &patch.name);
    set(&mut next.issuer_url, &patch.issuer_url);
    set(&mut next.authorization_url, &patch.authorization_url);
    set(&mut next.token_url, &patch.token_url);
    set(&mut next.resource_url, &patch.resource_url);
    set(&mut next.mcp_url, &patch.mcp_url);
    set(&mut next.grant_type, &patch.grant_type);
    set(&mut next.client_id, &patch.client_id);
    set(&mut next.client_secret, &patch.client_secret);
    set(&mut next.scopes, &patch.scopes);
    next.token_for_mcp = patch.token_for_mcp.unwrap_or(saved.token_for_mcp);
    next.token_auth_method = patch.token_auth_method.unwrap_or(saved.token_auth_method);
    if patch.clear_client_secret || (patch.clear_saved_secrets && patch.client_secret.is_none()) {
        next.client_secret = String::new();
    }
    if let Some((server, client)) = copied {
        next.client_id = client.client_id.clone();
        next.client_secret = client.client_secret.clone();
        let issuer = &server.issuer_url;
        for (field, given, url) in [
            (&mut next.issuer_url, &patch.issuer_url, issuer.clone()),
            (&mut next.authorization_url, &patch.authorization_url, format!("{issuer}/authorize")),
            (&mut next.token_url, &patch.token_url, format!("{issuer}/token")),
        ] {
            if given.is_none() && field.is_empty() {
                *field = url;
            }
        }
        if server.introspection_enabled && next.introspection_url.is_empty() {
            next.introspection_url = format!("{issuer}/introspect");
        }
    }
    let mode = if copied.is_some() { Some(RegistrationMode::Preregistered) } else { patch.registration_mode };
    next.registration_mode = mode.unwrap_or(saved.registration_mode);
    let is_cimd = next.registration_mode == RegistrationMode::Cimd;
    let entered_cimd = is_cimd && saved.registration_mode != RegistrationMode::Cimd;
    next.serve_client_metadata = match patch.serve_client_metadata {
        Some(serve) => serve,
        None if entered_cimd => patch.client_id.is_none(),
        None => saved.serve_client_metadata && is_cimd && patch.client_id.is_none(),
    };
    // A local document URL means nothing without the document.
    if !(is_cimd && next.serve_client_metadata) && saved.id != 0 && next.client_id == local_document_url(saved.id) {
        next.client_id = String::new();
    }
    next.extra_params = patch_extra_params(&saved.extra_params, patch)?;
    next.disabled_params = patch_disabled(&saved.disabled_params, &patch.disabled.first_request)?;
    next.disabled_token_params = patch_disabled(&saved.disabled_token_params, &patch.disabled.code_exchange)?;
    next.disabled_refresh_params = patch_disabled(&saved.disabled_refresh_params, &patch.disabled.refresh)?;
    Ok(next)
}

/// Checks the parts that belong together, if the change touches any of them. A configuration
/// the user left incomplete can still be renamed.
fn validate(saved: &ClientConfig, next: &ClientConfig, patch: &ConfigPatch, new: bool) -> Result<(), ToolError> {
    let style = credential_style(next.registration_mode, next.token_auth_method);
    let is_cimd = next.registration_mode == RegistrationMode::Cimd;
    if patch.token_auth_method.is_some() && next.registration_mode != RegistrationMode::Dcr {
        return invalid("tokenAuthMethod only applies to registrationMode dcr");
    }
    if patch.serve_client_metadata == Some(true) && !is_cimd {
        return invalid("serveClientMetadata only applies to registrationMode cimd");
    }
    if patch.client_id.is_some() && is_cimd && next.serve_client_metadata {
        return invalid("The app sets clientId when serveClientMetadata is on");
    }
    if patch.client_secret.is_some() && style == CredentialStyle::Public {
        return invalid("This configuration is a public client, which sends no clientSecret");
    }
    if patch.client_secret.is_some() && style == CredentialStyle::KeyJwt {
        return invalid("This configuration signs client assertions with its private key and sends no clientSecret");
    }
    let touched = new
        || patch.authorization_url.is_some()
        || patch.token_url.is_some()
        || patch.client_id.is_some()
        || next.grant_type != saved.grant_type
        || next.registration_mode != saved.registration_mode
        || next.serve_client_metadata != saved.serve_client_metadata;
    if !touched {
        return Ok(());
    }
    if next.token_url.is_empty() {
        return invalid("tokenUrl is required");
    }
    if next.grant_type == "authorization_code" && next.authorization_url.is_empty() {
        return invalid("authorizationUrl is required for grantType authorization_code");
    }
    if is_cimd && next.serve_client_metadata {
        return Ok(());
    }
    if next.client_id.is_empty() {
        return invalid("clientId is required");
    }
    if is_cimd {
        match classify_client_id(&next.client_id, true) {
            ClientIdKind::MetadataDocument(_) => {}
            ClientIdKind::Ineligible(reason) => return invalid(reason),
            ClientIdKind::NotAUrl => return invalid("For registrationMode cimd, clientId must be the URL of the metadata document"),
        }
    }
    Ok(())
}

/// Whether token requests of this style carry the client secret, or an assertion signed with it.
pub fn sends_secret(style: CredentialStyle) -> bool {
    match style {
        CredentialStyle::Post | CredentialStyle::Basic | CredentialStyle::SecretJwt => true,
        CredentialStyle::Public | CredentialStyle::KeyJwt => false,
    }
}

/// Whether a kept value could go into a request that left it out so far, at the same URLs.
fn starts_sending(saved: &ClientConfig, next: &ClientConfig, kept: &[SavedValue]) -> bool {
    let keeps = |param: &str| kept.iter().any(|value| value.param == param);
    let style = |config: &ClientConfig| credential_style(config.registration_mode, config.token_auth_method);
    if keeps("client_secret") && !sends_secret(style(saved)) && sends_secret(style(next)) {
        return true;
    }
    if keeps("client_assertion") && style(saved) != CredentialStyle::KeyJwt && style(next) == CredentialStyle::KeyJwt {
        return true;
    }
    // The grant types read different disabled maps, and only one puts extra parameters into the
    // browser's address.
    if saved.grant_type != next.grant_type && kept.iter().any(|value| value.param != "access_token") {
        return true;
    }
    let reenabled = [
        (&saved.disabled_params, &next.disabled_params),
        (&saved.disabled_token_params, &next.disabled_token_params),
        (&saved.disabled_refresh_params, &next.disabled_refresh_params),
    ]
    .into_iter()
    .flat_map(|(before, after)| disabled_set(before).difference(&disabled_set(after)).cloned().collect::<Vec<_>>());
    if reenabled.into_iter().any(|param| keeps(&param)) {
        return true;
    }
    let extra_resource = |config: &ClientConfig| parse_params(&config.extra_params).is_some_and(|params| params.contains_key("resource"));
    let target = |config: &ClientConfig| {
        let use_mcp = !config.mcp_url.is_empty() && (config.token_for_mcp || config.resource_url.is_empty());
        if use_mcp { config.mcp_url.clone() } else { config.resource_url.clone() }
    };
    keeps("resource") && (target(saved) != target(next) || (extra_resource(saved) && !extra_resource(next)))
}

/// Everything but the URLs. Values of secrets are not shown.
fn changes_of(saved: &ClientConfig, next: &ClientConfig, patch: &ConfigPatch) -> Vec<PromptChange> {
    let mut changes = Vec::new();
    let mut add = |label: &str, before: &str, after: &str| {
        if before != after {
            changes.push(line(label, display(before, MAX_VALUE_SHOWN), display(after, MAX_VALUE_SHOWN)));
        }
    };
    add("Name", &saved.name, &next.name);
    add("Grant type", if saved.id == 0 { "" } else { &saved.grant_type }, &next.grant_type);
    let hidden_id = !secrets::in_url(&saved.client_id).is_empty();
    add("Client ID", if hidden_id { "(hidden)" } else { &saved.client_id }, if hidden_id && saved.client_id == next.client_id { "(hidden)" } else { &next.client_id });
    add("Scopes", &saved.scopes, &next.scopes);
    add("Registration", saved.registration_mode.as_str(), next.registration_mode.as_str());
    add("Token endpoint authentication", saved.token_auth_method.as_str(), next.token_auth_method.as_str());
    let flags = [
        ("Serve the client metadata document", saved.serve_client_metadata, next.serve_client_metadata),
        ("Request tokens for the MCP URL", saved.token_for_mcp, next.token_for_mcp),
    ];
    for (label, before, after) in flags {
        add(label, &yes_no(before), &yes_no(after));
    }
    if patch.clear_saved_secrets && !saved.assertion_key_alg.is_empty() {
        add("Private key", "", "removed");
    }
    if patch.client_secret.is_some() {
        add("Client secret", "", "replaced by one the AI tool gave");
    } else if !saved.client_secret.is_empty() && next.client_secret.is_empty() {
        add("Client secret", "", "removed");
    }
    for (name, value) in &patch.set_extra_params {
        add(&format!("Extra parameter {}", display(name, 100)), "", value);
    }
    let (before, after) = (parse_params(&saved.extra_params).unwrap_or_default(), parse_params(&next.extra_params).unwrap_or_default());
    for name in before.keys().filter(|name| !after.contains_key(*name)) {
        add(&format!("Extra parameter {}", display(name, 100)), "", "removed");
    }
    for (label, before, after) in [
        ("Left out of the first request", &saved.disabled_params, &next.disabled_params),
        ("Left out of the code exchange", &saved.disabled_token_params, &next.disabled_token_params),
        ("Left out of refresh requests", &saved.disabled_refresh_params, &next.disabled_refresh_params),
    ] {
        let names = |json: &str| disabled_set(json).into_iter().collect::<Vec<_>>().join(", ");
        add(label, &names(before), &names(after));
    }
    changes
}

/// Carries out the part of a plan that needs the database lock, which the caller still holds
/// from planning. Values the change replaces or removes are remembered as secrets first, and
/// taken out of the stored results, because the memory for them is limited.
pub fn apply(
    ctx: &Arc<AppContext>,
    shared: &Arc<Shared>,
    key: KeyHash,
    conn: &Connection,
    plan: Plan,
    app: Option<tauri::AppHandle>,
) -> Result<Progress, ToolError> {
    let step = match plan.step {
        Step::Run(run) => {
            let target = Target::Run(operations::start(ctx, shared, key, conn, *run)?);
            return Ok(Progress { target, stopping: None, restart: None, rotate: None });
        }
        step => step,
    };
    let internal = ToolError::Internal;
    let known = ctx.known_secrets(conn).map_err(internal)?;
    let before: BTreeSet<String> = secrets::stored(conn).map_err(|e| internal(e.to_string()))?.into_iter().collect();
    let progress = carry_out(ctx, conn, step, app)?;
    ctx.known_secrets(conn).map_err(internal)?;
    let after: BTreeSet<String> = secrets::stored(conn).map_err(|e| internal(e.to_string()))?.into_iter().collect();
    if !before.is_subset(&after) {
        let viewer = Viewer::new(&known);
        ctx.results.rewrite(|result| viewer.result(result));
    }
    Ok(progress)
}

fn carry_out(ctx: &AppContext, conn: &Connection, step: Step, app: Option<tauri::AppHandle>) -> Result<Progress, ToolError> {
    let internal = ToolError::Internal;
    let done = |target| Ok(Progress { target, stopping: None, restart: None, rotate: None });
    match step {
        Step::Run(_) => Err(internal("a run is started by apply".to_string())),
        Step::CreateServer { name, port } => {
            let issuer = format!("http://localhost:{port}");
            let id = auth_server::create(conn, &name, &format!("{issuer}/authorize"), &format!("{issuer}/token")).map_err(internal)?;
            done(Target::Server(id))
        }
        Step::UpdateServer { id, settings } => {
            // Its checks are about the values given.
            auth_server::update_settings(conn, id, &settings).map_err(ToolError::Arguments)?;
            done(Target::Server(id))
        }
        Step::StartServer { id } => {
            let mut running = ctx.running.lock().map_err(|e| internal(e.to_string()))?;
            auth_server::start(&ctx.db, conn, &mut running, id, app, &ctx.request_log).map_err(ToolError::Arguments)?;
            done(Target::Server(id))
        }
        Step::StopServer { id } | Step::RestartServer { id, .. } => {
            let restart = match step {
                Step::RestartServer { id, public_url } => Some((id, public_url)),
                _ => None,
            };
            let mut running = ctx.running.lock().map_err(|e| internal(e.to_string()))?;
            let stopping = auth_server::begin_stop(&mut running, id).map_err(ToolError::Arguments)?;
            Ok(Progress { target: Target::Server(id), stopping: Some(stopping), restart, rotate: None })
        }
        Step::RotateServerKeys { id } => {
            let rotate = ctx.running.lock().map_err(|e| internal(e.to_string()))?.key_ring(id).map_err(ToolError::Arguments)?;
            Ok(Progress { target: Target::Server(id), stopping: None, restart: None, rotate: Some(rotate) })
        }
        Step::AddServerClient { server_id } => {
            let client_id = auth_server::add_client(conn, server_id).map_err(internal)?;
            done(Target::ServerClient { server_id, client_id })
        }
        Step::SaveConfig { id: None, input, .. } => {
            let id = auth_client::create(conn, &input).map_err(internal)?;
            ctx.tool_made_configs.lock().map_err(|e| internal(e.to_string()))?.insert(id);
            done(Target::Config { id, tokens_cleared: false })
        }
        Step::SaveConfig { id: Some(id), input, clear_tokens, clear_key } => {
            let tx = conn.unchecked_transaction().map_err(|e| internal(e.to_string()))?;
            auth_client::update(&tx, id, &input).map_err(internal)?;
            if clear_key {
                auth_client::set_assertion_key(&tx, id, "").map_err(internal)?;
            }
            if clear_tokens {
                auth_client::save_refresh_token(&tx, id, "").map_err(internal)?;
            }
            tx.commit().map_err(|e| internal(e.to_string()))?;
            if clear_tokens {
                ctx.access_tokens.retire(id);
            }
            done(Target::Config { id, tokens_cleared: clear_tokens })
        }
    }
}

/// Waits for a stopping server and starts it again for a restart. Callers hold no locks. The
/// restart goes ahead even if full control ends meanwhile, rather than leave the server down.
pub fn finish(ctx: &AppContext, progress: Progress, app: Option<tauri::AppHandle>) -> Result<Target, ToolError> {
    if let Some(stopping) = progress.stopping {
        stopping.wait();
    }
    // Key generation is slow, so it runs without the database lock.
    if let Some((ring, retire_after)) = progress.rotate {
        let now = chrono::Utc::now().timestamp();
        ring.rotate(now, now + retire_after).map_err(ToolError::Internal)?;
    }
    if let Some((id, public_url)) = progress.restart {
        actions::start_server_if(ctx, id, app, |conn| {
            let server = find_server(ctx, conn, id).map_err(|_| "The server was deleted".to_string())?;
            if server.public_url == public_url {
                Ok(())
            } else {
                Err("The public URL was changed meanwhile, so the server was left stopped".to_string())
            }
        })
        .map_err(ToolError::Arguments)?;
    }
    Ok(progress.target)
}
