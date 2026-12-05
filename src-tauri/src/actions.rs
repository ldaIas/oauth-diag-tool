// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The operations behind the Tauri commands that other callers in the app can run too: the
//! client operations, and starting and stopping servers. Each client operation records its
//! outcome, failures included, in the results store; recording never changes what the caller gets back.
//!
//! Lock order: the database, then `running`, then the results, token and secret stores. No lock
//! is held across an await, or while waiting for a server to stop.

use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use crate::access_tokens::{find_access_token, AccessTokens};
use crate::auth_client::{self, AuthResponse, Login, LoginError, LoginPhase, LoginSettings, PendingLogins, ResolvedClientConfig, StartedBy};
use crate::auth_server::{self, RunningServers};
use crate::client_registration::{self, CheckResult, RegistrationMode, TokenAuthMethod};
use crate::discovery::{self, DiscoveryFailure, ResourceKind, ServerMetadataResponse};
use crate::jwks_verify;
use crate::jws;
use crate::mcp_probe::{self, ProbeReport};
use crate::net::{Net, Resolver, REQUEST_TIMEOUT};
use crate::redact::{self, Redactor};
use crate::request_log::{FlowKind, FlowStart, RequestLog};
use crate::secrets::{self, SecretMemory};
use crate::results::{OperationKind, Recorder, ResultStore, StoredOutcome, StoredText};

/// The app's shared state.
pub struct AppContext {
    pub db: Arc<Mutex<Connection>>,
    pub running: Mutex<RunningServers>,
    pub pending: PendingLogins,
    pub results: ResultStore,
    pub access_tokens: AccessTokens,
    /// Logins and refreshes that are running, by config.
    pub in_flight: InFlight,
    /// Configs that AI tools created since the app started and the user has not edited.
    pub tool_made_configs: Mutex<HashSet<i64>>,
    pub login_settings: LoginSettings,
    pub request_timeout: std::time::Duration,
    pub resolver: Resolver,
    pub request_log: RequestLog,
    secret_memory: SecretMemory,
}

/// Who runs an operation, and what it may reach.
pub struct Caller {
    /// Reached through `begin_flow`, so that every operation is in the request log.
    net: Net,
    started_by: StartedBy,
    on_phase: Box<dyn Fn(LoginPhase) + Send + Sync>,
}

impl Caller {
    pub fn user(ctx: &AppContext) -> Self {
        Self::new(Net::new(ctx.request_timeout, None), StartedBy::User, |_| {})
    }

    pub fn new(net: Net, started_by: StartedBy, on_phase: impl Fn(LoginPhase) + Send + Sync + 'static) -> Self {
        Self { net, started_by, on_phase: Box::new(on_phase) }
    }

    /// How one operation makes its requests, which the request log shows as one flow. `urls` are
    /// the ones it got besides its config's.
    fn begin_flow(&self, ctx: &AppContext, kind: FlowKind, config_id: Option<i64>, urls: &[&str]) -> Net {
        let config = config_id.and_then(|id| ctx.with_db(|conn| auth_client::lookup_config(conn, id)).ok());
        let mut secrets = KnownSecrets(urls.iter().flat_map(|url| secrets::in_url(url)).collect());
        if let Some(config) = &config {
            secrets.add_config(config);
        }
        let (config_name, grant_type, client_id) =
            config.map(|config| (config.name, config.grant_type, config.client_id)).unwrap_or_default();
        self.net.in_flow(ctx.request_log.begin(FlowStart {
            kind,
            started_by: self.started_by.into(),
            config_id,
            config_name,
            grant_type,
            client_id,
            secrets: secrets.0,
        }))
    }
}

/// Puts an operation's error in the request log, unless its requests already show one.
fn log_failure(net: &Net, error: Option<&str>) {
    if let (Some(flow), Some(error)) = (net.flow(), error) {
        flow.failed(error);
    }
}

/// An operation's answer, and the id of the stored result. There is none if the config was
/// deleted meanwhile.
pub struct Finished<T, E = String> {
    pub result: Result<T, E>,
    pub result_id: Option<u64>,
}

/// Counts the running token requests of each config. They read the config's URLs at the start
/// and save tokens at the end, so AI tools must not change the config in between.
#[derive(Clone, Default)]
pub struct InFlight(Arc<Mutex<HashMap<i64, usize>>>);

pub struct InFlightGuard(InFlight, i64);

impl InFlight {
    pub fn begin(&self, id: i64) -> InFlightGuard {
        *self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).entry(id).or_default() += 1;
        InFlightGuard(self.clone(), id)
    }

    pub fn is_busy(&self, id: i64) -> bool {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).contains_key(&id)
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut running = self.0 .0.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = running.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                running.remove(&self.1);
            }
        }
    }
}

impl AppContext {
    pub fn new(conn: Connection, running: RunningServers) -> Self {
        Self {
            db: Arc::new(Mutex::new(conn)),
            running: Mutex::new(running),
            pending: PendingLogins::default(),
            results: ResultStore::default(),
            access_tokens: AccessTokens::default(),
            in_flight: InFlight::default(),
            tool_made_configs: Mutex::default(),
            login_settings: LoginSettings::default(),
            request_timeout: REQUEST_TIMEOUT,
            resolver: Resolver::default(),
            request_log: RequestLog::default(),
            secret_memory: SecretMemory::default(),
        }
    }

    pub fn with_db<T>(&self, work: impl FnOnce(&Connection) -> Result<T, String>) -> Result<T, String> {
        let conn = self.db.lock().map_err(|e| e.to_string())?;
        work(&conn)
    }

    /// Every secret the app holds or has held since it started.
    pub fn known_secrets(&self, conn: &Connection) -> Result<Vec<String>, String> {
        let mut current = secrets::stored(conn).map_err(|e| e.to_string())?;
        current.extend(self.access_tokens.all());
        Ok(self.secret_memory.add(current))
    }

    /// Called when the UI reads a list, which it does after every edit, so that each value is
    /// seen before the next edit can replace it.
    pub fn remember_secrets(&self, conn: &Connection) {
        if let Err(e) = self.known_secrets(conn) {
            log::warn!("could not collect the secrets to hide: {}", e);
        }
    }
}

/// Values to hide wherever they appear in a recorded outcome.
#[derive(Default)]
struct KnownSecrets(Vec<String>);

impl KnownSecrets {
    fn add_config(&mut self, config: &ResolvedClientConfig) {
        self.0.push(config.client_secret.clone());
        self.0.extend(config.extra_params.iter().flat_map(|(name, value)| secrets::in_param(name, value)));
        for url in [&config.authorization_url, &config.token_url, &config.resource_url, &config.mcp_url] {
            self.0.extend(secrets::in_url(url));
        }
    }

    /// What the whole app holds right now; an operation may have started with older values, and
    /// its output can mention another config's.
    fn add_current(&mut self, ctx: &AppContext) {
        if let Ok(current) = ctx.with_db(|conn| ctx.known_secrets(conn)) {
            self.0.extend(current);
        }
    }
}

/// Redacts and stores the outcome of an operation on a saved config, along with the access
/// token it issued. A config deleted while the operation ran gets neither.
fn record(
    ctx: &AppContext,
    id: i64,
    kind: OperationKind,
    mut secrets: KnownSecrets,
    issued_token: Option<String>,
    outcome: impl FnOnce(&Recorder) -> StoredOutcome,
) -> Option<u64> {
    secrets.add_current(ctx);
    let redactor = Redactor::new(&secrets.0);
    let outcome = outcome(&Recorder(&redactor));
    ctx.with_db(|conn| {
        if !auth_client::exists(conn, id)? {
            return Ok(None);
        }
        if let Some(token) = issued_token {
            ctx.access_tokens.set(id, token);
        }
        Ok(Some(ctx.results.add(Some(id), kind, StoredText::default(), outcome)))
    })
    .unwrap_or_default()
}

fn record_response(
    ctx: &AppContext,
    id: i64,
    kind: OperationKind,
    mut secrets: KnownSecrets,
    result: Result<&AuthResponse, &str>,
) -> Option<u64> {
    let mut issued_token = None;
    if let Ok(response) = result {
        secrets.0.extend(redact::secrets_in_json(&response.body));
        if matches!(kind, OperationKind::Authorize | OperationKind::Refresh) {
            issued_token = find_access_token(&response.body);
        }
    }
    record(ctx, id, kind, secrets, issued_token, |r| match result {
        Ok(response) => r.response(response),
        Err(error) => r.failed(error),
    })
}

/// An edit by the user, who from then on relies on the config's URLs.
pub fn update_client_config(ctx: &AppContext, id: i64, config: &auth_client::ClientConfigInput) -> Result<(), String> {
    ctx.with_db(|conn| {
        ctx.tool_made_configs.lock().map_err(|e| e.to_string())?.remove(&id);
        auth_client::update(conn, id, config)
    })
}

/// Gives a config a new key for `private_key_jwt`: generated for `algorithm` (`RS256` or
/// `ML-DSA-65`), or read from `pem`. Not for async code: generating an RSA key takes a moment.
pub fn set_client_key(ctx: &AppContext, id: i64, source: ClientKeySource<'_>) -> Result<(), String> {
    let pem = match source {
        ClientKeySource::Generate(name) => {
            let algorithm = jws::Algorithm::from_name(name).ok_or_else(|| format!("Unsupported key algorithm \"{}\"; use RS256 or ML-DSA-65", name))?;
            jws::ClientKey::generate(algorithm)?.to_pem()?
        }
        ClientKeySource::Import(pem) => jws::ClientKey::from_pem(pem)?.to_pem()?,
        ClientKeySource::Remove => String::new(),
    };
    ctx.with_db(|conn| {
        ctx.tool_made_configs.lock().map_err(|e| e.to_string())?.remove(&id);
        auth_client::set_assertion_key(conn, id, &pem)
    })
}

pub enum ClientKeySource<'a> {
    Generate(&'a str),
    Import(&'a str),
    Remove,
}

/// Deletes a client config with its results and token.
pub fn delete_client_config(ctx: &AppContext, id: i64) -> Result<(), String> {
    ctx.with_db(|conn| {
        auth_client::delete(conn, id)?;
        // Still under the database lock, so a finishing operation cannot add entries in between.
        ctx.results.remove_config(id);
        ctx.access_tokens.remove(id);
        Ok(())
    })
}

/// The database lock is taken before `running`, and the port is bound under both, so a server
/// deleted meanwhile cannot be left running. Not for async code: it blocks.
pub fn start_server(ctx: &AppContext, id: i64, app_handle: Option<tauri::AppHandle>) -> Result<(), String> {
    start_server_if(ctx, id, app_handle, |_| Ok(()))
}

/// Starts the server only if `check` passes, under the same database lock.
pub fn start_server_if(
    ctx: &AppContext,
    id: i64,
    app_handle: Option<tauri::AppHandle>,
    check: impl FnOnce(&Connection) -> Result<(), String>,
) -> Result<(), String> {
    ctx.with_db(|conn| {
        check(conn)?;
        let mut running = ctx.running.lock().map_err(|e| e.to_string())?;
        auth_server::start(&ctx.db, conn, &mut running, id, app_handle, &ctx.request_log)
    })
}

/// Returns once the port is free. Not for async code: it blocks.
pub fn stop_server(ctx: &AppContext, id: i64) -> Result<(), String> {
    let stopping = {
        let mut running = ctx.running.lock().map_err(|e| e.to_string())?;
        auth_server::begin_stop(&mut running, id)?
    };
    stopping.wait();
    Ok(())
}

/// Stops the server and starts it again with its saved settings. If the start fails the server
/// stays stopped and the error says why.
pub fn restart_server(ctx: &AppContext, id: i64, app_handle: Option<tauri::AppHandle>) -> Result<(), String> {
    stop_server(ctx, id)?;
    start_server(ctx, id, app_handle)
}

/// Fails early, with the fix, when a request to this machine cannot succeed. This matters most
/// for the browser flow, where a failure would otherwise never reach the app.
async fn check_local_target(ctx: &AppContext, url: &str, metadata_document_client_id: Option<&str>) -> Result<(), String> {
    let Some(target) = auth_client::loopback_target(url) else {
        return Ok(());
    };
    let refused = auth_client::connection_refused(&target).await;
    let conn = ctx.db.lock().map_err(|e| e.to_string())?;
    if refused {
        let name = auth_server::server_name_on_port(&conn, target.port)?;
        return Err(auth_client::unreachable_message(url, target.port, name.as_deref()));
    }
    if let Some(client_id) = metadata_document_client_id {
        let running = ctx.running.lock().map_err(|e| e.to_string())?;
        if let Some(problem) = auth_server::local_cimd_problem(&conn, &running, target.port, client_id)? {
            return Err(problem);
        }
    }
    Ok(())
}

fn metadata_document_client_id(config: &ResolvedClientConfig) -> Option<&str> {
    (config.registration_mode == RegistrationMode::Cimd).then_some(config.client_id.as_str())
}

/// Stores the refresh token of a token response, if it has one.
fn save_refresh_token(ctx: &AppContext, id: i64, response: &AuthResponse) -> Result<(), String> {
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&response.body) {
        if let Some(token) = json.get("refresh_token").and_then(|v| v.as_str()) {
            let conn = ctx.db.lock().map_err(|e| e.to_string())?;
            let _ = auth_client::save_refresh_token(&conn, id, token);
        }
    }
    Ok(())
}

pub async fn authorize(ctx: &AppContext, id: i64) -> Result<AuthResponse, String> {
    let _in_flight = ctx.in_flight.begin(id);
    let config = ctx.with_db(|conn| auth_client::lookup_config(conn, id));
    authorize_as(ctx, id, config, &Caller::user(ctx)).await.result.map_err(LoginError::into_message)
}

/// Runs the config's grant. Callers hold its `in_flight` entry.
pub async fn authorize_as(
    ctx: &AppContext,
    id: i64,
    config: Result<ResolvedClientConfig, String>,
    caller: &Caller,
) -> Finished<AuthResponse, LoginError> {
    log::info!("authorize_client called: id={}", id);
    let net = caller.begin_flow(ctx, FlowKind::Authorize, Some(id), &[]);
    let mut secrets = KnownSecrets::default();
    let result = match config {
        Ok(config) => run_authorize(ctx, config, caller, &net, &mut secrets).await,
        Err(error) => Err(error.into()),
    };
    let recorded = result.as_ref().map_err(LoginError::message);
    log_failure(&net, recorded.err());
    let result_id = record_response(ctx, id, OperationKind::Authorize, secrets, recorded);
    Finished { result, result_id }
}

async fn run_authorize(
    ctx: &AppContext,
    config: ResolvedClientConfig,
    caller: &Caller,
    net: &Net,
    secrets: &mut KnownSecrets,
) -> Result<AuthResponse, LoginError> {
    let id = config.id;
    secrets.add_config(&config);
    let first_url = if config.grant_type == "authorization_code" { &config.authorization_url } else { &config.token_url };
    check_local_target(ctx, first_url, metadata_document_client_id(&config)).await?;

    let response = match config.grant_type.as_str() {
        "authorization_code" => {
            let (_place, cancelled) = ctx.pending.begin(id, &config.name, caller.started_by).await?;
            let login = Login {
                net,
                settings: &ctx.login_settings,
                started_by: caller.started_by,
                cancelled,
                on_phase: caller.on_phase.as_ref(),
            };
            auth_client::authorize_code_flow(config, login, &mut secrets.0).await?
        }
        "client_credentials" => auth_client::authorize_client_credentials(net, config).await?,
        other => return Err(format!("Unsupported grant type: {}", other).into()),
    };
    save_refresh_token(ctx, id, &response)?;
    Ok(response)
}

/// A saved refresh token with the config it belongs to.
pub struct RefreshInput {
    pub config: ResolvedClientConfig,
    refresh_token: String,
    disabled: HashSet<String>,
}

pub fn refresh_input(conn: &Connection, id: i64) -> Result<RefreshInput, String> {
    let config = auth_client::lookup_config(conn, id)?;
    let refresh_token = auth_client::lookup_refresh_token(conn, id)?;
    if refresh_token.is_empty() {
        return Err("No refresh token stored for this config".to_string());
    }
    let disabled = auth_client::lookup_disabled_refresh_params(conn, id)?;
    Ok(RefreshInput { config, refresh_token, disabled })
}

pub async fn refresh(ctx: &AppContext, id: i64) -> Result<AuthResponse, String> {
    let _in_flight = ctx.in_flight.begin(id);
    let input = ctx.with_db(|conn| refresh_input(conn, id));
    refresh_as(ctx, id, input, &Caller::user(ctx)).await.result
}

/// Callers hold the config's `in_flight` entry.
pub async fn refresh_as(ctx: &AppContext, id: i64, input: Result<RefreshInput, String>, caller: &Caller) -> Finished<AuthResponse> {
    log::info!("refresh_token called: id={}", id);
    let net = caller.begin_flow(ctx, FlowKind::Refresh, Some(id), &[]);
    let mut secrets = KnownSecrets::default();
    let result = match input {
        Ok(input) => run_refresh(ctx, input, &net, &mut secrets).await,
        Err(error) => Err(error),
    };
    log_failure(&net, result.as_ref().err().map(String::as_str));
    let result_id = record_response(ctx, id, OperationKind::Refresh, secrets, result.as_ref().map_err(String::as_str));
    Finished { result, result_id }
}

async fn run_refresh(ctx: &AppContext, input: RefreshInput, net: &Net, secrets: &mut KnownSecrets) -> Result<AuthResponse, String> {
    let RefreshInput { config, refresh_token, disabled } = input;
    secrets.add_config(&config);
    secrets.0.push(refresh_token.clone());
    check_local_target(ctx, &config.token_url, metadata_document_client_id(&config)).await?;
    let resource = auth_client::refresh_resource_param(&config, &disabled);

    let response = auth_client::refresh_token_flow(net, &config, refresh_token, resource, disabled).await?;
    // A server that rotates refresh tokens sends a new one.
    save_refresh_token(ctx, config.id, &response)?;
    Ok(response)
}

pub async fn call_resource(ctx: &AppContext, id: i64, access_token: &str) -> Result<AuthResponse, String> {
    let url = config_for_token(ctx, id, access_token).map(|config| config.resource_url);
    call_resource_as(ctx, id, url, access_token, &Caller::user(ctx)).await.result
}

pub async fn call_resource_as(
    ctx: &AppContext,
    id: i64,
    resource_url: Result<String, String>,
    access_token: &str,
    caller: &Caller,
) -> Finished<AuthResponse> {
    log::info!("call_resource called: id={}", id);
    let net = caller.begin_flow(ctx, FlowKind::Resource, Some(id), &[]);
    let run = async {
        let resource_url = resource_url?;
        check_local_target(ctx, &resource_url, None).await?;
        auth_client::call_resource(&net, &resource_url, access_token).await
    };
    let result = run.await;
    log_failure(&net, result.as_ref().err().map(String::as_str));
    let secrets = KnownSecrets(vec![access_token.to_string()]);
    let result_id = record_response(ctx, id, OperationKind::Resource, secrets, result.as_ref().map_err(String::as_str));
    Finished { result, result_id }
}

/// The config a token is about to be sent for, read together with whether the token may be.
fn config_for_token(ctx: &AppContext, id: i64, access_token: &str) -> Result<ResolvedClientConfig, String> {
    ctx.with_db(|conn| {
        if ctx.access_tokens.is_retired(id, access_token) {
            return Err("This access token was cleared when the configuration changed. Authorize again to get a new one.".to_string());
        }
        auth_client::lookup_config(conn, id)
    })
}

pub async fn probe_mcp(ctx: &AppContext, id: i64, access_token: &str) -> Result<ProbeReport, String> {
    let url = config_for_token(ctx, id, access_token).map(|config| config.mcp_url);
    probe_mcp_as(ctx, id, url, access_token, &Caller::user(ctx)).await.result
}

pub async fn probe_mcp_as(
    ctx: &AppContext,
    id: i64,
    mcp_url: Result<String, String>,
    access_token: &str,
    caller: &Caller,
) -> Finished<ProbeReport> {
    log::info!("probe_mcp called: id={}", id);
    let net = caller.begin_flow(ctx, FlowKind::McpProbe, Some(id), &[]);
    let run = async {
        let mcp_url = mcp_url?;
        check_local_target(ctx, &mcp_url, None).await?;
        mcp_probe::probe(&net, &mcp_url, access_token).await
    };
    let result = run.await;
    log_failure(&net, result.as_ref().err().map(String::as_str));
    for step in result.iter().flat_map(|report| &report.steps).filter(|step| !step.ok && step.status < 400) {
        log_failure(&net, Some(&step.problem));
    }
    let secrets = KnownSecrets(vec![access_token.to_string()]);
    let result_id = record(ctx, id, OperationKind::McpProbe, secrets, None, |r| match &result {
        Ok(report) => r.probe(report),
        Err(error) => r.failed(error),
    });
    Finished { result, result_id }
}

pub async fn verify_client_document(ctx: &AppContext, id: i64) -> Result<Vec<CheckResult>, String> {
    let config = ctx.with_db(|conn| auth_client::lookup_config(conn, id));
    verify_client_document_as(ctx, id, config, &Caller::user(ctx)).await.result
}

pub async fn verify_client_document_as(
    ctx: &AppContext,
    id: i64,
    config: Result<ResolvedClientConfig, String>,
    caller: &Caller,
) -> Finished<Vec<CheckResult>> {
    log::info!("verify_client_document called: id={}", id);
    let net = caller.begin_flow(ctx, FlowKind::VerifyDocument, Some(id), &[]);
    let result = match config {
        Ok(config) => run_verify_client_document(&config, &net).await,
        Err(error) => Err(error),
    };
    log_failure(&net, result.as_ref().err().map(String::as_str));
    for check in result.iter().flatten().filter(|check| !check.passed) {
        log_failure(&net, Some(&check.message));
    }
    let result_id = record(ctx, id, OperationKind::VerifyDocument, KnownSecrets::default(), None, |r| match &result {
        Ok(checks) => r.checks(checks),
        Err(error) => r.failed(error),
    });
    Finished { result, result_id }
}

async fn run_verify_client_document(config: &ResolvedClientConfig, net: &Net) -> Result<Vec<CheckResult>, String> {
    if config.registration_mode != RegistrationMode::Cimd {
        return Err("This configuration does not use a client metadata document".to_string());
    }
    let subject = client_registration::DocumentSubject {
        config_id: config.id,
        client_id: &config.client_id,
        client_name: &config.name,
        scopes: &config.scopes,
        signing_alg: &config.signing_alg,
        serve_locally: config.serve_client_metadata,
        jwks: auth_client::document_jwks(config)?,
    };
    Ok(client_registration::verify_client_document(net, &subject).await)
}

/// Checks a token against the JWKS of the config's issuer. The token is only read, never sent.
pub async fn verify_token(ctx: &AppContext, id: i64, token: &str) -> Result<Vec<CheckResult>, String> {
    let issuer = ctx.with_db(|conn| auth_client::issuer_url(conn, id));
    verify_token_as(ctx, id, issuer, token, &Caller::user(ctx)).await.result
}

/// `issuer` is the config's issuer URL, or why it cannot be used.
pub async fn verify_token_as(
    ctx: &AppContext,
    id: i64,
    issuer: Result<String, String>,
    token: &str,
    caller: &Caller,
) -> Finished<Vec<CheckResult>> {
    log::info!("verify_token called: id={}", id);
    let net = caller.begin_flow(ctx, FlowKind::VerifyToken, Some(id), &[]);
    let result = match issuer {
        Ok(issuer) => jwks_verify::verify_token(&net, &issuer, token).await,
        Err(error) => Err(error),
    };
    log_failure(&net, result.as_ref().err().map(String::as_str));
    for check in result.iter().flatten().filter(|check| !check.passed) {
        log_failure(&net, Some(&check.message));
    }
    let secrets = KnownSecrets(vec![token.to_string()]);
    let result_id = record(ctx, id, OperationKind::VerifyToken, secrets, None, |r| match &result {
        Ok(checks) => r.checks(checks),
        Err(error) => r.failed(error),
    });
    Finished { result, result_id }
}

/// Asks the config's introspection endpoint about its access token, with the config's credentials.
pub async fn introspect_token(ctx: &AppContext, id: i64, access_token: &str) -> Result<AuthResponse, String> {
    let config = config_for_token(ctx, id, access_token);
    introspect_token_as(ctx, id, config, access_token, &Caller::user(ctx)).await.result
}

pub async fn introspect_token_as(
    ctx: &AppContext,
    id: i64,
    config: Result<ResolvedClientConfig, String>,
    access_token: &str,
    caller: &Caller,
) -> Finished<AuthResponse> {
    log::info!("introspect_token called: id={}", id);
    let net = caller.begin_flow(ctx, FlowKind::Introspect, Some(id), &[]);
    let run = async {
        let config = config?;
        check_local_target(ctx, config.introspection_url.trim(), metadata_document_client_id(&config)).await?;
        auth_client::introspect_token(&net, &config, access_token).await
    };
    let result = run.await;
    log_failure(&net, result.as_ref().err().map(String::as_str));
    let secrets = KnownSecrets(vec![access_token.to_string()]);
    let result_id = record_response(ctx, id, OperationKind::Introspect, secrets, result.as_ref().map_err(String::as_str));
    Finished { result, result_id }
}

/// Replaces a running OpenID Provider's signing keys. The old ones stay published until the
/// tokens they signed have expired. Blocks while the new keys are generated.
pub fn rotate_server_keys(ctx: &AppContext, id: i64) -> Result<(), String> {
    let (ring, retire_after) = ctx.running.lock().map_err(|e| e.to_string())?.key_ring(id)?;
    let now = chrono::Utc::now().timestamp();
    ring.rotate(now, now + retire_after)
}

pub async fn register_client(
    ctx: &AppContext,
    registration_endpoint: &str,
    client_name: &str,
    scopes: &str,
    token_auth_method: TokenAuthMethod,
    signing_alg: &str,
    jwks: &str,
) -> Result<AuthResponse, String> {
    log::info!("register_client called: endpoint={}", registration_endpoint);
    let mut body = client_registration::registration_request(client_name, &auth_client::callback_url(), token_auth_method, scopes, signing_alg);
    if token_auth_method == TokenAuthMethod::PrivateKeyJwt {
        let jwks: serde_json::Value = serde_json::from_str(jwks)
            .map_err(|_| "private_key_jwt registers the configuration's public key: generate or import a key and save the configuration first".to_string())?;
        body = client_registration::with_private_key_jwt(body, &jwks);
    }
    let net = Caller::user(ctx).begin_flow(ctx, FlowKind::Registration, None, &[registration_endpoint]);
    let result = client_registration::register_client(&net, registration_endpoint, &body).await;
    log_failure(&net, result.as_ref().err().map(String::as_str));

    let mut secrets = KnownSecrets(result.as_ref().map(|response| redact::secrets_in_json(&response.body)).unwrap_or_default());
    secrets.0.extend(secrets::in_url(registration_endpoint));
    secrets.add_current(ctx);
    let redactor = Redactor::new(&secrets.0);
    let recorder = Recorder(&redactor);
    let outcome = match &result {
        Ok(response) => recorder.response(response),
        Err(error) => recorder.failed(error),
    };
    ctx.results.add(None, OperationKind::Registration, recorder.text(registration_endpoint), outcome);
    result
}

pub async fn discover(
    ctx: &AppContext,
    resource_url: &str,
    kind: ResourceKind,
    issuer_url: &str,
) -> Result<ServerMetadataResponse, DiscoveryFailure> {
    discover_as(ctx, resource_url, kind, issuer_url, &Caller::user(ctx)).await.result
}

pub async fn discover_as(
    ctx: &AppContext,
    resource_url: &str,
    kind: ResourceKind,
    issuer_url: &str,
    caller: &Caller,
) -> Finished<ServerMetadataResponse, DiscoveryFailure> {
    let net = caller.begin_flow(ctx, FlowKind::Discovery, None, &[issuer_url, resource_url]);
    let result = discovery::discover(&net, resource_url, kind, issuer_url).await;
    log_failure(&net, result.as_ref().err().map(|failure| failure.error.as_str()));
    let mut secrets = KnownSecrets(secrets::in_url(issuer_url));
    secrets.0.extend(secrets::in_url(resource_url));
    secrets.add_current(ctx);
    let redactor = Redactor::new(&secrets.0);
    let recorder = Recorder(&redactor);
    let target = if resource_url.trim().is_empty() { issuer_url } else { resource_url };
    let result_id = ctx.results.add(None, OperationKind::Discovery, recorder.text(target), recorder.discovery(&result));
    Finished { result, result_id: Some(result_id) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_client::ClientConfigInput;
    use crate::client_registration::AssertionAudience;
    use axum::routing::{get, post};
    use axum::Router;
    use serde_json::{json, Value};
    use std::future::Future;

    fn run<F: Future<Output = ()> + 'static>(test: impl FnOnce(Arc<AppContext>) -> F) {
        let ctx = Arc::new(AppContext::new(
            crate::db::open_test_connection(),
            RunningServers::new(tokio::runtime::Runtime::new().unwrap()),
        ));
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let test = test(ctx.clone());
        runtime.block_on(test);
        drop(runtime);
    }

    async fn serve(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        base
    }

    fn replying(body: Value) -> axum::routing::MethodRouter {
        post(move || async move { axum::Json(body) })
    }

    fn input(base: &str) -> ClientConfigInput {
        ClientConfigInput {
            name: "c".into(),
            issuer_url: String::new(),
            authorization_url: format!("{base}/authorize"),
            token_url: format!("{base}/token"),
            client_id: "the-client".into(),
            client_secret: "plantedsecret01".into(),
            scopes: "openid".into(),
            grant_type: "client_credentials".into(),
            extra_params: "{}".into(),
            disabled_params: "{}".into(),
            disabled_token_params: "{}".into(),
            scopes_supported: String::new(),
            disabled_refresh_params: "{}".into(),
            resource_url: format!("{base}/resource"),
            registration_mode: RegistrationMode::Preregistered,
            token_auth_method: TokenAuthMethod::None,
            serve_client_metadata: false,
            mcp_url: format!("{base}/mcp"),
            token_for_mcp: false,
            signing_alg: String::new(),
            signing_algs_supported: String::new(),
            introspection_url: format!("{base}/introspect"),
            assertion_audience: AssertionAudience::Endpoint,
        }
    }

    fn create(ctx: &AppContext, config: &ClientConfigInput) -> i64 {
        ctx.with_db(|conn| auth_client::create(conn, config)).unwrap()
    }

    fn update(ctx: &AppContext, id: i64, config: &ClientConfigInput) {
        ctx.with_db(|conn| auth_client::update(conn, id, config)).unwrap();
    }

    fn refresh_token_of(ctx: &AppContext, id: i64) -> String {
        ctx.with_db(|conn| auth_client::lookup_refresh_token(conn, id)).unwrap()
    }

    fn assert_no_secrets(ctx: &AppContext, id: i64) {
        let stored = serde_json::to_string(&(ctx.results.for_config(id), ctx.results.without_config())).unwrap();
        assert!(!stored.contains("planted"), "{stored}");
    }

    fn latest_error(ctx: &AppContext, id: i64) -> String {
        match &ctx.results.for_config(id)[0].outcome {
            StoredOutcome::Failed { error, .. } => error.text.clone(),
            other => panic!("expected a failure, got {other:?}"),
        }
    }

    async fn unused_base() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port())
    }

    #[test]
    fn authorize_saves_tokens_and_records_a_redacted_result() {
        run(|ctx| async move {
            let body = json!({ "access_token": "plantedaccess1", "refresh_token": "plantedrefresh1", "echo": "plantedsecret01", "scope": "openid" });
            let expected = body.to_string();
            let base = serve(Router::new().route("/token", replying(body))).await;
            let id = create(&ctx, &input(&base));

            let response = authorize(&ctx, id).await.unwrap();

            assert_eq!(serde_json::from_str::<Value>(&response.body).unwrap().to_string(), expected);
            assert_eq!(ctx.access_tokens.get(id).as_deref(), Some("plantedaccess1"));
            assert_eq!(refresh_token_of(&ctx, id), "plantedrefresh1");
            let results = ctx.results.for_config(id);
            assert_eq!((results.len(), results[0].kind, results[0].config_id), (1, OperationKind::Authorize, Some(id)));
            assert!(serde_json::to_string(&results).unwrap().contains("openid"));
            assert_no_secrets(&ctx, id);
        });
    }

    #[test]
    fn refresh_rotates_both_tokens() {
        run(|ctx| async move {
            let base = serve(Router::new().route("/token", post(|form: String| async move {
                assert!(form.contains("refresh_token=plantedold1"), "{form}");
                axum::Json(json!({ "access_token": "plantednew1", "refresh_token": "plantedrotated1", "echo": form }))
            })))
            .await;
            let id = create(&ctx, &input(&base));
            assert_eq!(refresh(&ctx, id).await.unwrap_err(), "No refresh token stored for this config");
            assert_eq!(latest_error(&ctx, id), "No refresh token stored for this config");

            ctx.with_db(|conn| auth_client::save_refresh_token(conn, id, "plantedold1")).unwrap();
            refresh(&ctx, id).await.unwrap();

            assert_eq!(refresh_token_of(&ctx, id), "plantedrotated1");
            assert_eq!(ctx.access_tokens.get(id).as_deref(), Some("plantednew1"));
            assert_no_secrets(&ctx, id);
        });
    }

    #[test]
    fn the_newest_token_survives_failures_and_edits() {
        run(|ctx| async move {
            let good = serve(Router::new().route("/token", replying(json!({ "access_token": "plantedkeep1" })))).await;
            let refused = serve(Router::new().route("/token", replying(json!({ "error": "invalid_client" })))).await;
            let id = create(&ctx, &input(&good));
            authorize(&ctx, id).await.unwrap();

            update(&ctx, id, &input(&refused));
            authorize(&ctx, id).await.unwrap();
            update(&ctx, id, &input(&unused_base().await));
            authorize(&ctx, id).await.unwrap_err();

            assert_eq!(ctx.access_tokens.get(id).as_deref(), Some("plantedkeep1"));
            assert_eq!(ctx.results.for_config(id).len(), 3);
        });
    }

    #[test]
    fn unreachable_targets_and_bad_grant_types_are_recorded_as_failures() {
        run(|ctx| async move {
            let base = unused_base().await;
            let id = create(&ctx, &input(&base));
            let error = authorize(&ctx, id).await.unwrap_err();
            assert!(error.starts_with("Nothing is answering at"), "{error}");
            assert_eq!(latest_error(&ctx, id), error);
            call_resource(&ctx, id, "plantedtoken1").await.unwrap_err();
            assert!(probe_mcp(&ctx, id, "plantedtoken1").await.is_err());
            let error = verify_client_document(&ctx, id).await.unwrap_err();
            assert_eq!(error, "This configuration does not use a client metadata document");

            let kinds: Vec<_> = ctx.results.for_config(id).iter().map(|r| r.kind).collect();
            use OperationKind::*;
            assert_eq!(kinds, [VerifyDocument, McpProbe, Resource, Authorize]);

            let odd = create(&ctx, &ClientConfigInput { grant_type: "implicit".into(), ..input("https://remote.invalid") });
            assert_eq!(authorize(&ctx, odd).await.unwrap_err(), "Unsupported grant type: implicit");
            assert_eq!(latest_error(&ctx, odd), "Unsupported grant type: implicit");
        });
    }

    #[test]
    fn a_second_authorization_is_refused_while_one_is_pending() {
        run(|ctx| async move {
            let base = serve(Router::new()).await;
            let id = create(&ctx, &ClientConfigInput { grant_type: "authorization_code".into(), ..input(&base) });
            let (_place, mut cancelled) = ctx.pending.begin(id, "c", StartedBy::User).await.unwrap();

            let error = authorize(&ctx, id).await.unwrap_err();

            assert_eq!(error, "An authorization is already in progress for this configuration. Cancel it first.");
            assert_eq!(latest_error(&ctx, id), error);
            ctx.pending.cancel(id);
            assert_eq!(cancelled.try_recv(), Ok(()), "the first flow must stay cancellable");
        });
    }

    #[test]
    fn resource_and_probe_results_hide_the_token_that_was_sent() {
        run(|ctx| async move {
            let echo = |headers: axum::http::HeaderMap| async move { format!("you sent {:?}", headers["authorization"]) };
            let base = serve(Router::new().route("/resource", get(echo)).route("/mcp", post(echo))).await;
            let id = create(&ctx, &input(&base));

            let response = call_resource(&ctx, id, "plantedopaque").await.unwrap();
            assert!(response.body.contains("plantedopaque"));
            let report = probe_mcp(&ctx, id, "plantedopaque").await.unwrap();
            assert!(report.steps[0].body.contains("plantedopaque"));

            assert_eq!(ctx.results.for_config(id).len(), 2);
            assert_eq!(ctx.access_tokens.get(id), None, "only token requests set the access token");
            assert_no_secrets(&ctx, id);
        });
    }

    #[test]
    fn deleting_a_config_removes_its_results_and_token() {
        run(|ctx| async move {
            let base = serve(Router::new().route("/token", replying(json!({ "access_token": "plantedaccess1" })))).await;
            let (id, other) = (create(&ctx, &input(&base)), create(&ctx, &input(&base)));
            authorize(&ctx, id).await.unwrap();
            authorize(&ctx, other).await.unwrap();

            delete_client_config(&ctx, id).unwrap();

            assert!(ctx.results.for_config(id).is_empty());
            assert_eq!(ctx.access_tokens.get(id), None);
            assert_eq!(ctx.results.for_config(other).len(), 1);
            assert!(ctx.access_tokens.get(other).is_some());
        });
    }

    #[test]
    fn an_operation_that_finishes_after_deletion_leaves_nothing_behind() {
        run(|ctx| async move {
            let arrived = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let (handler_arrived, handler_release) = (arrived.clone(), release.clone());
            let base = serve(Router::new().route("/token", post(move || async move {
                handler_arrived.notify_one();
                handler_release.notified().await;
                axum::Json(json!({ "access_token": "plantedlate1" }))
            })))
            .await;
            let id = create(&ctx, &input(&base));
            let task_ctx = ctx.clone();
            let task = tokio::spawn(async move { authorize(&task_ctx, id).await });
            arrived.notified().await;
            delete_client_config(&ctx, id).unwrap();
            release.notify_one();

            assert_eq!(task.await.unwrap().unwrap().status_code, 200);
            assert!(ctx.results.for_config(id).is_empty());
            assert_eq!(ctx.access_tokens.get(id), None);
        });
    }

    #[test]
    fn unknown_configs_fail_without_being_recorded() {
        run(|ctx| async move {
            assert_eq!(authorize(&ctx, 99).await.unwrap_err(), "Query returned no rows");
            assert!(ctx.results.for_config(99).is_empty());
        });
    }

    #[test]
    fn discovery_and_registration_are_kept_without_a_config() {
        run(|ctx| async move {
            let base = serve(Router::new().route(
                "/register",
                replying(json!({ "client_id": "new-client", "client_secret": "plantedreg1", "registration_access_token": "plantedreg2" })),
            ))
            .await;
            let endpoint = format!("{base}/register?token=plantedquery");
            let response = register_client(&ctx, &endpoint, "n", "", TokenAuthMethod::None, "", "").await.unwrap();
            assert!(response.body.contains("plantedreg1"));
            register_client(&ctx, "ftp://u:plantedpw@h.test", "n", "", TokenAuthMethod::None, "", "").await.unwrap_err();
            discover(&ctx, "", ResourceKind::Resource, &base).await.err().expect("no metadata is served");

            let results = ctx.results.without_config();
            use OperationKind::*;
            assert_eq!(results.iter().map(|r| r.kind).collect::<Vec<_>>(), [Discovery, Registration, Registration]);
            assert!(results.iter().all(|r| r.config_id.is_none()));
            assert_eq!(results[0].target.text, base);
            let StoredOutcome::Failed { trace, .. } = &results[0].outcome else { panic!("{results:?}") };
            assert!(!trace.is_empty());
            assert!(serde_json::to_string(&results).unwrap().contains("new-client"));
            assert_no_secrets(&ctx, 0);
        });
    }

    #[test]
    fn results_hide_secrets_of_other_configs_and_unlisted_params() {
        run(|ctx| async move {
            let base = serve(Router::new().route("/token", replying(json!({ "note": "saw plantedsecret01 and plantedpin77" })))).await;
            let id = create(&ctx, &input(&base));
            let extra = json!({ "x_pin": "plantedpin77" }).to_string();
            let other = create(&ctx, &ClientConfigInput { client_secret: "unrelated-value-1".into(), extra_params: extra, ..input(&base) });
            authorize(&ctx, id).await.unwrap();
            authorize(&ctx, other).await.unwrap();
            assert_no_secrets(&ctx, id);
            assert_no_secrets(&ctx, other);
        });
    }

    #[test]
    fn the_last_reference_can_be_dropped_in_async_code() {
        let ctx = Arc::new(AppContext::new(
            crate::db::open_test_connection(),
            RunningServers::new(tokio::runtime::Runtime::new().unwrap()),
        ));
        tokio::runtime::Runtime::new().unwrap().block_on(async move { drop(ctx) });
    }

    fn server_on_free_port(ctx: &AppContext) -> (i64, u16) {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let url = format!("http://localhost:{port}");
        let id = ctx.with_db(|conn| auth_server::create(conn, "s", &url, &format!("{url}/token"))).unwrap();
        (id, port)
    }

    fn eventually(what: &str, condition: impl Fn() -> bool) {
        for _ in 0..500 {
            if condition() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("timed out: {what}");
    }

    #[test]
    fn starting_a_server_waits_for_the_database_before_taking_running() {
        let ctx = Arc::new(AppContext::new(
            crate::db::open_test_connection(),
            RunningServers::new(tokio::runtime::Runtime::new().unwrap()),
        ));
        let (id, _) = server_on_free_port(&ctx);
        let conn = ctx.db.lock().unwrap();
        let thread_ctx = ctx.clone();
        let starting = std::thread::spawn(move || start_server(&thread_ctx, id, None));
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(5));
            assert!(ctx.running.try_lock().is_ok(), "a reader holding the database could not finish");
        }
        assert!(!auth_server::get_all(&conn, &ctx.running.lock().unwrap()).unwrap()[0].running);
        drop(conn);
        starting.join().unwrap().unwrap();
        assert!(ctx.running.lock().unwrap().is_running(&id));
        restart_server(&ctx, id, None).unwrap();
        stop_server(&ctx, id).unwrap();
        assert_eq!(stop_server(&ctx, id).unwrap_err(), "Server is not running");
    }

    #[test]
    fn stopping_a_server_does_not_hold_running_while_requests_need_the_database() {
        use std::io::Write;
        let ctx = Arc::new(AppContext::new(
            crate::db::open_test_connection(),
            RunningServers::new(tokio::runtime::Runtime::new().unwrap()),
        ));
        let (id, port) = server_on_free_port(&ctx);
        start_server(&ctx, id, None).unwrap();
        let conn = ctx.db.lock().unwrap();
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let body = "grant_type=client_credentials&client_id=c&client_secret=s";
        write!(
            stream,
            "POST /token HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let thread_ctx = ctx.clone();
        let stopping = std::thread::spawn(move || stop_server(&thread_ctx, id));
        eventually("the server leaves the running list", || ctx.running.try_lock().is_ok_and(|r| !r.is_running(&id)));
        assert!(!stopping.is_finished(), "the open request should still hold the stop up");
        assert!(ctx.running.try_lock().is_ok());
        drop(conn);
        drop(stream);
        stopping.join().unwrap().unwrap();
    }

    #[test]
    fn operations_can_run_on_any_thread() {
        fn assert_send<T: Send>(_: T) {}
        run(|ctx| async move {
            assert_send(authorize(&ctx, 1));
            assert_send(refresh(&ctx, 1));
            assert_send(probe_mcp(&ctx, 1, ""));
            assert_send(discover(&ctx, "", ResourceKind::Mcp, ""));
        });
    }
}
