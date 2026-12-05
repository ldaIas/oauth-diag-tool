// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The logins and tests AI tools can run: planning one, deciding whether the user has to approve
//! it, and running it.
//!
//! What needs the user's approval
//! - A browser login asks every time, because it shows the user a sign-in page.
//! - A client credentials login, a refresh, a resource call, an MCP probe, a token introspection
//!   and a document check ask once for each configuration, kind and set of URLs. That the user made the configuration
//!   is no approval: a click on a button is one request the user wanted, and an AI tool may have
//!   been talked into it.
//! - Discovery asks once for each origin, those it is pointed to on the way included. A token
//!   check sends nothing saved either (it fetches metadata and keys and checks the token here),
//!   so it follows the same rule and shares those approvals.
//! - Nothing asks when every request goes to a running server of this app, over its own port,
//!   unless that server would fetch a client metadata document from somewhere.
//!
//! Approvals are remembered in memory, for one access key, until the configuration or its URLs
//! change, full control ends, the key is replaced or the app closes. Names are looked up only
//! after the approval. A name that then turns out to lead to this computer or a private network
//! gets no request: the user is asked again, with that said.

use reqwest::Url;
use rusqlite::Connection;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use super::activity::AnnounceOnDrop;
use super::approvals::{display, ApprovalPrompt, Fingerprint, PromptChange};
use super::arguments::GRANT_TYPES;
use super::changes::{self, invalid, quoted, Change, Plan, Step};
use super::runs::{ActiveRun, RunKind, RunState};
use super::settings::{self, KeyHash};
use super::tools::{self, ToolError};
use super::views::Viewer;
use super::{ControlMcpNotice, Shared, ToolRunOutcome};
use crate::actions::{self, AppContext, Caller, InFlightGuard, RefreshInput};
use crate::auth_client::{self, ClientConfig, LoginError, LoginPhase, ResolvedClientConfig, StartedBy, CALLBACK_PORT};
use crate::auth_server;
use crate::cimd::{classify_client_id, ClientIdKind};
use crate::client_registration::{credential_style, local_document_url, CredentialStyle, RegistrationMode};
use crate::discovery::ResourceKind;
use crate::net::{Destination, Guard, Host, Net, OwnPorts, Reach};

const MAX_GRANTS: usize = 100;
const MAX_NAMES: usize = 100;
const MAX_TEXT_SHOWN: usize = 2000;

#[derive(Clone, PartialEq)]
pub enum Operation {
    Login { config_id: i64 },
    Refresh { config_id: i64 },
    CallResource { config_id: i64 },
    ProbeMcp { config_id: i64 },
    VerifyDocument { config_id: i64 },
    /// `found` is an origin the issuer's metadata pointed to for its keys.
    VerifyToken { config_id: i64, found: Option<String> },
    Introspect { config_id: i64 },
    /// `found` is an origin that the discovery was pointed to.
    Discover { resource_url: String, kind: ResourceKind, issuer_url: String, found: Option<String> },
}

impl Operation {
    pub fn kind(&self) -> RunKind {
        match self {
            Operation::Login { .. } => RunKind::Login,
            Operation::Refresh { .. } => RunKind::Refresh,
            Operation::CallResource { .. } => RunKind::CallResource,
            Operation::ProbeMcp { .. } => RunKind::ProbeMcp,
            Operation::VerifyDocument { .. } => RunKind::VerifyDocument,
            Operation::VerifyToken { .. } => RunKind::VerifyToken,
            Operation::Introspect { .. } => RunKind::Introspect,
            Operation::Discover { .. } => RunKind::Discover,
        }
    }

    fn config_id(&self) -> Option<i64> {
        match self {
            Operation::Login { config_id }
            | Operation::Refresh { config_id }
            | Operation::CallResource { config_id }
            | Operation::ProbeMcp { config_id }
            | Operation::VerifyDocument { config_id }
            | Operation::VerifyToken { config_id, .. }
            | Operation::Introspect { config_id } => Some(*config_id),
            Operation::Discover { .. } => None,
        }
    }

    /// Why it has to wait for something that is running.
    pub fn conflict(&self, ctx: &AppContext) -> Option<String> {
        let (Operation::Login { config_id } | Operation::Refresh { config_id }) = self else {
            return None;
        };
        let login = matches!(self, Operation::Login { .. }).then(|| ctx.pending.conflict(*config_id)).flatten();
        login.or_else(|| {
            let busy = ctx.in_flight.is_busy(*config_id);
            busy.then(|| "A login or token request is running for this configuration. Try again when it is done.".to_string())
        })
    }
}

/// Something the user approved once and is not asked about again.
#[derive(Clone, PartialEq)]
pub enum Grant {
    /// The fingerprint covers the configuration, its URLs and where they lead.
    Config { id: i64, kind: RunKind, fingerprint: Fingerprint },
    Discovery(Destination),
}

#[derive(Default)]
struct GrantState {
    list: VecDeque<(KeyHash, Grant)>,
    /// Names that turned out to lead closer than the public internet.
    names: HashMap<String, Reach>,
}

#[derive(Default)]
pub struct Grants(Mutex<GrantState>);

impl Grants {
    fn lock(&self) -> MutexGuard<'_, GrantState> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn add(&self, key: KeyHash, grants: &[Grant]) {
        let mut state = self.lock();
        for grant in grants {
            state.list.retain(|(_, kept)| kept != grant);
            state.list.push_back((key, grant.clone()));
        }
        while state.list.len() > MAX_GRANTS {
            state.list.pop_front();
        }
    }

    fn has(&self, key: &KeyHash, grant: &Grant) -> bool {
        self.lock().list.iter().any(|(granted_to, kept)| granted_to == key && kept == grant)
    }

    fn discovery(&self, key: &KeyHash) -> Vec<Destination> {
        let state = self.lock();
        let mine = state.list.iter().filter(|(granted_to, _)| granted_to == key);
        mine.filter_map(|(_, grant)| if let Grant::Discovery(destination) = grant { Some(destination.clone()) } else { None }).collect()
    }

    fn reach_of_name(&self, host: &str) -> Reach {
        self.lock().names.get(host).copied().unwrap_or(Reach::Public)
    }

    fn learn(&self, destination: &Destination) {
        if destination.reach == Reach::Public {
            return;
        }
        let mut state = self.lock();
        if state.names.len() >= MAX_NAMES {
            state.names.clear();
        }
        state.names.insert(destination.host.clone(), destination.reach);
    }

    pub fn clear(&self) {
        *self.lock() = GrantState::default();
    }
}

/// Everything the operation uses, read when it was planned. No `Debug`, because it holds tokens.
enum Input {
    Login(Box<ResolvedClientConfig>),
    Refresh(Box<RefreshInput>),
    CallResource { url: String, token: String },
    ProbeMcp { url: String, token: String },
    VerifyDocument(Box<ResolvedClientConfig>),
    VerifyToken { issuer_url: String, token: String },
    Introspect { config: Box<ResolvedClientConfig>, token: String },
    Discover { resource_url: String, kind: ResourceKind, issuer_url: String },
}

pub struct PlannedRun {
    operation: Operation,
    input: Input,
    /// What is contacted first, and has to be reachable.
    urls: Vec<Url>,
    allowed: Vec<Destination>,
    opens_browser: bool,
}

/// A URL the operation uses.
struct Place {
    label: &'static str,
    url: Url,
    /// None for a running server of this app.
    destination: Option<Destination>,
}

pub fn own_ports(ctx: &Arc<AppContext>, conn: &Connection) -> Result<OwnPorts, ToolError> {
    let control_port = settings::load(conn).map_err(ToolError::Internal)?.port;
    let servers = ctx.clone();
    Ok(OwnPorts {
        is_server: Arc::new(move |port| {
            let running = servers.running.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            running.has_port(port)
        }),
        closed: vec![CALLBACK_PORT, ctx.login_settings.callback_port, control_port],
    })
}

struct Planner<'a> {
    ctx: &'a Arc<AppContext>,
    shared: &'a Shared,
    key: &'a KeyHash,
    conn: &'a Connection,
    ports: OwnPorts,
    viewer: Viewer,
}

impl Planner<'_> {
    fn parse(&self, label: &str, raw: &str) -> Result<Url, ToolError> {
        if raw.trim().is_empty() {
            return invalid(format!("This configuration has no {label}."));
        }
        Url::parse(raw.trim()).or_else(|_| invalid(format!("The {label} is not a valid URL.")))
    }

    fn place(&self, label: &'static str, url: Url) -> Result<Place, ToolError> {
        let host = self.ports.classify(&url).or_else(|why| invalid(format!("The {label} cannot be used. {why}")))?;
        let reach = match host {
            Host::OwnServer => return Ok(Place { label, url, destination: None }),
            Host::Address(reach) => reach,
            Host::LocalName => Reach::Loopback,
            Host::Name => self.shared.grants.reach_of_name(url.host_str().unwrap_or_default()),
        };
        if reach == Reach::Loopback {
            let port = url.port_or_known_default().unwrap_or_default();
            if let Some(name) = auth_server::server_name_on_port(self.conn, port).map_err(ToolError::Internal)? {
                return invalid(format!("Server {} on port {port} is stopped. Start it first.", quoted(&name)));
            }
        }
        let destination = Some(Destination::new(&url, reach));
        Ok(Place { label, url, destination })
    }

    /// The document a server of this app would fetch to learn about the client, or any other
    /// server in its own way. None for one that this app serves itself.
    fn client_document(&self, config: &ClientConfig, contacted: &[Place]) -> Result<Option<Place>, ToolError> {
        let ClientIdKind::MetadataDocument(url) = classify_client_id(&config.client_id, true) else {
            return Ok(None);
        };
        let served_here = config.registration_mode == RegistrationMode::Cimd && config.serve_client_metadata;
        if served_here && config.client_id == local_document_url(config.id) {
            return Ok(None);
        }
        const LABEL: &str = "Client ID, a URL that the authorization server fetches";
        if contacted.iter().any(|place| place.destination.is_none()) {
            return self.place(LABEL, url).map(Some);
        }
        let destination = Some(Destination::new(&url, Reach::Public));
        Ok(Some(Place { label: LABEL, url, destination }))
    }

    fn url_line(&self, label: &str, url: &Url) -> PromptChange {
        PromptChange {
            label: label.to_string(),
            before: String::new(),
            after: display(&self.viewer.url(url.as_str()), MAX_TEXT_SHOWN),
            destination: Some(url.origin().ascii_serialization()),
            is_change: false,
        }
    }

    fn plan_config(&self, operation: &Operation, id: i64) -> Result<Plan, ToolError> {
        let config = changes::find_config(self.conn, id)?;
        if let Some(conflict) = operation.conflict(self.ctx) {
            return invalid(conflict);
        }
        let resolved = || auth_client::lookup_config(self.conn, id).map(Box::new).map_err(ToolError::Internal);
        let token = || {
            let token = self.ctx.access_tokens.get(id);
            token.ok_or_else(|| ToolError::Arguments("This configuration has no access token. Run start_login first.".to_string()))
        };
        let opens_browser = matches!(operation, Operation::Login { .. }) && config.grant_type == "authorization_code";

        let mut contacted = Vec::new();
        let input = match operation {
            Operation::Login { .. } => {
                if !GRANT_TYPES.contains(&config.grant_type.as_str()) {
                    return invalid("The grant type of this configuration cannot be run.");
                }
                contacted.push(self.place("token URL", self.parse("token URL", &config.token_url)?)?);
                Input::Login(resolved()?)
            }
            Operation::Refresh { .. } => {
                if config.refresh_token.is_empty() {
                    return invalid("This configuration has no refresh token. Run start_login with the scope that gives one, often offline_access.");
                }
                contacted.push(self.place("token URL", self.parse("token URL", &config.token_url)?)?);
                Input::Refresh(Box::new(actions::refresh_input(self.conn, id).map_err(ToolError::Internal)?))
            }
            Operation::CallResource { .. } => {
                let place = self.place("resource URL", self.parse("resource URL", &config.resource_url)?)?;
                let url = place.url.to_string();
                contacted.push(place);
                Input::CallResource { url, token: token()? }
            }
            Operation::ProbeMcp { .. } => {
                let place = self.place("MCP URL", self.parse("MCP URL", &config.mcp_url)?)?;
                let url = place.url.to_string();
                contacted.push(place);
                Input::ProbeMcp { url, token: token()? }
            }
            Operation::VerifyDocument { .. } => {
                if config.registration_mode != RegistrationMode::Cimd {
                    return invalid("This configuration does not use a client metadata document.");
                }
                contacted.extend(self.client_document(&config, &[])?.map(|place| self.place("client ID", place.url)).transpose()?);
                Input::VerifyDocument(resolved()?)
            }
            Operation::Introspect { .. } => {
                contacted.push(self.place("introspection URL", self.parse("introspection URL", &config.introspection_url)?)?);
                Input::Introspect { config: resolved()?, token: token()? }
            }
            Operation::Discover { .. } | Operation::VerifyToken { .. } => {
                return Err(ToolError::Internal("planned with discovery's rules".to_string()))
            }
        };

        // The server authenticates the client of these, which may mean fetching its document.
        let sends_client = matches!(operation, Operation::Login { .. } | Operation::Refresh { .. } | Operation::Introspect { .. });
        let document = if sends_client { self.client_document(&config, &contacted)? } else { None };
        let authorization = opens_browser.then(|| self.authorization_url(&config)).transpose()?;

        let shown: Vec<&Place> = contacted.iter().chain(&document).collect();
        let outside: Vec<&Destination> = shown.iter().filter_map(|place| place.destination.as_ref()).collect();
        let authorization_text = authorization.as_ref().map(Url::to_string);
        let fingerprint = changes::fingerprint(&(
            ClientConfig { refresh_token: String::new(), ..config.clone() },
            operation.kind(),
            &outside,
            &authorization_text,
        ))?;
        let grant = Grant::Config { id, kind: operation.kind(), fingerprint };
        let needed = opens_browser || (!outside.is_empty() && !self.shared.grants.has(self.key, &grant));
        let mut lines: Vec<PromptChange> = authorization.iter().map(|url| self.url_line("Opens in your browser", url)).collect();
        lines.extend(shown.iter().map(|place| self.url_line(sent_to_label(place.label, operation), &place.url)));
        let prompt = if needed {
            self.config_prompt(operation, &config, opens_browser, &outside, lines)?
        } else {
            empty_prompt()
        };
        let allowed = contacted.iter().filter_map(|place| place.destination.clone()).collect();
        let run = PlannedRun {
            operation: operation.clone(),
            input,
            urls: contacted.into_iter().map(|place| place.url).collect(),
            allowed,
            opens_browser,
        };
        let grants = if needed && !opens_browser { vec![grant] } else { Vec::new() };
        Ok(Plan { step: Step::Run(Box::new(run)), fingerprint, prompt, alternative: None, grants })
    }

    /// The browser shows this page, so only what can never be right is refused.
    fn authorization_url(&self, config: &ClientConfig) -> Result<Url, ToolError> {
        let raw = config.authorization_url.trim();
        auth_client::check_authorization_url(raw).map_err(ToolError::Arguments)?;
        let url = self.parse("authorization URL", raw)?;
        let closed = url.port_or_known_default().is_some_and(|port| self.ports.closed.contains(&port));
        let ip = url.host_str().unwrap_or_default().trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok();
        if closed && changes::local_port(raw).is_some() {
            return invalid("The authorization URL cannot be used. This port belongs to the app itself.");
        }
        if ip.is_some_and(|ip| crate::net::reach_of(ip).is_none()) {
            return invalid("The authorization URL cannot be used. Its address is link-local or reserved.");
        }
        Ok(url)
    }

    fn config_prompt(
        &self,
        operation: &Operation,
        config: &ClientConfig,
        opens_browser: bool,
        outside: &[&Destination],
        mut lines: Vec<PromptChange>,
    ) -> Result<ApprovalPrompt, ToolError> {
        let name = quoted(&config.name);
        let (title, what) = match operation {
            Operation::Login { .. } if opens_browser => {
                (format!("Log in with client configuration {name}"), "An AI tool wants to start a login. A sign-in page opens in your browser.")
            }
            Operation::Login { .. } => (format!("Request a token with client configuration {name}"), "An AI tool wants to send a token request."),
            Operation::Refresh { .. } => (format!("Refresh the token of client configuration {name}"), "An AI tool wants to send a refresh request."),
            Operation::CallResource { .. } => {
                (format!("Call the resource of client configuration {name}"), "An AI tool wants to call the resource with the access token.")
            }
            Operation::ProbeMcp { .. } => {
                (format!("Probe the MCP endpoint of client configuration {name}"), "An AI tool wants to call the MCP endpoint with the access token.")
            }
            Operation::Introspect { .. } => (
                format!("Introspect the token of client configuration {name}"),
                "An AI tool wants to send the access token to the introspection endpoint, which says whether it is active and what it carries.",
            ),
            Operation::VerifyDocument { .. } | Operation::VerifyToken { .. } | Operation::Discover { .. } => {
                (format!("Check the client document of client configuration {name}"), "An AI tool wants to fetch the client metadata document.")
            }
        };
        let mut reasons = vec![what.to_string()];
        let mut sent = self.sent(operation, config);
        if opens_browser {
            sent.insert(0, "the authorization code of this login".to_string());
        }
        if !sent.is_empty() {
            reasons.push(format!("It sends from this app: {}.", sent.join(", ")));
        }
        reasons.extend(closer_reasons(outside));
        let tool_made = self.ctx.tool_made_configs.lock().map_err(|e| ToolError::Internal(e.to_string()))?.contains(&config.id);
        let mut notes = vec![if tool_made {
            "An AI tool made this configuration.".to_string()
        } else {
            "You made or edited this configuration.".to_string()
        }];
        if matches!(operation, Operation::Login { .. }) {
            let mut add = |label: &str, text: &str| {
                if !text.is_empty() {
                    lines.push(fact(label, display(&self.viewer.message(text), MAX_TEXT_SHOWN)));
                }
            };
            add("Scopes", &config.scopes);
            let extra = changes::parse_params(&config.extra_params).unwrap_or_default();
            let names: Vec<String> = extra.iter().map(|(name, value)| {
                if changes::is_hidden_param(name, value) { format!("{name} (hidden value)") } else { format!("{name}={value}") }
            }).collect();
            add("Extra parameters", &names.join(", "));
        }
        if opens_browser {
            notes.push("Sign in only if you expect this and know the address. You are asked again for every login.".to_string());
            if Url::parse(&config.authorization_url).is_ok_and(|url| url.query().is_some()) {
                notes.push("The authorization URL contains parameters of its own.".to_string());
            }
        } else {
            notes.push(REMEMBERED.to_string());
        }
        notes.extend(lookup_note(outside));
        Ok(ApprovalPrompt { title, reasons, changes: lines, notes })
    }

    /// The saved values that the operation sends.
    fn sent(&self, operation: &Operation, config: &ClientConfig) -> Vec<String> {
        let style = credential_style(config.registration_mode, config.token_auth_method);
        let (first, exchange) = (changes::disabled_set(&config.disabled_params), changes::disabled_set(&config.disabled_token_params));
        let refresh = changes::disabled_set(&config.disabled_refresh_params);
        let code = config.grant_type == "authorization_code";
        let token_request: &BTreeSet<String> = match operation {
            Operation::Refresh { .. } => &refresh,
            _ if code => &exchange,
            _ => &first,
        };
        let login = matches!(operation, Operation::Login { .. });
        let sends_client = login || matches!(operation, Operation::Refresh { .. });
        // Introspection sends the credentials whatever the user unchecked for token requests.
        let introspects = matches!(operation, Operation::Introspect { .. });
        let values = changes::saved_values(config, true).into_iter().filter(|value| {
            let on = !token_request.contains(&value.param);
            if value.label.starts_with("extra parameter ") {
                return login && (on || (code && !first.contains(&value.param)));
            }
            match value.param.as_str() {
                "client_secret" => changes::sends_secret(style) && ((sends_client && on) || introspects),
                "client_assertion" => style == CredentialStyle::KeyJwt && ((sends_client && on) || introspects),
                "refresh_token" => matches!(operation, Operation::Refresh { .. }) && on,
                "access_token" => matches!(operation, Operation::CallResource { .. } | Operation::ProbeMcp { .. } | Operation::Introspect { .. }),
                "client_id" => sends_client || introspects,
                _ => sends_client,
            }
        });
        values.map(|value| value.label).collect()
    }

    /// Places outside this app that no discovery approval of this key covers yet.
    fn unapproved<'p>(&self, places: &'p [Place]) -> Vec<&'p Place> {
        let allowed = self.shared.grants.discovery(self.key);
        places.iter().filter(|place| place.destination.as_ref().is_some_and(|destination| !allowed.contains(destination))).collect()
    }

    fn plan_verify_token(&self, operation: &Operation, id: i64, found: Option<&str>) -> Result<Plan, ToolError> {
        let config = changes::find_config(self.conn, id)?;
        let token = self.ctx.access_tokens.get(id);
        let token = token.ok_or_else(|| ToolError::Arguments("This configuration has no access token. Run start_login first.".to_string()))?;
        let mut places = vec![self.place("issuer URL", self.parse("issuer URL", &config.issuer_url)?)?];
        if let Some(found) = found {
            places.push(self.place("JWKS address", self.parse("URL", found)?)?);
        }
        let new = self.unapproved(&places);
        let outside: Vec<&Destination> = new.iter().filter_map(|place| place.destination.as_ref()).collect();
        let prompt = if outside.is_empty() {
            empty_prompt()
        } else {
            let mut reasons = vec![
                "An AI tool wants to check the newest access token against the keys its issuer publishes. The requests carry nothing saved in this app; the token is checked here.".to_string(),
            ];
            if found.is_some() {
                reasons.push("The issuer's metadata points to another address for its keys.".to_string());
            }
            reasons.extend(closer_reasons(&outside));
            let lines = new
                .iter()
                .map(|place| self.url_line(if place.label == "issuer URL" { "Fetches metadata from" } else { "Fetches keys from" }, &place.url))
                .collect();
            let mut notes = vec![DISCOVERY_REMEMBERED.to_string()];
            notes.extend(lookup_note(&outside));
            ApprovalPrompt { title: format!("Verify the token of client configuration {}", quoted(&config.name)), reasons, changes: lines, notes }
        };
        let grants: Vec<Grant> = outside.iter().map(|destination| Grant::Discovery((*destination).clone())).collect();
        let mut allowed = self.shared.grants.discovery(self.key);
        allowed.extend(outside.iter().map(|destination| (*destination).clone()));
        let fingerprint = changes::fingerprint(&(&outside, id))?;
        let input = Input::VerifyToken { issuer_url: config.issuer_url.clone(), token };
        let run = PlannedRun { operation: operation.clone(), input, urls: vec![places[0].url.clone()], allowed, opens_browser: false };
        Ok(Plan { step: Step::Run(Box::new(run)), fingerprint, prompt, alternative: None, grants })
    }

    fn plan_discovery(&self, operation: &Operation) -> Result<Plan, ToolError> {
        let Operation::Discover { resource_url, kind, issuer_url, found } = operation else {
            return Err(ToolError::Internal("not a discovery".to_string()));
        };
        let start = if resource_url.is_empty() { issuer_url } else { resource_url };
        let mut places = vec![self.place("URL", self.parse("URL", start)?)?];
        if let Some(found) = found {
            places.push(self.place("address discovery was pointed to", self.parse("URL", found)?)?);
        }
        let mut allowed = self.shared.grants.discovery(self.key);
        let new = self.unapproved(&places);
        let outside: Vec<&Destination> = new.iter().filter_map(|place| place.destination.as_ref()).collect();
        let prompt = if outside.is_empty() {
            empty_prompt()
        } else {
            let mut reasons = vec!["An AI tool wants to look up how to log in somewhere. The requests carry nothing saved in this app.".to_string()];
            if found.is_some() {
                reasons.push("The server at the starting address pointed to another address.".to_string());
            }
            reasons.extend(closer_reasons(&outside));
            let mut lines = vec![self.url_line("Starts at", &places[0].url)];
            lines.extend(new.iter().filter(|place| place.url != places[0].url).map(|place| self.url_line("Was pointed to", &place.url)));
            let mut notes = vec![DISCOVERY_REMEMBERED.to_string()];
            notes.extend(lookup_note(&outside));
            ApprovalPrompt { title: "Run discovery".to_string(), reasons, changes: lines, notes }
        };
        let grants: Vec<Grant> = outside.iter().map(|destination| Grant::Discovery((*destination).clone())).collect();
        allowed.extend(outside.iter().map(|destination| (*destination).clone()));
        let fingerprint = changes::fingerprint(&outside)?;
        let urls = vec![places[0].url.clone()];
        let input = Input::Discover { resource_url: resource_url.clone(), kind: *kind, issuer_url: issuer_url.clone() };
        let run = PlannedRun { operation: operation.clone(), input, urls, allowed, opens_browser: false };
        Ok(Plan { step: Step::Run(Box::new(run)), fingerprint, prompt, alternative: None, grants })
    }
}

const DISCOVERY_REMEMBERED: &str = "If you approve, AI tools can run discovery and token checks at these addresses, with any path, without \
asking again until the access key changes, they lose full control, or the app closes.";

const REMEMBERED: &str = "If you approve, AI tools can do this again without asking until the configuration or the access key changes, \
they lose full control, or the app closes.";

fn sent_to_label(label: &'static str, operation: &Operation) -> &'static str {
    match (label, operation) {
        ("token URL", Operation::Refresh { .. }) => "Refresh request goes to",
        ("token URL", _) => "Token request goes to",
        ("resource URL", _) => "Resource request goes to",
        ("MCP URL", _) => "MCP requests go to",
        ("introspection URL", _) => "Introspection request goes to",
        ("client ID", _) => "Fetches",
        (other, _) => other,
    }
}

fn fact(label: &str, text: String) -> PromptChange {
    PromptChange { label: label.to_string(), before: String::new(), after: text, destination: None, is_change: false }
}

fn empty_prompt() -> ApprovalPrompt {
    ApprovalPrompt { title: String::new(), reasons: Vec::new(), changes: Vec::new(), notes: Vec::new() }
}

fn closer_reasons(destinations: &[&Destination]) -> Vec<String> {
    let closer = destinations.iter().filter_map(|destination| match destination.reach {
        Reach::Public => None,
        Reach::Private => Some(format!("{} leads to your private network.", display(&destination.origin, 300))),
        Reach::Loopback => Some(format!("{} leads to a program on this computer that is not a server of this app.", display(&destination.origin, 300))),
    });
    closer.collect()
}

fn lookup_note(destinations: &[&Destination]) -> Option<String> {
    let public = destinations.iter().any(|destination| destination.reach == Reach::Public);
    public.then(|| "Names are looked up only after you approve. If one leads to this computer or a private network, nothing is sent and you are asked again.".to_string())
}

pub fn plan(ctx: &Arc<AppContext>, shared: &Shared, key: &KeyHash, conn: &Connection, operation: &Operation) -> Result<Plan, ToolError> {
    let planner = Planner { ctx, shared, key, conn, ports: own_ports(ctx, conn)?, viewer: changes::viewer(ctx, conn)? };
    match operation {
        Operation::VerifyToken { config_id, found } => planner.plan_verify_token(operation, *config_id, found.as_deref()),
        Operation::Discover { .. } => planner.plan_discovery(operation),
        _ => match operation.config_id() {
            Some(id) => planner.plan_config(operation, id),
            None => Err(ToolError::Internal("an operation without a configuration".to_string())),
        },
    }
}

/// Starts the run in its own task and returns its id. Callers hold the database lock under which
/// it was planned and the access was checked, so ending the access cannot miss it.
pub fn start(ctx: &Arc<AppContext>, shared: &Arc<Shared>, key: KeyHash, conn: &Connection, planned: PlannedRun) -> Result<i64, ToolError> {
    let config_id = planned.operation.config_id();
    let Some(run) = shared.runs.begin(planned.operation.kind(), config_id, key) else {
        return invalid("Too many logins and tests are running. Wait for one to finish.");
    };
    let id = run.id;
    let in_flight = config_id.map(|id| ctx.in_flight.begin(id));
    let guard = Arc::new(Guard::new(planned.allowed.clone(), own_ports(ctx, conn)?, ctx.resolver.clone()));
    let runtime = ctx.running.lock().map_err(|e| ToolError::Internal(e.to_string()))?.handle();
    runtime.spawn(supervise(ctx.clone(), shared.clone(), key, planned, Arc::new(run), in_flight, guard));
    Ok(id)
}

async fn supervise(
    ctx: Arc<AppContext>,
    shared: Arc<Shared>,
    key: KeyHash,
    planned: PlannedRun,
    run: Arc<ActiveRun>,
    in_flight: Option<InFlightGuard>,
    guard: Arc<Guard>,
) {
    let PlannedRun { operation, input, urls, opens_browser, .. } = planned;
    let (run_id, run_kind) = (run.id, operation.kind());
    let _announce = AnnounceOnDrop(shared.clone());
    let mut finished = operation.config_id().map(|config_id| {
        shared.listener.notify(ControlMcpNotice::RunStarted { run_id, config_id, run_kind, opens_browser });
        FinishedNotice { shared: shared.clone(), run_id, config_id, run_kind, outcome: None }
    });
    let ended = tokio::select! {
        biased;
        _ = run.cancel.notified() => Ended { state: RunState::Cancelled, outcome: Some(ToolRunOutcome::Cancelled) },
        ended = execute(&ctx, operation.config_id(), input, &urls, &run, guard.clone()) => ended,
    };
    // Before the run counts as finished, so that a change of the config can follow at once.
    drop(in_flight);
    let mut state = ended.state;
    let complete = matches!(state, RunState::Done(_)) && !ended.needs_retry();
    if let Some(refused) = guard.refused().filter(|_| !complete && state != RunState::Cancelled) {
        shared.grants.learn(&refused);
        if let Some(approval_id) = ask_to_go_on(&ctx, &shared, key, &operation, &refused) {
            state = RunState::NeedsApproval { approval_id, result_id: state.result_id() };
            shared.listener.notify(ControlMcpNotice::Approvals);
        }
    }
    run.set(state);
    if let Some(finished) = &mut finished {
        finished.outcome = ended.outcome;
    }
}

/// Tells the window on drop, so that it does not show a run that crashed as running.
struct FinishedNotice {
    shared: Arc<Shared>,
    run_id: i64,
    config_id: i64,
    run_kind: RunKind,
    outcome: Option<ToolRunOutcome>,
}

impl Drop for FinishedNotice {
    fn drop(&mut self) {
        let outcome = self.outcome.take().unwrap_or_else(|| ToolRunOutcome::Failed { error: "It ended unexpectedly.".to_string() });
        let Self { run_id, config_id, run_kind, .. } = *self;
        self.shared.listener.notify(ControlMcpNotice::RunFinished { run_id, config_id, run_kind, outcome });
    }
}

/// Asks the user about the place the run stopped at.
fn ask_to_go_on(ctx: &Arc<AppContext>, shared: &Arc<Shared>, key: KeyHash, operation: &Operation, refused: &Destination) -> Option<i64> {
    let next = match operation {
        Operation::Discover { resource_url, kind, issuer_url, .. } => Operation::Discover {
            resource_url: resource_url.clone(),
            kind: *kind,
            issuer_url: issuer_url.clone(),
            found: Some(refused.origin.clone()),
        },
        Operation::VerifyToken { config_id, .. } => Operation::VerifyToken { config_id: *config_id, found: Some(refused.origin.clone()) },
        other => other.clone(),
    };
    let conn = ctx.db.lock().ok()?;
    shared.check_access(&conn, &key).ok()?;
    let change = Change::Run(next);
    let plan = changes::plan(ctx, shared, &key, &conn, &change).ok()?;
    if !plan.needs_approval() {
        return None;
    }
    tools::ask(shared, key, &change, plan).ok().map(|asked| asked.id)
}

struct Ended {
    state: RunState,
    /// For the app's window; discovery has no place there.
    outcome: Option<ToolRunOutcome>,
}

impl Ended {
    /// A document check reports a refused address as a failed check.
    fn needs_retry(&self) -> bool {
        matches!(&self.outcome, Some(ToolRunOutcome::Checks { checks }) if checks.iter().any(|check| !check.passed))
    }
}

async fn execute(ctx: &AppContext, config_id: Option<i64>, input: Input, urls: &[Url], run: &Arc<ActiveRun>, guard: Arc<Guard>) -> Ended {
    // Everything has to be in order before a browser opens.
    let mut reachable = Ok(());
    for url in urls {
        if let Err(error) = guard.addresses(url).await {
            reachable = Err(error);
            break;
        }
    }
    let phases = run.clone();
    let on_phase = move |phase| {
        phases.set(match phase {
            LoginPhase::WaitingForUser => RunState::WaitingForUser,
            LoginPhase::Exchanging => RunState::Exchanging,
        });
    };
    let caller = Caller::new(Net::new(ctx.request_timeout, Some(guard)), StartedBy::Tool, on_phase);
    let id = config_id.unwrap_or_default();
    let done = |result_id, outcome| Ended { state: RunState::Done(result_id), outcome: Some(outcome) };
    let failed = |result_id, error: String| Ended { state: RunState::Failed(result_id), outcome: Some(ToolRunOutcome::Failed { error }) };
    match input {
        Input::Login(config) => {
            let finished = actions::authorize_as(ctx, id, reachable.map(|()| *config), &caller).await;
            match finished.result {
                Ok(response) => done(finished.result_id, ToolRunOutcome::Response { response }),
                Err(LoginError::Cancelled) => Ended { state: RunState::Cancelled, outcome: Some(ToolRunOutcome::Cancelled) },
                Err(LoginError::TimedOut(error)) => {
                    Ended { state: RunState::Expired(finished.result_id), outcome: Some(ToolRunOutcome::Failed { error }) }
                }
                Err(LoginError::Failed(error)) => failed(finished.result_id, error),
            }
        }
        Input::Refresh(input) => {
            let finished = actions::refresh_as(ctx, id, reachable.map(|()| *input), &caller).await;
            match finished.result {
                Ok(response) => done(finished.result_id, ToolRunOutcome::Response { response }),
                Err(error) => failed(finished.result_id, error),
            }
        }
        Input::CallResource { url, token } => {
            let finished = actions::call_resource_as(ctx, id, reachable.map(|()| url), &token, &caller).await;
            match finished.result {
                Ok(response) => done(finished.result_id, ToolRunOutcome::Response { response }),
                Err(error) => failed(finished.result_id, error),
            }
        }
        Input::ProbeMcp { url, token } => {
            let finished = actions::probe_mcp_as(ctx, id, reachable.map(|()| url), &token, &caller).await;
            match finished.result {
                Ok(report) => done(finished.result_id, ToolRunOutcome::Probe { report }),
                Err(error) => failed(finished.result_id, error),
            }
        }
        Input::VerifyDocument(config) => {
            let finished = actions::verify_client_document_as(ctx, id, reachable.map(|()| *config), &caller).await;
            match finished.result {
                Ok(checks) => done(finished.result_id, ToolRunOutcome::Checks { checks }),
                Err(error) => failed(finished.result_id, error),
            }
        }
        Input::Introspect { config, token } => {
            let finished = actions::introspect_token_as(ctx, id, reachable.map(|()| *config), &token, &caller).await;
            match finished.result {
                Ok(response) => done(finished.result_id, ToolRunOutcome::Response { response }),
                Err(error) => failed(finished.result_id, error),
            }
        }
        Input::VerifyToken { issuer_url, token } => {
            let finished = actions::verify_token_as(ctx, id, reachable.map(|()| issuer_url), &token, &caller).await;
            match finished.result {
                Ok(checks) => done(finished.result_id, ToolRunOutcome::Checks { checks }),
                Err(error) => failed(finished.result_id, error),
            }
        }
        // Its own trace says what could not be reached.
        Input::Discover { resource_url, kind, issuer_url } => {
            let finished = actions::discover_as(ctx, &resource_url, kind, &issuer_url, &caller).await;
            let state = match finished.result {
                Ok(_) => RunState::Done(finished.result_id),
                Err(_) => RunState::Failed(finished.result_id),
            };
            Ended { state, outcome: None }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approvals_belong_to_their_key_and_are_limited() {
        let grants = Grants::default();
        let grant = |id| Grant::Config { id, kind: RunKind::Refresh, fingerprint: [0; 32] };
        grants.add([1; 32], &[grant(1)]);
        assert!(grants.has(&[1; 32], &grant(1)) && !grants.has(&[2; 32], &grant(1)));
        for id in 0..2 * MAX_GRANTS as i64 {
            grants.add([1; 32], &[grant(id)]);
        }
        assert_eq!(grants.lock().list.len(), MAX_GRANTS);
        for i in 0..2 * MAX_NAMES {
            let host = format!("n{i}.test");
            grants.learn(&Destination { origin: format!("http://{host}"), host, reach: Reach::Private });
        }
        assert!(grants.lock().names.len() <= MAX_NAMES);
        grants.clear();
        assert!(!grants.has(&[1; 32], &grant(199)) && grants.lock().names.is_empty());
    }
}
