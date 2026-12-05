// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! What AI tools get to see. Every type lists its fields explicitly, so a column added to the
//! database stays hidden until someone shows it here. Secrets become booleans, and text passes
//! through the redactor.

use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

use crate::auth_client::ClientConfig;
use crate::auth_server::{OAuthClient, Registration, ServerConfig};
use crate::client_registration::{credential_style, CredentialStyle, RegistrationMode, TokenAuthMethod};
use crate::redact::{is_secret_name, Redactor, PLACEHOLDER};
use crate::results::{StoredOutcome, StoredProbeStep, StoredResult, StoredText, StoredTraceStep, StoredCheck};
use crate::secrets;

const MAX_TEXT: usize = 1000;
const MAX_URL: usize = 2000;
const MAX_SUMMARY: usize = 300;
const MAX_CLIENTS: usize = 20;
const MAX_REDIRECT_URIS: usize = 5;
const MAX_LIST: usize = 50;

pub fn cut(text: String, limit: usize) -> String {
    if text.len() <= limit {
        return text;
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}… [cut]", &text[..end])
}

/// Public key ids, nothing secret.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyView {
    kid: String,
    alg: String,
    retired_until: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerView {
    id: i64,
    name: String,
    port: u16,
    running: bool,
    restart_required: bool,
    issuer_url: String,
    authorization_url: String,
    token_url: String,
    local_url: String,
    resource_url: String,
    /// Present when the saved settings turn the endpoint on.
    mcp_url: Option<String>,
    mcp_active: bool,
    registration_url: Option<String>,
    introspection_url: Option<String>,
    /// OpenID Provider: discovery, JWKS and ID tokens, signed with `signing_algorithms`
    openid_connect: bool,
    signing_algorithms: Vec<&'static str>,
    jwks_url: Option<String>,
    /// The keys a running OpenID Provider publishes; retired ones stay until `retiredUntil`.
    signing_keys: Vec<KeyView>,
    user_based_login: bool,
    user_count: usize,
    client_id_metadata_documents: bool,
    allow_http_client_id_urls: bool,
    allowed_client_id_hosts: Vec<String>,
    dynamic_client_registration: bool,
    token_introspection: bool,
    redirect_url_override: Option<String>,
    access_token_expiry_seconds: i64,
    refresh_token_expiry_seconds: i64,
    client_count: usize,
    clients: Vec<ServerClientView>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ServerClientView {
    id: i64,
    client_id: String,
    has_client_secret: bool,
    token_endpoint_auth_method: String,
    registration: Registration,
    /// Whether the client registered public keys for client assertions, inline or as a URL
    has_jwks: bool,
    /// Where the server fetches a manual client's public keys; a dynamic client's is in
    /// `untrustedRegistration`
    #[serde(skip_serializing_if = "String::is_empty")]
    jwks_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    untrusted_registration: Option<RegistrationView>,
}

/// Text chosen by whoever registered the client.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RegistrationView {
    client_name: String,
    redirect_uris: Vec<String>,
    /// Empty when the client asked for none
    id_token_signed_response_alg: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    jwks_uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientConfigSummary {
    id: i64,
    name: String,
    grant_type: String,
    registration_mode: RegistrationMode,
    issuer_url: String,
    client_id: String,
    has_client_secret: bool,
    has_refresh_token: bool,
    has_access_token: bool,
    result_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientConfigView {
    #[serde(flatten)]
    summary: ClientConfigSummary,
    authorization_url: String,
    token_url: String,
    resource_url: String,
    mcp_url: String,
    introspection_url: String,
    /// Which URL tokens are requested for; empty when neither is set.
    token_requested_for: String,
    scopes: String,
    scopes_supported: String,
    /// How token requests authenticate, whatever the saved method says in modes that ignore it.
    token_auth_method: &'static str,
    /// The algorithm of the private key that signs `private_key_jwt` assertions; empty for none
    private_key_alg: String,
    /// What client assertions name as their `aud`: `endpoint` or `issuer`
    assertion_audience: &'static str,
    serves_client_metadata_document: bool,
    extra_params: BTreeMap<String, String>,
    /// Parameters the user unchecked, which are therefore not sent.
    disabled_params: DisabledParams,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DisabledParams {
    first_request: BTreeMap<String, bool>,
    code_exchange: BTreeMap<String, bool>,
    refresh: BTreeMap<String, bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultSummary {
    id: u64,
    kind: crate::results::OperationKind,
    timestamp: String,
    config_id: Option<i64>,
    target: Option<String>,
    succeeded: bool,
    http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    untrusted_error_summary: Option<String>,
}

pub struct Viewer {
    redactor: Redactor,
}

impl Viewer {
    pub fn new(secrets: &[String]) -> Self {
        Self { redactor: Redactor::new(secrets) }
    }

    pub fn text(&self, raw: &str) -> String {
        cut(self.redactor.text(raw), MAX_TEXT)
    }

    /// A message the app wrote, which may quote its data. Not cut, so that lists stay whole.
    pub fn message(&self, raw: &str) -> String {
        self.redactor.text(raw)
    }

    /// Keeps scheme, host, port and path. Credentials, the fragment and unknown query values
    /// are hidden, because a secret can have any name there.
    pub fn url(&self, raw: &str) -> String {
        let (rest, fragment) = raw.split_once('#').map_or((raw, None), |(rest, fragment)| (rest, Some(fragment)));
        let (base, query) = rest.split_once('?').map_or((rest, None), |(base, query)| (base, Some(query)));
        let start = base.find("://").map_or(0, |i| i + 3);
        let end = base[start..].find(['/', '\\']).map_or(base.len(), |i| start + i);
        let mut out = match base[start..end].rfind('@') {
            Some(at) => format!("{}{}{}", &base[..start], PLACEHOLDER, &base[start + at..]),
            None => base.to_string(),
        };
        if let Some(query) = query {
            let pairs = query.split('&').map(|pair| match pair.split_once('=') {
                Some((name, value)) if secrets::is_plain_param(name) => {
                    // A plain parameter can hold another URL.
                    let decoded: String = form_urlencoded::parse(format!("v={value}").as_bytes()).map(|(_, v)| v.into_owned()).collect();
                    let shown = if decoded.contains("://") && self.url(&decoded) != decoded { PLACEHOLDER } else { value };
                    format!("{name}={shown}")
                }
                Some((name, _)) => format!("{name}={PLACEHOLDER}"),
                None if pair.is_empty() => String::new(),
                None => PLACEHOLDER.to_string(),
            });
            out = format!("{}?{}", out, pairs.collect::<Vec<_>>().join("&"));
        }
        if fragment.is_some_and(|fragment| !fragment.is_empty()) {
            out = format!("{out}#{PLACEHOLDER}");
        }
        cut(self.redactor.text(&out), MAX_URL)
    }

    /// Client IDs and parameter values can be URLs.
    fn text_or_url(&self, raw: &str) -> String {
        if raw.contains("://") { self.url(raw) } else { self.text(raw) }
    }

    fn params(&self, json: &str) -> BTreeMap<String, String> {
        let Ok(map) = serde_json::from_str::<Map<String, Value>>(json) else {
            return BTreeMap::new();
        };
        let shown = |name: &str, value: &Value| match value.as_str() {
            Some("") => String::new(),
            Some(text) if secrets::is_plain_param(name) && !is_secret_name(name) => self.text_or_url(text),
            _ => PLACEHOLDER.to_string(),
        };
        map.iter()
            .take(MAX_LIST)
            .map(|(name, value)| (cut(self.text(name), MAX_SUMMARY), cut(shown(name, value), MAX_SUMMARY)))
            .collect()
    }

    fn disabled(&self, json: &str) -> BTreeMap<String, bool> {
        let map: Map<String, Value> = serde_json::from_str(json).unwrap_or_default();
        map.iter()
            .filter(|(_, disabled)| disabled.as_bool() == Some(true))
            .take(MAX_LIST)
            .map(|(name, _)| (cut(self.text(name), MAX_SUMMARY), true))
            .collect()
    }

    pub fn server(&self, server: &ServerConfig) -> ServerView {
        let issuer = self.url(&server.issuer_url);
        let (authorization_url, token_url) = if server.public_url.is_empty() {
            (self.url(&server.auth_server_url), self.url(&server.token_url))
        } else {
            (format!("{issuer}/authorize"), format!("{issuer}/token"))
        };
        ServerView {
            id: server.id,
            name: self.text(&server.config_name),
            port: server.port,
            running: server.running,
            restart_required: server.restart_required,
            authorization_url,
            token_url,
            local_url: format!("http://localhost:{}", server.port),
            resource_url: format!("{issuer}/resource"),
            mcp_url: server.mcp_enabled.then(|| format!("{issuer}/mcp")),
            mcp_active: server.mcp_active,
            registration_url: server.dcr_enabled.then(|| format!("{issuer}/register")),
            introspection_url: server.introspection_enabled.then(|| format!("{issuer}/introspect")),
            openid_connect: server.oidc_enabled,
            signing_algorithms: signing_algorithms(server),
            jwks_url: server.oidc_enabled.then(|| format!("{issuer}/jwks")),
            signing_keys: server
                .signing_keys
                .iter()
                .map(|key| KeyView { kid: key.kid.clone(), alg: key.alg.clone(), retired_until: key.retired_until })
                .collect(),
            issuer_url: issuer,
            user_based_login: server.user_based,
            user_count: server.users.len(),
            client_id_metadata_documents: server.cimd_enabled,
            allow_http_client_id_urls: server.cimd_allow_http,
            allowed_client_id_hosts: server.cimd_allowed_hosts.iter().map(|host| self.text(host)).collect(),
            dynamic_client_registration: server.dcr_enabled,
            token_introspection: server.introspection_enabled,
            redirect_url_override: (!server.redirect_url_override.is_empty()).then(|| self.url(&server.redirect_url_override)),
            access_token_expiry_seconds: server.access_token_expiry,
            refresh_token_expiry_seconds: server.refresh_token_expiry,
            client_count: server.clients.len(),
            // Newest clients last in the list and the likeliest to matter.
            clients: server.clients.iter().rev().take(MAX_CLIENTS).map(|client| self.server_client(client)).collect(),
        }
    }

    fn server_client(&self, client: &OAuthClient) -> ServerClientView {
        ServerClientView {
            id: client.id,
            client_id: self.text_or_url(&client.client_id),
            has_client_secret: !client.client_secret.is_empty(),
            token_endpoint_auth_method: self.text(&client.token_endpoint_auth_method),
            registration: client.registration,
            has_jwks: !client.jwks.is_empty() || !client.jwks_uri.is_empty(),
            jwks_uri: if client.registration == Registration::Dynamic { String::new() } else { cut(self.url(&client.jwks_uri), MAX_SUMMARY) },
            untrusted_registration: (client.registration == Registration::Dynamic).then(|| RegistrationView {
                client_name: cut(self.text(&client.client_name), MAX_SUMMARY),
                redirect_uris: client.redirect_uris.iter().take(MAX_REDIRECT_URIS).map(|uri| cut(self.url(uri), MAX_SUMMARY)).collect(),
                id_token_signed_response_alg: cut(self.text(&client.id_token_signed_response_alg), MAX_SUMMARY),
                jwks_uri: cut(self.url(&client.jwks_uri), MAX_SUMMARY),
            }),
        }
    }

    pub fn config_summary(&self, config: &ClientConfig, has_access_token: bool, result_count: usize) -> ClientConfigSummary {
        ClientConfigSummary {
            id: config.id,
            name: self.text(&config.name),
            grant_type: self.text(&config.grant_type),
            registration_mode: config.registration_mode,
            issuer_url: self.url(&config.issuer_url),
            client_id: self.text_or_url(&config.client_id),
            has_client_secret: !config.client_secret.is_empty(),
            has_refresh_token: !config.refresh_token.is_empty(),
            has_access_token,
            result_count,
        }
    }

    pub fn config(&self, config: &ClientConfig, has_access_token: bool, result_count: usize) -> ClientConfigView {
        let target = if !config.mcp_url.is_empty() && (config.token_for_mcp || config.resource_url.is_empty()) {
            &config.mcp_url
        } else {
            &config.resource_url
        };
        ClientConfigView {
            summary: self.config_summary(config, has_access_token, result_count),
            authorization_url: self.url(&config.authorization_url),
            token_url: self.url(&config.token_url),
            resource_url: self.url(&config.resource_url),
            mcp_url: self.url(&config.mcp_url),
            introspection_url: self.url(&config.introspection_url),
            token_requested_for: self.url(target),
            scopes: self.text(&config.scopes),
            scopes_supported: self.text(&config.scopes_supported),
            token_auth_method: effective_auth_method(config.registration_mode, config.token_auth_method),
            private_key_alg: self.text(&config.assertion_key_alg),
            assertion_audience: config.assertion_audience.as_str(),
            serves_client_metadata_document: config.serve_client_metadata,
            extra_params: self.params(&config.extra_params),
            disabled_params: DisabledParams {
                first_request: self.disabled(&config.disabled_params),
                code_exchange: self.disabled(&config.disabled_token_params),
                refresh: self.disabled(&config.disabled_refresh_params),
            },
        }
    }

    fn stored(&self, stored: &StoredText, redact: impl Fn(&str) -> String) -> StoredText {
        let text = redact(&stored.text);
        let text = if stored.truncated { self.redactor.hide_cut_end(&text) } else { text };
        StoredText { text, truncated: stored.truncated }
    }

    fn stored_text(&self, stored: &StoredText) -> StoredText {
        self.stored(stored, |text| self.redactor.text(text))
    }

    fn stored_url(&self, stored: &StoredText) -> StoredText {
        self.stored(stored, |text| self.url(text))
    }

    fn stored_body(&self, stored: &StoredText) -> StoredText {
        self.stored(stored, |text| self.redactor.body(text))
    }

    fn headers(&self, headers: &[(String, StoredText)]) -> Vec<(String, StoredText)> {
        let pairs = headers.iter().map(|(name, value)| {
            let value = if is_secret_name(name) {
                StoredText { text: PLACEHOLDER.to_string(), truncated: value.truncated }
            } else {
                self.stored_text(value)
            };
            (self.text(name), value)
        });
        pairs.collect()
    }

    fn trace(&self, steps: &[StoredTraceStep]) -> Vec<StoredTraceStep> {
        let steps = steps.iter().map(|step| StoredTraceStep {
            url: self.stored_url(&step.url),
            status: step.status,
            outcome: self.stored_text(&step.outcome),
        });
        steps.collect()
    }

    /// Redacts a stored result again, for secrets that became known after it was stored.
    pub fn result(&self, result: &StoredResult) -> StoredResult {
        let outcome = match &result.outcome {
            StoredOutcome::Response { status_code, headers, body } => {
                StoredOutcome::Response { status_code: *status_code, headers: self.headers(headers), body: self.stored_body(body) }
            }
            StoredOutcome::Probe { steps, success, hint } => StoredOutcome::Probe {
                steps: steps
                    .iter()
                    .map(|step| StoredProbeStep {
                        method: self.stored_text(&step.method),
                        request: self.stored_text(&step.request),
                        status: step.status,
                        headers: self.headers(&step.headers),
                        body: self.stored_body(&step.body),
                        ok: step.ok,
                        problem: self.stored_text(&step.problem),
                    })
                    .collect(),
                success: *success,
                hint: self.stored_text(hint),
            },
            StoredOutcome::Checks { checks } => StoredOutcome::Checks {
                checks: checks
                    .iter()
                    .map(|check| StoredCheck { passed: check.passed, message: self.stored_text(&check.message) })
                    .collect(),
            },
            StoredOutcome::Discovery { issuer_url, body, resource_metadata, trace } => StoredOutcome::Discovery {
                issuer_url: self.stored_url(issuer_url),
                body: self.stored_body(body),
                resource_metadata: self.stored_body(resource_metadata),
                trace: self.trace(trace),
            },
            StoredOutcome::Failed { error, trace } => {
                StoredOutcome::Failed { error: self.stored_text(error), trace: self.trace(trace) }
            }
        };
        StoredResult { target: self.stored_url(&result.target), timestamp: result.timestamp.clone(), outcome, ..*result }
    }

    pub fn result_summary(&self, stored: &StoredResult) -> ResultSummary {
        let result = self.result(stored);
        let (succeeded, http_status, error) = verdict(&result.outcome);
        ResultSummary {
            id: result.id,
            kind: result.kind,
            timestamp: result.timestamp,
            config_id: result.config_id,
            target: (!result.target.text.is_empty()).then_some(result.target.text),
            succeeded,
            http_status,
            untrusted_error_summary: error.map(|error| cut(error, MAX_SUMMARY)),
        }
    }
}

/// Whether it succeeded, the HTTP status and the error. The error can be text from outside.
pub fn verdict(outcome: &StoredOutcome) -> (bool, Option<u16>, Option<String>) {
    match outcome {
        StoredOutcome::Response { status_code, body, .. } => {
            let error = body_error(&body.text);
            ((200..300).contains(status_code) && error.is_none(), Some(*status_code), error)
        }
        StoredOutcome::Probe { steps, success, .. } => {
            let failed = steps.iter().find(|step| !step.ok);
            (*success, failed.map(|step| step.status), failed.map(|step| format!("{}: {}", step.method.text, step.problem.text)))
        }
        StoredOutcome::Checks { checks } => {
            let failed = checks.iter().find(|check| !check.passed);
            (failed.is_none(), None, failed.map(|check| check.message.text.clone()))
        }
        StoredOutcome::Discovery { .. } => (true, None, None),
        StoredOutcome::Failed { error, .. } => (false, None, Some(error.text.clone())),
    }
}

/// The algorithms an OpenID Provider signs with; none for an HMAC-signing server.
fn signing_algorithms(server: &ServerConfig) -> Vec<&'static str> {
    if !server.oidc_enabled {
        return Vec::new();
    }
    [(server.rsa_signing, "RS256"), (server.ml_dsa_signing, "ML-DSA-65")]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect()
}

fn effective_auth_method(mode: RegistrationMode, method: TokenAuthMethod) -> &'static str {
    match credential_style(mode, method) {
        CredentialStyle::Public => "none",
        CredentialStyle::Post => "client_secret_post",
        CredentialStyle::Basic => "client_secret_basic",
        CredentialStyle::SecretJwt => "client_secret_jwt",
        CredentialStyle::KeyJwt => "private_key_jwt",
    }
}

/// The OAuth error in a response body.
fn body_error(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let error = value.get("error").filter(|error| !error.is_null())?;
    let error = error.as_str().map_or_else(|| error.to_string(), str::to_string);
    match value.get("error_description").and_then(Value::as_str) {
        Some(description) => Some(format!("{error}: {description}")),
        None => Some(error),
    }
}

/// Shortens every text of an already redacted outcome.
pub fn shorten(outcome: &mut StoredOutcome, limit: usize) {
    let short = |stored: &mut StoredText| {
        if stored.text.len() > limit {
            let mut end = limit;
            while !stored.text.is_char_boundary(end) {
                end -= 1;
            }
            stored.text.truncate(end);
            stored.truncated = true;
        }
    };
    let all_headers = |headers: &mut Vec<(String, StoredText)>| headers.iter_mut().for_each(|(_, value)| short(value));
    let all_steps = |trace: &mut Vec<StoredTraceStep>| {
        for step in trace {
            short(&mut step.url);
            short(&mut step.outcome);
        }
    };
    match outcome {
        StoredOutcome::Response { headers, body, .. } => {
            all_headers(headers);
            short(body);
        }
        StoredOutcome::Probe { steps, hint, .. } => {
            for step in steps {
                [&mut step.method, &mut step.request, &mut step.body, &mut step.problem].into_iter().for_each(short);
                all_headers(&mut step.headers);
            }
            short(hint);
        }
        StoredOutcome::Checks { checks } => checks.iter_mut().for_each(|check| short(&mut check.message)),
        StoredOutcome::Discovery { issuer_url, body, resource_metadata, trace } => {
            [issuer_url, body, resource_metadata].into_iter().for_each(short);
            all_steps(trace);
        }
        StoredOutcome::Failed { error, trace } => {
            short(error);
            all_steps(trace);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_auth_method_is_the_one_requests_use() {
        use RegistrationMode::*;
        assert_eq!(effective_auth_method(Preregistered, TokenAuthMethod::None), "client_secret_post");
        assert_eq!(effective_auth_method(Cimd, TokenAuthMethod::ClientSecretBasic), "none");
        assert_eq!(effective_auth_method(Dcr, TokenAuthMethod::None), "none");
        assert_eq!(effective_auth_method(Dcr, TokenAuthMethod::ClientSecretBasic), "client_secret_basic");
        assert_eq!(effective_auth_method(Dcr, TokenAuthMethod::ClientSecretPost), "client_secret_post");
    }

    #[test]
    fn urls_keep_their_place_and_lose_their_secrets() {
        let v = Viewer::new(&[]);
        for (raw, shown) in [
            ("https://h.test:8443/a/b", "https://h.test:8443/a/b"),
            ("https://u:planted@h.test/a", "https://[REDACTED]@h.test/a"),
            ("https://h.test/a?key=planted&prompt=login", "https://h.test/a?key=[REDACTED]&prompt=login"),
            ("https://h.test/a?planted#planted", "https://h.test/a?[REDACTED]#[REDACTED]"),
            ("u:planted@h.test/a?x=planted", "[REDACTED]@h.test/a?x=[REDACTED]"),
            ("https://h.test/?resource=https%3A%2F%2Fr.test%2F%3Fsig%3Dplanted", "https://h.test/?resource=[REDACTED]"),
            ("", ""),
        ] {
            assert_eq!(v.url(raw), shown);
        }
    }

    #[test]
    fn only_harmless_params_keep_their_value() {
        let v = Viewer::new(&[]);
        let shown = v.params(r#"{"prompt":"login","x_pin":"planted","resource":"https://h.test/?k=planted","n":5,"e":""}"#);
        assert_eq!(shown["prompt"], "login");
        assert_eq!(shown["x_pin"], PLACEHOLDER);
        assert_eq!(shown["resource"], "https://h.test/?k=[REDACTED]");
        assert_eq!((shown["n"].as_str(), shown["e"].as_str()), (PLACEHOLDER, ""));
        assert!(v.params("broken").is_empty());
    }

    #[test]
    fn redacting_a_stored_body_again_changes_nothing() {
        let r = Redactor::new(["plantedsecret01"]);
        let v = Viewer::new(&["plantedsecret01".to_string()]);
        let bodies = [
            r#"{"error":"invalid_grant","error_description":"code expired","access_token":"abc","n":[1,{"code":7}]}"#,
            "plain text with plantedsecret01 and token=abcdef123",
            "<p>error <code>invalid_client</code></p>",
            "access_token=abc&scope=openid",
        ];
        for body in bodies {
            let once = r.body(body);
            let again = v.stored_body(&StoredText { text: once.clone(), truncated: false });
            assert_eq!(again.text, once);
        }
    }

    #[test]
    fn a_secret_learned_later_is_hidden_even_at_a_cut() {
        let v = Viewer::new(&["plantedsecret01".to_string()]);
        let stored = StoredText { text: "see plantedsecret01 then plantedsec".into(), truncated: true };
        assert!(!v.stored_text(&stored).text.contains("planted"));
    }
}
