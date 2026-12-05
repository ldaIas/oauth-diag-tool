// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! Reads and checks the arguments of the tools that change something. The rules are stricter
//! than the app's forms, because these values were not typed by the user.

use reqwest::Url;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

use super::approvals::is_deceptive;
use super::changes::{Change, ConfigPatch, DisabledPatch, SettingsPatch};
use super::operations::Operation;
use super::settings::MIN_PORT;
use super::tools::ToolError;
use crate::auth_server::{normalize_public_url, MAX_TOKEN_EXPIRY_SECS};
use crate::cimd::{normalize_allowed_hosts, MAX_ALLOWED_HOSTS};
use crate::client_registration::{RegistrationMode, TokenAuthMethod};
use crate::discovery::ResourceKind;

const MAX_NAME: usize = 100;
const MAX_URL: usize = 2000;
const MAX_VALUE: usize = 2000;
const MAX_PARAM_NAME: usize = 100;
pub const MAX_PARAMS: usize = 50;
pub const MAX_WAIT_SECONDS: u64 = 5;

pub const GRANT_TYPES: [&str; 2] = ["authorization_code", "client_credentials"];
const REGISTRATION_MODES: [&str; 3] = ["preregistered", "cimd", "dcr"];
const AUTH_METHODS: [&str; 3] = ["none", "client_secret_basic", "client_secret_post"];

/// Parameters the app fills in itself, and those that could send a login's code elsewhere.
const RESERVED_PARAMS: &[&str] = &[
    "client_id", "client_secret", "code", "code_challenge", "code_challenge_method", "code_verifier", "grant_type",
    "redirect_uri", "refresh_token", "request", "request_uri", "response_type", "state",
];

fn invalid<T>(message: String) -> Result<T, ToolError> {
    Err(ToolError::Arguments(message))
}

pub fn config_properties() -> Value {
    let text = |description: &str| json!({ "type": "string", "maxLength": MAX_VALUE, "description": description });
    let url = |description: &str| json!({ "type": "string", "maxLength": MAX_URL, "description": description });
    let flag = |description: &str| json!({ "type": "boolean", "description": description });
    let disabled = |description: &str| {
        json!({ "type": "object", "maxProperties": MAX_PARAMS, "additionalProperties": { "type": "boolean" }, "description": description })
    };
    json!({
        "name": { "type": "string", "minLength": 1, "maxLength": MAX_NAME, "description": "Name shown in the app" },
        "issuerUrl": url("Issuer of the authorization server. Absolute http(s) URL, or empty for none"),
        "authorizationUrl": url("Authorization endpoint; needed for authorization_code"),
        "tokenUrl": url("Token endpoint"),
        "resourceUrl": url("Protected resource to call with the token, or empty for none"),
        "mcpUrl": url("MCP endpoint to call with the token, or empty for none"),
        "tokenForMcp": flag("When both resourceUrl and mcpUrl are set: request tokens for the MCP URL"),
        "grantType": { "type": "string", "enum": GRANT_TYPES, "description": "How tokens are requested" },
        "clientId": text("The OAuth client_id; for cimd the URL of the metadata document"),
        "clientSecret": text("A client secret you were given. It is stored and never shown again"),
        "useServerClientId": {
            "type": "integer", "minimum": 1,
            "description": "Id of a client of a local server (clients[].id from list_servers). Copies its client_id and secret \
                            inside the app, sets registrationMode to preregistered, and fills issuer, authorization, token \
                            and introspection URLs you did not give, if they are empty. Do not combine with clientId, clientSecret or registrationMode",
        },
        "scopes": text("Scopes separated by spaces"),
        "registrationMode": { "type": "string", "enum": REGISTRATION_MODES, "description": "How the client_id is obtained" },
        "tokenAuthMethod": { "type": "string", "enum": AUTH_METHODS, "description": "Only for registrationMode dcr: the method the client registered with" },
        "serveClientMetadata": flag("Only for cimd: this app serves the metadata document and sets the client_id"),
        "setExtraParams": {
            "type": "object", "maxProperties": MAX_PARAMS, "additionalProperties": { "type": "string", "maxLength": MAX_VALUE },
            "description": "Extra request parameters to add or replace, by name. Others stay",
        },
        "disabledParams": {
            "type": "object",
            "properties": {
                "firstRequest": disabled("Authorization request, or the token request of client_credentials"),
                "codeExchange": disabled("Token request that exchanges the code"),
                "refresh": disabled("Refresh request"),
            },
            "additionalProperties": false,
            "description": "Parameters to leave out (true) or send again (false), by name, for each request. Others stay",
        },
    })
}

/// The properties of update_client_config beyond those of create_client_config.
pub fn config_update_properties() -> Value {
    let flag = |description: &str| json!({ "type": "boolean", "enum": [true], "description": description });
    let mut properties = config_properties();
    let more = json!({
        "configId": { "type": "integer", "minimum": 1, "description": "An id from list_client_configs" },
        "removeExtraParams": { "type": "array", "maxItems": MAX_PARAMS, "items": { "type": "string" }, "description": "Names of extra parameters to remove" },
        "clearClientSecret": flag("Remove the saved client secret"),
        "clearTokens": flag("Remove the saved refresh token and access token"),
        "clearSavedSecrets": flag("Remove the client secret, the tokens, and extra parameters with a hidden value"),
    });
    if let (Some(all), Value::Object(more)) = (properties.as_object_mut(), more) {
        all.extend(more);
    }
    properties
}

pub fn settings_properties() -> Value {
    let flag = |description: &str| json!({ "type": "boolean", "description": description });
    let seconds = |description: &str| json!({ "type": "integer", "minimum": 0, "maximum": MAX_TOKEN_EXPIRY_SECS, "description": description });
    json!({
        "serverId": { "type": "integer", "minimum": 1, "description": "An id from list_servers" },
        "redirectUrlOverride": { "type": "string", "maxLength": MAX_URL, "description": "Send codes here instead of to the client's redirect URI; empty for none" },
        "accessTokenExpirySeconds": seconds("Lifetime of access tokens"),
        "refreshTokenExpirySeconds": seconds("Lifetime of refresh tokens"),
        "userBasedLogin": flag("Require signing in as one of the server's users"),
        "clientIdMetadataDocuments": flag("Accept client IDs that are URLs of a metadata document"),
        "dynamicClientRegistration": flag("Serve /register"),
        "allowHttpClientIdUrls": flag("Accept http client ID URLs on localhost"),
        "allowedClientIdHosts": {
            "type": "array",
            "maxItems": MAX_ALLOWED_HOSTS,
            "items": { "type": "string", "maxLength": 260 },
            "description": "Host names or IP addresses, each with an optional :port, that a server with a public URL may fetch client ID metadata documents from even when they are on this computer or a private network; replaces the list. Link-local and metadata addresses are never fetched. No effect without a public URL"
        },
        "mcpEnabled": flag("Serve the /mcp test endpoint"),
        "tokenIntrospection": flag("Serve /introspect (RFC 7662)"),
        "openidConnect": flag("Act as an OpenID Provider: discovery, /jwks, ID tokens and asymmetrically signed tokens; off signs with HS256"),
        "rs256Signing": flag("With OpenID Connect, publish an RS256 key; the default for clients that name no algorithm"),
        "mlDsa65Signing": flag("With OpenID Connect, publish an ML-DSA-65 (post-quantum) key for clients whose id_token_signed_response_alg names it"),
        "publicUrl": { "type": "string", "maxLength": MAX_URL, "description": "Origin of a tunnel or proxy to this server; empty for none" },
    })
}

pub fn discovery_properties() -> Value {
    let url = |description: &str| json!({ "type": "string", "maxLength": MAX_URL, "description": description });
    json!({
        "resourceUrl": url("A protected resource to start from"),
        "mcpUrl": url("An MCP endpoint to start from"),
        "issuerUrl": url("An authorization server's issuer to start from"),
    })
}

/// A tool's arguments, limited to the names of its schema's properties.
pub struct Args<'a> {
    map: &'a Map<String, Value>,
}

impl<'a> Args<'a> {
    pub fn new(map: &'a Map<String, Value>, properties: &Value) -> Result<Self, ToolError> {
        let allowed: Vec<&str> = properties.as_object().into_iter().flatten().map(|(name, _)| name.as_str()).collect();
        if map.keys().any(|key| !allowed.contains(&key.as_str())) {
            return invalid(format!("Unknown argument. Allowed: {}", allowed.join(", ")));
        }
        Ok(Self { map })
    }

    pub fn id(&self, name: &str) -> Result<Option<i64>, ToolError> {
        match self.map.get(name) {
            None => Ok(None),
            Some(value) => match value.as_i64().filter(|id| *id > 0) {
                Some(id) => Ok(Some(id)),
                None => invalid(format!("{name} must be a positive integer")),
            },
        }
    }

    pub fn required_id(&self, name: &str) -> Result<i64, ToolError> {
        self.id(name)?.ok_or_else(|| ToolError::Arguments(format!("{name} is required")))
    }

    fn text(&self, name: &str, max: usize) -> Result<Option<&'a str>, ToolError> {
        match self.map.get(name) {
            None => Ok(None),
            Some(Value::String(text)) if text.chars().count() <= max => Ok(Some(text)),
            Some(Value::String(_)) => invalid(format!("{name} must be at most {max} characters")),
            Some(_) => invalid(format!("{name} must be a string")),
        }
    }

    pub fn flag(&self, name: &str) -> Result<Option<bool>, ToolError> {
        match self.map.get(name) {
            None => Ok(None),
            Some(Value::Bool(flag)) => Ok(Some(*flag)),
            Some(_) => invalid(format!("{name} must be true or false")),
        }
    }

    /// A flag that only means something when true.
    fn set(&self, name: &str) -> Result<bool, ToolError> {
        match self.flag(name)? {
            Some(false) => invalid(format!("{name} can only be true; leave it out to keep what is saved")),
            flag => Ok(flag.unwrap_or_default()),
        }
    }

    pub fn name(&self) -> Result<Option<String>, ToolError> {
        let Some(name) = self.text("name", MAX_NAME)?.map(str::trim) else {
            return Ok(None);
        };
        if name.is_empty() {
            return invalid("name must not be blank".to_string());
        }
        if name.chars().any(is_deceptive) {
            return invalid("name must not contain control or invisible characters".to_string());
        }
        Ok(Some(name.to_string()))
    }

    /// Visible ASCII and spaces, which is what OAuth allows in these values.
    fn ascii(&self, name: &str) -> Result<Option<String>, ToolError> {
        let text = self.text(name, MAX_VALUE)?;
        if text.is_some_and(|text| !text.chars().all(|c| matches!(c, ' '..='~'))) {
            return invalid(format!("{name} must contain only visible ASCII characters and spaces"));
        }
        Ok(text.map(str::to_string))
    }

    fn url(&self, name: &str) -> Result<Option<String>, ToolError> {
        match self.text(name, MAX_URL)?.map(str::trim) {
            Some(text) if !text.is_empty() => {
                check_url(text).map_err(|problem| ToolError::Arguments(format!("{name} {problem}")))?;
                Ok(Some(text.to_string()))
            }
            text => Ok(text.map(str::to_string)),
        }
    }

    fn choice<T: for<'de> Deserialize<'de>>(&self, name: &str, choices: &[&str]) -> Result<Option<T>, ToolError> {
        let Some(value) = self.map.get(name) else {
            return Ok(None);
        };
        let known = value.as_str().is_some_and(|text| choices.contains(&text));
        match T::deserialize(value) {
            Ok(choice) if known => Ok(Some(choice)),
            _ => invalid(format!("{name} must be one of: {}", choices.join(", "))),
        }
    }

    fn object(&self, name: &str) -> Result<Option<&'a Map<String, Value>>, ToolError> {
        match self.map.get(name) {
            None => Ok(None),
            Some(Value::Object(map)) if map.len() <= MAX_PARAMS => Ok(Some(map)),
            Some(Value::Object(_)) => invalid(format!("{name} must have at most {MAX_PARAMS} entries")),
            Some(_) => invalid(format!("{name} must be an object")),
        }
    }

    fn extra_params(&self) -> Result<BTreeMap<String, String>, ToolError> {
        let mut params = BTreeMap::new();
        for (name, value) in self.object("setExtraParams")?.into_iter().flatten() {
            check_param_name(name)?;
            if RESERVED_PARAMS.iter().any(|reserved| reserved.eq_ignore_ascii_case(name)) {
                return invalid(format!("The app sets these parameters itself, so they cannot be extra parameters: {}", RESERVED_PARAMS.join(", ")));
            }
            let Some(text) = value.as_str().filter(|text| text.chars().count() <= MAX_VALUE && !text.chars().any(is_deceptive)) else {
                return invalid(format!("setExtraParams values must be strings of at most {MAX_VALUE} characters without control or invisible characters"));
            };
            params.insert(name.clone(), text.to_string());
        }
        Ok(params)
    }

    fn disabled_params(&self) -> Result<DisabledPatch, ToolError> {
        let Some(given) = self.object("disabledParams")? else {
            return Ok(DisabledPatch::default());
        };
        let inner = Args::new(given, &json!({ "firstRequest": 0, "codeExchange": 0, "refresh": 0 }))?;
        let request = |name: &str| -> Result<BTreeMap<String, bool>, ToolError> {
            let mut params = BTreeMap::new();
            for (param, value) in inner.object(name)?.into_iter().flatten() {
                check_param_name(param)?;
                let Some(disabled) = value.as_bool() else {
                    return invalid("disabledParams values must be true or false".to_string());
                };
                params.insert(param.clone(), disabled);
            }
            Ok(params)
        };
        Ok(DisabledPatch { first_request: request("firstRequest")?, code_exchange: request("codeExchange")?, refresh: request("refresh")? })
    }

    fn removed_params(&self) -> Result<Vec<String>, ToolError> {
        let problem = || ToolError::Arguments(format!("removeExtraParams must be a list of at most {MAX_PARAMS} names"));
        match self.map.get("removeExtraParams") {
            None => Ok(Vec::new()),
            Some(Value::Array(names)) if names.len() <= MAX_PARAMS => {
                names.iter().map(|name| name.as_str().map(str::to_string).ok_or_else(problem)).collect()
            }
            Some(_) => Err(problem()),
        }
    }

    /// The fields of create_client_config and update_client_config.
    pub fn config(&self) -> Result<ConfigPatch, ToolError> {
        let patch = ConfigPatch {
            name: self.name()?,
            issuer_url: self.url("issuerUrl")?,
            authorization_url: self.url("authorizationUrl")?,
            token_url: self.url("tokenUrl")?,
            resource_url: self.url("resourceUrl")?,
            mcp_url: self.url("mcpUrl")?,
            token_for_mcp: self.flag("tokenForMcp")?,
            grant_type: self.choice("grantType", &GRANT_TYPES)?,
            client_id: self.ascii("clientId")?.map(|id| id.trim().to_string()),
            client_secret: self.ascii("clientSecret")?,
            use_server_client_id: self.id("useServerClientId")?,
            scopes: self.ascii("scopes")?,
            registration_mode: self.choice::<RegistrationMode>("registrationMode", &REGISTRATION_MODES)?,
            token_auth_method: self.choice::<TokenAuthMethod>("tokenAuthMethod", &AUTH_METHODS)?,
            serve_client_metadata: self.flag("serveClientMetadata")?,
            set_extra_params: self.extra_params()?,
            remove_extra_params: self.removed_params()?,
            disabled: self.disabled_params()?,
            clear_client_secret: self.set("clearClientSecret")?,
            clear_tokens: self.set("clearTokens")?,
            clear_saved_secrets: self.set("clearSavedSecrets")?,
        };
        if patch.client_secret.as_deref() == Some("") {
            return invalid("clientSecret must not be empty; use clearClientSecret to remove it".to_string());
        }
        if patch.client_secret.is_some() && patch.clear_client_secret {
            return invalid("Give either clientSecret or clearClientSecret".to_string());
        }
        if patch.use_server_client_id.is_some()
            && (patch.client_id.is_some() || patch.client_secret.is_some() || patch.registration_mode.is_some() || patch.clear_client_secret)
        {
            return invalid("useServerClientId cannot be combined with clientId, clientSecret, clearClientSecret or registrationMode".to_string());
        }
        Ok(patch)
    }

    fn public_url(&self) -> Result<Option<String>, ToolError> {
        let Some(url) = self.url("publicUrl")? else {
            return Ok(None);
        };
        normalize_public_url(&url).map(Some).map_err(ToolError::Arguments)
    }

    fn allowed_hosts(&self) -> Result<Option<Vec<String>>, ToolError> {
        let Some(value) = self.map.get("allowedClientIdHosts") else {
            return Ok(None);
        };
        let hosts: Vec<String> = value
            .as_array()
            .and_then(|items| items.iter().map(|item| item.as_str().map(str::to_string)).collect())
            .ok_or_else(|| ToolError::Arguments("allowedClientIdHosts must be a list of strings".to_string()))?;
        normalize_allowed_hosts(&hosts).map(Some).map_err(ToolError::Arguments)
    }

    pub fn server_update(&self) -> Result<Change, ToolError> {
        let id = self.required_id("serverId")?;
        let seconds = |name: &str| match self.map.get(name) {
            None => Ok(None),
            Some(value) => match value.as_i64().filter(|seconds| (0..=MAX_TOKEN_EXPIRY_SECS).contains(seconds)) {
                Some(seconds) => Ok(Some(seconds)),
                None => invalid(format!("{name} must be a whole number from 0 to {MAX_TOKEN_EXPIRY_SECS}")),
            },
        };
        let patch = SettingsPatch {
            redirect_url_override: self.url("redirectUrlOverride")?,
            access_token_expiry: seconds("accessTokenExpirySeconds")?,
            refresh_token_expiry: seconds("refreshTokenExpirySeconds")?,
            user_based: self.flag("userBasedLogin")?,
            cimd_enabled: self.flag("clientIdMetadataDocuments")?,
            dcr_enabled: self.flag("dynamicClientRegistration")?,
            cimd_allow_http: self.flag("allowHttpClientIdUrls")?,
            cimd_allowed_hosts: self.allowed_hosts()?,
            mcp_enabled: self.flag("mcpEnabled")?,
            public_url: self.public_url()?,
            oidc_enabled: self.flag("openidConnect")?,
            rsa_signing: self.flag("rs256Signing")?,
            ml_dsa_signing: self.flag("mlDsa65Signing")?,
            introspection_enabled: self.flag("tokenIntrospection")?,
        };
        Ok(Change::UpdateServer { id, patch })
    }

    /// The seconds to wait, for the tools that can.
    pub fn wait_seconds(&self) -> Result<u64, ToolError> {
        match self.map.get("waitSeconds") {
            None => Ok(0),
            Some(value) => match value.as_u64().filter(|seconds| *seconds <= MAX_WAIT_SECONDS) {
                Some(seconds) => Ok(seconds),
                None => invalid(format!("waitSeconds must be a whole number from 0 to {MAX_WAIT_SECONDS}")),
            },
        }
    }

    pub fn discovery(&self) -> Result<Operation, ToolError> {
        let given = [self.url("resourceUrl")?, self.url("mcpUrl")?, self.url("issuerUrl")?];
        let (resource_url, kind, issuer_url) = match given {
            [Some(url), None, None] => (url, ResourceKind::Resource, String::new()),
            [None, Some(url), None] => (url, ResourceKind::Mcp, String::new()),
            [None, None, Some(url)] => (String::new(), ResourceKind::Resource, url),
            _ => return invalid("Give exactly one of resourceUrl, mcpUrl and issuerUrl".to_string()),
        };
        if resource_url.is_empty() && issuer_url.is_empty() {
            return invalid("The URL must not be empty".to_string());
        }
        Ok(Operation::Discover { resource_url, kind, issuer_url, found: None })
    }

    pub fn new_server(&self) -> Result<Change, ToolError> {
        let name = self.name()?.ok_or_else(|| ToolError::Arguments("name is required".to_string()))?;
        let port = match self.map.get("port") {
            None => None,
            Some(value) => match value.as_u64().and_then(|port| u16::try_from(port).ok()).filter(|port| *port >= MIN_PORT) {
                Some(port) => Some(port),
                None => return invalid(format!("port must be a whole number from {MIN_PORT} to {}", u16::MAX)),
            },
        };
        Ok(Change::CreateServer { name, port })
    }
}

fn check_param_name(name: &str) -> Result<(), ToolError> {
    if (1..=MAX_PARAM_NAME).contains(&name.len()) && name.chars().all(|c| matches!(c, '!'..='~')) {
        Ok(())
    } else {
        invalid(format!("Parameter names must be 1 to {MAX_PARAM_NAME} visible ASCII characters without spaces"))
    }
}

/// Plain ASCII only, so that the app, the browser and the user all read the same URL. Quotes and
/// brackets are refused because the login start page puts the URL into a script.
fn check_url(text: &str) -> Result<(), String> {
    let absolute = ["http://", "https://"].iter().any(|scheme| text.get(..scheme.len()).is_some_and(|start| start.eq_ignore_ascii_case(scheme)));
    if !absolute {
        return Err("must start with http:// or https://".to_string());
    }
    if !text.chars().all(|c| matches!(c, '!'..='~') && !matches!(c, '"' | '\'' | '<' | '>' | '\\' | '^' | '`' | '{' | '|' | '}')) {
        return Err("must be plain ASCII without spaces, quotes, brackets or backslashes; percent-encode them".to_string());
    }
    let url = Url::parse(text).map_err(|_| "is not a valid URL".to_string())?;
    if url.host_str().is_none_or(str::is_empty) {
        return Err("must have a host".to_string());
    }
    let authority = text.split("://").nth(1).unwrap_or_default().split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') || !url.username().is_empty() || url.password().is_some() {
        return Err("must not contain a username or password".to_string());
    }
    if text.contains('#') {
        return Err("must not contain a fragment".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_absolute_http_urls_pass() {
        for ok in ["https://a.test", "http://127.0.0.1:9500/token?x=1&y=%27", "HTTPS://A.test/p", "http://[::1]:8080/", "https://xn--e1afmkfd.test/"] {
            assert_eq!(check_url(ok), Ok(()), "{ok}");
        }
        for bad in [
            "javascript:alert(1)", "file:///etc/passwd", "data:text/html,x", "a.test/x", "//a.test", "https:a.test", "https:/a.test",
            "https://", "http://:80/", "https://u@a.test/", "https://u:p@a.test/", "https://@a.test/", "https://a.test\\@b.test/",
            "https://a.test/#f", "https://a.test/'+x+'", "https://a.test/</script>", "https://a.test/a b", "https://a.test/\u{202e}x",
            "https://ex\u{e4}mple.test/", "https://a.test/\n", "ftp://a.test", "ht\ttps://a.test", "https://a.test:99999/",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn enum_lists_match_their_types() {
        for mode in REGISTRATION_MODES {
            assert_eq!(RegistrationMode::from_db(mode).as_str(), mode);
        }
        for method in AUTH_METHODS {
            assert_eq!(TokenAuthMethod::from_db(method).as_str(), method);
        }
    }
}
