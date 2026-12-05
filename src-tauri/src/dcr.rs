// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! RFC 7591 dynamic client registration: validation of the client metadata a
//! client posts to `/register`. Pure over the parsed JSON so every rejection is
//! unit-testable; persistence lives in `auth_server`.

use serde_json::Value;

use crate::client_assertion::{self, CLIENT_SECRET_JWT, PRIVATE_KEY_JWT};
use crate::limits;

pub const AUTH_METHOD_NONE: &str = "none";
pub const AUTH_METHOD_POST: &str = "client_secret_post";
pub const AUTH_METHOD_BASIC: &str = "client_secret_basic";
const AUTH_METHODS: [&str; 5] = [AUTH_METHOD_NONE, AUTH_METHOD_POST, AUTH_METHOD_BASIC, CLIENT_SECRET_JWT, PRIVATE_KEY_JWT];

const SUPPORTED_GRANT_TYPES: [&str; 3] = ["authorization_code", "refresh_token", "client_credentials"];
const MAX_CLIENT_NAME_CHARS: usize = 200;

/// Client metadata that passed validation, with RFC 7591 defaults applied.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientRegistration {
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub scope: Option<String>,
    /// OpenID Connect Dynamic Client Registration; the server checks it against its keys.
    pub id_token_signed_response_alg: Option<String>,
    /// The client's public keys, for `private_key_jwt`; at most one of `jwks` and `jwks_uri`.
    pub jwks: Option<Value>,
    pub jwks_uri: Option<String>,
}

impl ClientRegistration {
    pub fn is_public(&self) -> bool {
        self.token_endpoint_auth_method == AUTH_METHOD_NONE
    }

    /// Whether the client gets a secret: every method but `none` and `private_key_jwt`.
    pub fn issues_secret(&self) -> bool {
        !self.is_public() && self.token_endpoint_auth_method != PRIVATE_KEY_JWT
    }
}

/// An RFC 7591 section 3.2.2 error response.
#[derive(Debug, PartialEq)]
pub struct RegistrationError {
    pub code: &'static str,
    pub description: String,
}

fn invalid_metadata(description: impl Into<String>) -> RegistrationError {
    RegistrationError { code: "invalid_client_metadata", description: description.into() }
}

fn invalid_redirect_uri(description: impl Into<String>) -> RegistrationError {
    RegistrationError { code: "invalid_redirect_uri", description: description.into() }
}

pub fn validate_registration(body: &Value) -> Result<ClientRegistration, RegistrationError> {
    let object = body
        .as_object()
        .ok_or_else(|| invalid_metadata("The request body must be a JSON object"))?;

    let grant_types = string_list(object.get("grant_types"), "grant_types")?
        .unwrap_or_else(|| vec!["authorization_code".to_string()]);
    if grant_types.is_empty() {
        return Err(invalid_metadata("grant_types must not be empty"));
    }
    if let Some(unsupported) = grant_types.iter().find(|g| !SUPPORTED_GRANT_TYPES.contains(&g.as_str())) {
        return Err(invalid_metadata(format!(
            "Unsupported grant type \"{}\"; supported: {}",
            unsupported,
            SUPPORTED_GRANT_TYPES.join(", ")
        )));
    }

    let response_types = string_list(object.get("response_types"), "response_types")?
        .unwrap_or_else(|| vec!["code".to_string()]);
    if response_types.is_empty() {
        return Err(invalid_metadata("response_types must not be empty"));
    }
    if let Some(unsupported) = response_types.iter().find(|r| r.as_str() != "code") {
        return Err(invalid_metadata(format!(
            "Unsupported response type \"{}\"; only \"code\" is supported",
            unsupported
        )));
    }

    let token_endpoint_auth_method = match object.get("token_endpoint_auth_method") {
        None | Some(Value::Null) => AUTH_METHOD_BASIC.to_string(),
        Some(Value::String(method)) if AUTH_METHODS.contains(&method.as_str()) => method.clone(),
        Some(Value::String(method)) => {
            return Err(invalid_metadata(format!(
                "Unsupported token_endpoint_auth_method \"{}\"; supported: {}",
                method,
                AUTH_METHODS.join(", ")
            )));
        }
        Some(_) => return Err(invalid_metadata("token_endpoint_auth_method must be a string")),
    };

    let uses_authorization_code = grant_types.iter().any(|g| g == "authorization_code");
    if token_endpoint_auth_method == AUTH_METHOD_NONE && grant_types.iter().any(|g| g == "client_credentials") {
        return Err(invalid_metadata(
            "A public client (token_endpoint_auth_method \"none\") cannot use the client_credentials grant",
        ));
    }

    let redirect_uris = match string_list(object.get("redirect_uris"), "redirect_uris") {
        Ok(uris) => uris.unwrap_or_default(),
        Err(e) => return Err(invalid_redirect_uri(e.description)),
    };
    if uses_authorization_code && redirect_uris.is_empty() {
        return Err(invalid_redirect_uri(
            "redirect_uris is required and must not be empty for the authorization_code grant",
        ));
    }
    if redirect_uris.len() > limits::MAX_REDIRECT_URIS {
        return Err(invalid_redirect_uri(format!(
            "redirect_uris has {} entries; this server accepts at most {}",
            redirect_uris.len(),
            limits::MAX_REDIRECT_URIS
        )));
    }
    if redirect_uris.iter().any(|uri| limits::exceeds(uri, limits::MAX_REDIRECT_URI_CHARS)) {
        return Err(invalid_redirect_uri(limits::too_long("A redirect URI", limits::MAX_REDIRECT_URI_CHARS)));
    }
    for uri in &redirect_uris {
        check_redirect_uri(uri)?;
    }

    let client_name = match object.get("client_name") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(name)) => name.trim().chars().take(MAX_CLIENT_NAME_CHARS).collect(),
        Some(_) => return Err(invalid_metadata("client_name must be a string")),
    };

    let scope = match object.get("scope") {
        None | Some(Value::Null) => None,
        Some(Value::String(scope)) if limits::exceeds(scope, limits::MAX_SCOPE_CHARS) => {
            return Err(invalid_metadata(limits::too_long("scope", limits::MAX_SCOPE_CHARS)));
        }
        Some(Value::String(scope)) => Some(scope.clone()),
        Some(_) => return Err(invalid_metadata("scope must be a string")),
    };

    let id_token_signed_response_alg = match object.get("id_token_signed_response_alg") {
        None | Some(Value::Null) => None,
        Some(Value::String(alg)) if limits::exceeds(alg, limits::MAX_ALGORITHM_CHARS) => {
            return Err(invalid_metadata(limits::too_long(
                "id_token_signed_response_alg",
                limits::MAX_ALGORITHM_CHARS,
            )));
        }
        Some(Value::String(alg)) => Some(alg.clone()),
        Some(_) => return Err(invalid_metadata("id_token_signed_response_alg must be a string")),
    };

    let (jwks, jwks_uri) = parse_keys(object)?;
    if token_endpoint_auth_method == PRIVATE_KEY_JWT && jwks.is_none() && jwks_uri.is_none() {
        return Err(invalid_metadata(
            "token_endpoint_auth_method \"private_key_jwt\" needs the client's public keys: send jwks or jwks_uri",
        ));
    }

    Ok(ClientRegistration {
        client_name,
        redirect_uris,
        grant_types,
        response_types,
        token_endpoint_auth_method,
        scope,
        id_token_signed_response_alg,
        jwks,
        jwks_uri,
    })
}

/// RFC 7591 section 2: `jwks` and `jwks_uri` must not both be present.
fn parse_keys(object: &serde_json::Map<String, Value>) -> Result<(Option<Value>, Option<String>), RegistrationError> {
    let jwks = match object.get("jwks") {
        None | Some(Value::Null) => None,
        Some(jwks) => {
            if jwks.to_string().len() > client_assertion::MAX_JWKS_BYTES {
                return Err(invalid_metadata(format!("jwks is larger than {} bytes", client_assertion::MAX_JWKS_BYTES)));
            }
            client_assertion::validate_jwks(jwks).map_err(invalid_metadata)?;
            Some(jwks.clone())
        }
    };
    let jwks_uri = match object.get("jwks_uri") {
        None | Some(Value::Null) => None,
        // The server fetches it, so the server's own fetch rules decide where it may point.
        Some(Value::String(uri)) => Some(client_assertion::check_jwks_uri(uri, true).map_err(invalid_metadata)?.to_string()),
        Some(_) => return Err(invalid_metadata("jwks_uri must be a string")),
    };
    if jwks.is_some() && jwks_uri.is_some() {
        return Err(invalid_metadata("Send either jwks or jwks_uri, not both"));
    }
    Ok((jwks, jwks_uri))
}

fn string_list(value: Option<&Value>, field: &str) -> Result<Option<Vec<String>>, RegistrationError> {
    let items = match value {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Array(items)) => items,
        Some(_) => return Err(invalid_metadata(format!("{} must be an array of strings", field))),
    };
    items
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_string)
                .ok_or_else(|| invalid_metadata(format!("{} must be an array of strings", field)))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// Absolute http(s) URL without a fragment (RFC 6749 section 3.1.2).
pub fn check_redirect_uri(uri: &str) -> Result<(), RegistrationError> {
    let url = reqwest::Url::parse(uri)
        .map_err(|e| invalid_redirect_uri(format!("redirect URI \"{}\" is not an absolute URL: {}", uri, e)))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(invalid_redirect_uri(format!("redirect URI \"{}\" must use http or https", uri)));
    }
    if url.fragment().is_some() {
        return Err(invalid_redirect_uri(format!("redirect URI \"{}\" must not contain a fragment", uri)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn error_code(body: Value) -> (&'static str, String) {
        let err = validate_registration(&body).unwrap_err();
        (err.code, err.description)
    }

    #[test]
    fn minimal_registration_applies_rfc_defaults() {
        let reg = validate_registration(&json!({ "redirect_uris": ["http://localhost:3000/cb"] })).unwrap();
        assert_eq!(reg.grant_types, vec!["authorization_code"]);
        assert_eq!(reg.response_types, vec!["code"]);
        assert_eq!(reg.token_endpoint_auth_method, "client_secret_basic");
        assert_eq!(reg.client_name, "");
        assert_eq!(reg.scope, None);
        assert!(!reg.is_public());
    }

    #[test]
    fn full_public_registration_is_accepted() {
        let reg = validate_registration(&json!({
            "client_name": "  My Client ",
            "redirect_uris": ["http://127.0.0.1:1234/cb", "https://app.example/cb"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "scope": "openid offline_access"
        }))
        .unwrap();
        assert!(reg.is_public());
        assert_eq!(reg.client_name, "My Client");
        assert_eq!(reg.redirect_uris.len(), 2);
        assert_eq!(reg.scope.as_deref(), Some("openid offline_access"));
    }

    #[test]
    fn secret_methods_post_and_basic_are_accepted() {
        for method in ["client_secret_post", "client_secret_basic"] {
            let reg = validate_registration(&json!({
                "redirect_uris": ["http://localhost/cb"],
                "token_endpoint_auth_method": method
            }))
            .unwrap();
            assert_eq!(reg.token_endpoint_auth_method, method);
        }
    }

    #[test]
    fn redirect_uris_are_required_for_authorization_code() {
        assert_eq!(error_code(json!({})).0, "invalid_redirect_uri");
        assert_eq!(error_code(json!({ "redirect_uris": [] })).0, "invalid_redirect_uri");
    }

    #[test]
    fn redirect_uris_are_optional_for_client_credentials_only() {
        let reg = validate_registration(&json!({ "grant_types": ["client_credentials"] })).unwrap();
        assert!(reg.redirect_uris.is_empty());
    }

    #[test]
    fn rejects_non_http_relative_and_fragment_redirect_uris() {
        for uri in ["javascript:alert(1)", "/relative", "myapp://cb", "http://localhost/cb#frag", "not a url"] {
            let (code, _) = error_code(json!({ "redirect_uris": [uri] }));
            assert_eq!(code, "invalid_redirect_uri", "{uri}");
        }
    }

    #[test]
    fn redirect_uris_must_be_strings() {
        assert_eq!(error_code(json!({ "redirect_uris": "http://x/cb" })).0, "invalid_redirect_uri");
        assert_eq!(error_code(json!({ "redirect_uris": [3] })).0, "invalid_redirect_uri");
    }

    #[test]
    fn assertion_methods_are_accepted() {
        let secret_jwt = validate_registration(&json!({
            "redirect_uris": ["http://localhost/cb"],
            "token_endpoint_auth_method": "client_secret_jwt"
        }))
        .unwrap();
        assert!(secret_jwt.issues_secret());

        let jwks = json!({ "keys": [{ "kty": "RSA", "n": "x", "e": "AQAB" }] });
        let key_jwt = validate_registration(&json!({
            "grant_types": ["client_credentials"],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": jwks
        }))
        .unwrap();
        assert!(!key_jwt.issues_secret() && !key_jwt.is_public());
        assert_eq!(key_jwt.jwks, Some(jwks));

        let by_uri = validate_registration(&json!({
            "redirect_uris": ["http://localhost/cb"],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks_uri": "https://client.example/jwks"
        }))
        .unwrap();
        assert_eq!(by_uri.jwks_uri.as_deref(), Some("https://client.example/jwks"));
    }

    #[test]
    fn private_key_jwt_needs_exactly_one_source_of_keys() {
        let base = |extra: Value| {
            let mut body = json!({ "redirect_uris": ["http://localhost/cb"], "token_endpoint_auth_method": "private_key_jwt" });
            body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            body
        };
        assert!(error_code(base(json!({}))).1.contains("send jwks or jwks_uri"));
        let both = base(json!({ "jwks": { "keys": [{ "kty": "EC" }] }, "jwks_uri": "https://c.example/jwks" }));
        assert!(error_code(both).1.contains("not both"));
        assert!(error_code(base(json!({ "jwks": { "keys": [] } }))).1.contains("no keys"));
        assert!(error_code(base(json!({ "jwks_uri": "http://c.example/jwks" }))).1.contains("https"));
        assert!(error_code(base(json!({ "jwks_uri": 3 }))).1.contains("must be a string"));
    }

    #[test]
    fn rejects_unsupported_auth_methods() {
        for method in ["tls_client_auth", "bogus"] {
            let (code, description) = error_code(json!({
                "redirect_uris": ["http://localhost/cb"],
                "token_endpoint_auth_method": method
            }));
            assert_eq!(code, "invalid_client_metadata");
            assert!(description.contains(method), "{description}");
        }
        assert_eq!(
            error_code(json!({ "redirect_uris": ["http://localhost/cb"], "token_endpoint_auth_method": 1 })).0,
            "invalid_client_metadata"
        );
    }

    #[test]
    fn rejects_unsupported_grant_and_response_types() {
        let base = |extra: Value| {
            let mut body = json!({ "redirect_uris": ["http://localhost/cb"] });
            body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            body
        };
        assert_eq!(error_code(base(json!({ "grant_types": ["implicit"] }))).0, "invalid_client_metadata");
        assert_eq!(error_code(base(json!({ "grant_types": [] }))).0, "invalid_client_metadata");
        assert_eq!(error_code(base(json!({ "grant_types": "authorization_code" }))).0, "invalid_client_metadata");
        assert_eq!(error_code(base(json!({ "response_types": ["token"] }))).0, "invalid_client_metadata");
        assert_eq!(error_code(base(json!({ "response_types": [] }))).0, "invalid_client_metadata");
    }

    #[test]
    fn public_clients_cannot_use_client_credentials() {
        let (code, description) = error_code(json!({
            "grant_types": ["client_credentials"],
            "token_endpoint_auth_method": "none"
        }));
        assert_eq!(code, "invalid_client_metadata");
        assert!(description.contains("public client"), "{description}");
    }

    #[test]
    fn rejects_non_object_body_and_mistyped_fields() {
        assert_eq!(error_code(json!([1])).0, "invalid_client_metadata");
        let base = json!({ "redirect_uris": ["http://localhost/cb"] });
        for (key, value) in [("client_name", json!(5)), ("scope", json!(["a"]))] {
            let mut body = base.clone();
            body[key] = value;
            assert_eq!(error_code(body).0, "invalid_client_metadata", "{key}");
        }
    }

    #[test]
    fn long_client_names_are_truncated() {
        let reg = validate_registration(&json!({
            "redirect_uris": ["http://localhost/cb"],
            "client_name": "x".repeat(500)
        }))
        .unwrap();
        assert_eq!(reg.client_name.chars().count(), 200);
    }

    fn uris(count: usize, chars: usize) -> Value {
        let uri = format!("http://localhost/{}", "a".repeat(chars - "http://localhost/".len()));
        json!(vec![uri; count])
    }

    #[test]
    fn redirect_uri_count_is_limited() {
        let at_limit = json!({ "redirect_uris": uris(limits::MAX_REDIRECT_URIS, 30) });
        assert!(validate_registration(&at_limit).is_ok());

        let (code, description) = error_code(json!({ "redirect_uris": uris(limits::MAX_REDIRECT_URIS + 1, 30) }));
        assert_eq!(code, "invalid_redirect_uri");
        assert!(description.contains("at most 20"), "{description}");
    }

    #[test]
    fn redirect_uri_length_is_limited() {
        let at_limit = json!({ "redirect_uris": uris(1, limits::MAX_REDIRECT_URI_CHARS) });
        assert!(validate_registration(&at_limit).is_ok());

        let (code, description) = error_code(json!({ "redirect_uris": uris(1, limits::MAX_REDIRECT_URI_CHARS + 1) }));
        assert_eq!(code, "invalid_redirect_uri");
        assert!(description.contains("2000 characters"), "{description}");
    }

    #[test]
    fn scope_and_signing_algorithm_lengths_are_limited() {
        let base = json!({ "redirect_uris": ["http://localhost/cb"] });
        for (key, limit) in [("scope", limits::MAX_SCOPE_CHARS), ("id_token_signed_response_alg", limits::MAX_ALGORITHM_CHARS)] {
            let mut body = base.clone();
            body[key] = json!("x".repeat(limit));
            assert!(validate_registration(&body).is_ok(), "{key} at the limit");

            body[key] = json!("x".repeat(limit + 1));
            let (code, description) = error_code(body);
            assert_eq!(code, "invalid_client_metadata", "{key}");
            assert!(description.contains(key) && description.contains(&limit.to_string()), "{description}");
        }
    }
}
