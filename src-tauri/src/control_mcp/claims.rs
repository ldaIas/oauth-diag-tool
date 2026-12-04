// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! What AI tools see of a token's header and claims, decoded here or answered by an
//! introspection endpoint. Claims can identify a person, and tokens from real identity providers
//! carry real people's details, so only the claims on an allowlist keep their values. Every other
//! claim keeps its name, JSON type and length, and its value becomes a placeholder. Equal values
//! share a placeholder within one answer only, so placeholders cannot be collected into a list of
//! users across answers. The signature is never decoded or shown.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

use super::views::{cut, Viewer};
use crate::auth_client::ClientConfig;
use crate::results::{StoredOutcome, StoredText};

/// Claims whose values say how a token is used, not who it is about. Keep it an allowlist.
pub const SHOWN_CLAIMS: &[&str] = &["iss", "aud", "exp", "iat", "nbf", "scope", "client_id", "azp", "jti", "token_type", "active"];
pub const SHOWN_HEADER: &[&str] = &["alg", "kid", "typ"];

const MAX_CLAIMS: usize = 100;
const MAX_NAME: usize = 100;
const MAX_ITEMS: usize = 50;
const MAX_DEPTH: usize = 4;

/// Values the AI tool can already see, which a hidden value may equal.
pub struct Known(Vec<(&'static str, String)>);

impl Known {
    pub fn none() -> Self {
        Known(Vec::new())
    }

    pub fn of(config: &ClientConfig) -> Self {
        let candidates = [
            ("the configuration's client ID", &config.client_id),
            ("the configuration's resource URL", &config.resource_url),
            ("the configuration's MCP URL", &config.mcp_url),
            ("the configuration's issuer URL", &config.issuer_url),
        ];
        Known(candidates.into_iter().filter(|(_, value)| !value.is_empty()).map(|(label, value)| (label, value.clone())).collect())
    }

    fn same_as(&self, value: &Value) -> Option<&'static str> {
        let text = value.as_str()?;
        self.0.iter().find(|(_, known)| known == text).map(|(label, _)| *label)
    }
}

/// Placeholders of one answer.
#[derive(Default)]
pub struct Labels(HashMap<String, String>);

impl Labels {
    fn label(&mut self, value: &Value) -> String {
        let next = self.0.len() + 1;
        self.0.entry(value.to_string()).or_insert_with(|| format!("value-{next}")).clone()
    }
}

/// The JWS header and claims of a token, when it is a JWT.
pub enum Decoded {
    Jwt { header: Map<String, Value>, claims: Map<String, Value> },
    /// A JWE: its claims are encrypted.
    Encrypted,
    /// Not a JWT, so only its issuer can say what it carries.
    Opaque,
}

pub fn decode(token: &str) -> Decoded {
    let parts: Vec<&str> = token.split('.').collect();
    let object = |part: &str| -> Option<Map<String, Value>> {
        let bytes = URL_SAFE_NO_PAD.decode(part.trim_end_matches('=')).ok()?;
        match serde_json::from_slice(&bytes).ok()? {
            Value::Object(map) => Some(map),
            _ => None,
        }
    };
    match parts.as_slice() {
        [header, claims, _signature] => match (object(header), object(claims)) {
            (Some(header), Some(claims)) => Decoded::Jwt { header, claims },
            _ => Decoded::Opaque,
        },
        [header, _, _, _, _] if object(header).is_some() => Decoded::Encrypted,
        _ => Decoded::Opaque,
    }
}

/// Shown claims keep their value, redacted; the others become placeholders.
pub fn view(object: &Map<String, Value>, shown: &[&str], known: &Known, viewer: &Viewer, labels: &mut Labels) -> Value {
    let mut out = Map::new();
    for (name, value) in object.iter().take(MAX_CLAIMS) {
        let shown_name = cut(viewer.text(name), MAX_NAME);
        let shown_value = if shown.contains(&name.as_str()) { redacted(value, viewer, 0) } else { hidden(value, known, labels) };
        out.insert(shown_name, shown_value);
    }
    if object.len() > MAX_CLAIMS {
        out.insert("[omitted]".to_string(), (object.len() - MAX_CLAIMS).into());
    }
    Value::Object(out)
}

fn redacted(value: &Value, viewer: &Viewer, depth: usize) -> Value {
    match value {
        Value::String(text) => Value::String(viewer.text(text)),
        Value::Array(items) if depth < MAX_DEPTH => {
            Value::Array(items.iter().take(MAX_ITEMS).map(|item| redacted(item, viewer, depth + 1)).collect())
        }
        Value::Object(map) if depth < MAX_DEPTH => {
            let entries = map.iter().take(MAX_ITEMS).map(|(name, item)| (cut(viewer.text(name), MAX_NAME), redacted(item, viewer, depth + 1)));
            Value::Object(entries.collect())
        }
        Value::Array(_) | Value::Object(_) => Value::String("[too deeply nested]".to_string()),
        other => other.clone(),
    }
}

fn hidden(value: &Value, known: &Known, labels: &mut Labels) -> Value {
    let (kind, size) = match value {
        Value::String(text) => ("string", Some(("length", text.chars().count()))),
        Value::Array(items) => ("array", Some(("items", items.len()))),
        Value::Object(map) => ("object", Some(("members", map.len()))),
        Value::Number(_) => ("number", None),
        Value::Bool(_) => ("boolean", None),
        Value::Null => ("null", None),
    };
    let mut out = json!({ "placeholder": labels.label(value), "type": kind });
    if let Some((name, count)) = size {
        out[name] = count.into();
    }
    if let Some(label) = known.same_as(value) {
        out["sameAs"] = label.into();
    }
    out
}

/// Applies the claim rule to a stored introspection answer. An error response is left as it is;
/// a successful answer that cannot be read as a JSON object is hidden whole, since it may hold
/// claims in a form the rule cannot see.
pub fn filter_introspection(outcome: &mut StoredOutcome, known: &Known, viewer: &Viewer) {
    let StoredOutcome::Response { status_code, body, .. } = outcome else {
        return;
    };
    let parsed = serde_json::from_str::<Value>(&body.text).ok();
    let text = match parsed {
        Some(Value::Object(answer)) if answer.contains_key("active") => {
            let filtered = view(&answer, SHOWN_CLAIMS, known, viewer, &mut Labels::default());
            serde_json::to_string_pretty(&filtered).unwrap_or_default()
        }
        Some(Value::Object(answer)) if answer.contains_key("error") => return,
        _ if !(200..300).contains(status_code) => return,
        _ => "[not shown: the answer is not a JSON object, so claims in it cannot be told apart]".to_string(),
    };
    *body = StoredText { text, truncated: false };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jwt(header: &Value, claims: &Value) -> String {
        let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        format!("{}.{}.c2lnbmF0dXJl", part(header), part(claims))
    }

    fn known() -> Known {
        Known(vec![("the configuration's client ID", "the-client".to_string())])
    }

    #[test]
    fn decodes_jws_and_tells_jwe_and_opaque_tokens_apart() {
        let token = jwt(&json!({ "alg": "RS256" }), &json!({ "sub": "x" }));
        assert!(matches!(decode(&token), Decoded::Jwt { claims, .. } if claims["sub"] == "x"));
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RSA-OAEP","enc":"A256GCM"}"#);
        assert!(matches!(decode(&format!("{header}.a.b.c.d")), Decoded::Encrypted));
        for opaque in ["2YotnFZFEjr1zCsicMWpAA", "a.b.c", "", "e30.W10.x"] {
            assert!(matches!(decode(opaque), Decoded::Opaque), "{opaque}");
        }
    }

    #[test]
    fn shows_allowlisted_claims_and_hides_the_rest_with_comparable_placeholders() {
        let claims = json!({
            "iss": "https://idp.test", "aud": ["https://api.test", "the-client"], "exp": 10, "scope": "read",
            "sub": "alice@example.com", "email": "alice@example.com", "client_id": "the-client", "azp": "the-client",
            "name": "Alice Example", "groups": ["admins", "staff"], "custom": { "ssn": "123" }, "verified": true, "age": 33,
            "creator": "the-client",
        });
        let viewer = Viewer::new(&[]);
        let out = view(claims.as_object().unwrap(), SHOWN_CLAIMS, &known(), &viewer, &mut Labels::default());
        for name in ["iss", "aud", "exp", "scope", "client_id", "azp"] {
            assert_eq!(out[name], claims[name], "{name}");
        }
        assert_eq!(out["sub"], json!({ "placeholder": out["sub"]["placeholder"], "type": "string", "length": 17 }));
        assert_eq!(out["sub"]["placeholder"], out["email"]["placeholder"], "equal values share a label");
        assert_ne!(out["sub"]["placeholder"], out["name"]["placeholder"]);
        assert_eq!(out["groups"], json!({ "placeholder": out["groups"]["placeholder"], "type": "array", "items": 2 }));
        assert_eq!((&out["custom"]["type"], &out["custom"]["members"]), (&json!("object"), &json!(1)));
        assert_eq!((&out["verified"]["type"], &out["age"]["type"]), (&json!("boolean"), &json!("number")));
        assert_eq!(out["creator"]["sameAs"], "the configuration's client ID");
        let text = out.to_string();
        for value in ["alice", "Alice", "admins", "123", "33"] {
            assert!(!text.contains(value), "{value} in {text}");
        }
    }

    #[test]
    fn labels_restart_in_every_answer() {
        let viewer = Viewer::new(&[]);
        let first = view(json!({ "a": "x", "sub": "bob" }).as_object().unwrap(), &[], &Known::none(), &viewer, &mut Labels::default());
        let second = view(json!({ "sub": "bob" }).as_object().unwrap(), &[], &Known::none(), &viewer, &mut Labels::default());
        assert_eq!((&first["sub"]["placeholder"], &second["sub"]["placeholder"]), (&json!("value-2"), &json!("value-1")));
    }

    #[test]
    fn shown_values_still_pass_through_the_redactor() {
        let viewer = Viewer::new(&["PLANTEDsecretvalue".to_string()]);
        let claims = json!({ "jti": "PLANTEDsecretvalue", "aud": ["x", "PLANTEDsecretvalue"] });
        let out = view(claims.as_object().unwrap(), SHOWN_CLAIMS, &Known::none(), &viewer, &mut Labels::default());
        assert!(!out.to_string().contains("PLANTEDsecretvalue"), "{out}");
    }

    #[test]
    fn introspection_answers_are_filtered_and_errors_kept() {
        let viewer = Viewer::new(&[]);
        let response = |status, body: &str| StoredOutcome::Response {
            status_code: status,
            headers: Vec::new(),
            body: StoredText { text: body.to_string(), truncated: false },
        };
        let body = |outcome: &StoredOutcome| match outcome {
            StoredOutcome::Response { body, .. } => body.text.clone(),
            _ => unreachable!(),
        };

        let mut active = response(200, r#"{"active":true,"username":"alice","client_id":"the-client","sub":"the-client"}"#);
        filter_introspection(&mut active, &known(), &viewer);
        let shown: Value = serde_json::from_str(&body(&active)).unwrap();
        assert_eq!((&shown["active"], &shown["client_id"]), (&json!(true), &json!("the-client")));
        assert_eq!(shown["sub"]["sameAs"], "the configuration's client ID");
        assert!(!body(&active).contains("alice"));

        let error = r#"{"error":"invalid_client","error_description":"Invalid client_secret"}"#;
        let mut refused = response(401, error);
        filter_introspection(&mut refused, &known(), &viewer);
        assert_eq!(body(&refused), error);

        let mut unreadable = response(200, r#"{"active":true,"username":"ali"#);
        filter_introspection(&mut unreadable, &known(), &viewer);
        assert!(body(&unreadable).starts_with("[not shown"));
    }
}
