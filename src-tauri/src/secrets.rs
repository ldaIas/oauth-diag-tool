// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! Which of the app's own values are secret, so that they can be hidden wherever they turn up.
//! Parameter names and URL query names come from the user, so only names known to be harmless
//! keep their value.

use reqwest::Url;
use rusqlite::Connection;
use serde_json::Value;
use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

/// Bounds the cost of hiding values that are not in use any more.
const MAX_REMEMBERED: usize = 500;

/// Request parameters whose value may be shown.
const PLAIN_PARAMS: &[&str] = &[
    "acr_values", "access_type", "api-version", "approval_prompt", "audience", "client_id", "code_challenge_method",
    "connection", "display", "domain_hint", "grant_type", "hd", "identity_provider", "idp", "include_granted_scopes",
    "iss", "issuer", "kc_idp_hint", "max_age", "organization", "prompt", "realm", "redirect_uri", "resource",
    "response_mode", "response_type", "scope", "tenant", "ui_locales", "version",
];

pub fn is_plain_param(name: &str) -> bool {
    PLAIN_PARAMS.iter().any(|plain| plain.eq_ignore_ascii_case(name))
}

/// The credentials, query values and fragment of a URL, as written and decoded.
pub fn in_url(raw: &str) -> Vec<String> {
    let Ok(url) = Url::parse(raw.trim()) else {
        return Vec::new();
    };
    let mut found = vec![url.username().to_string()];
    found.extend(url.password().map(str::to_string));
    found.extend(url.fragment().map(str::to_string));
    for pair in url.query().unwrap_or_default().split('&') {
        let (name, value) = pair.split_once('=').unwrap_or(("", pair));
        if !is_plain_param(name) {
            found.push(value.to_string());
        }
    }
    found.extend(url.query_pairs().filter(|(name, _)| !is_plain_param(name)).map(|(_, value)| value.into_owned()));
    found.retain(|value| !value.is_empty());
    found
}

pub fn in_param(name: &str, value: &str) -> Vec<String> {
    if is_plain_param(name) { in_url(value) } else { vec![value.to_string()] }
}

fn in_extra_params(json: &str) -> Vec<String> {
    if json.trim().is_empty() {
        return Vec::new();
    }
    match serde_json::from_str::<Value>(json) {
        Ok(Value::Object(map)) => map
            .iter()
            .flat_map(|(name, value)| match value {
                Value::String(text) => in_param(name, text),
                other => in_param(name, &other.to_string()),
            })
            .collect(),
        _ => vec![json.to_string()],
    }
}

/// Every secret in the database.
pub fn stored(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut found = Vec::new();
    let mut read = |sql: &str, secrets_of: &dyn Fn(&str) -> Vec<String>| -> rusqlite::Result<()> {
        let mut statement = conn.prepare(sql)?;
        let columns = statement.column_count();
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            for column in 0..columns {
                found.extend(secrets_of(&row.get::<_, String>(column)?));
            }
        }
        Ok(())
    };
    let whole = |value: &str| vec![value.to_string()];
    read("SELECT client_secret, refresh_token, assertion_key FROM oauth_client_configs", &whole)?;
    read("SELECT client_secret FROM auth_server_clients", &whole)?;
    read("SELECT password, user_data FROM server_users", &whole)?;
    read("SELECT extra_params FROM oauth_client_configs", &in_extra_params)?;
    read("SELECT issuer_url, authorization_url, token_url, resource_url, mcp_url, client_id FROM oauth_client_configs", &in_url)?;
    read("SELECT auth_server_url, token_url, redirect_url_override, public_url FROM server_configs", &in_url)?;
    read("SELECT jwks_uri FROM auth_server_clients", &in_url)?;
    read("SELECT redirect_uris FROM auth_server_clients", &|json| {
        serde_json::from_str::<Vec<String>>(json).unwrap_or_default().iter().flat_map(|uri| in_url(uri)).collect()
    })?;
    found.retain(|value| !value.is_empty());
    Ok(found)
}

#[derive(Default)]
struct Remembered {
    order: VecDeque<String>,
    known: HashSet<String>,
}

/// Secrets seen since the app started. A stored result can hold one that has since been edited
/// or deleted, and then the database alone would not say what to hide. Without `Debug` or
/// `Serialize` so the values cannot be printed by accident.
#[derive(Default)]
pub struct SecretMemory(Mutex<Remembered>);

impl SecretMemory {
    /// `current` together with what was remembered before.
    pub fn add(&self, current: Vec<String>) -> Vec<String> {
        let Ok(mut memory) = self.0.lock() else {
            return current;
        };
        for secret in &current {
            if memory.known.insert(secret.clone()) {
                memory.order.push_back(secret.clone());
            }
        }
        let mut all: HashSet<String> = memory.known.clone();
        while memory.order.len() > MAX_REMEMBERED {
            if let Some(oldest) = memory.order.pop_front() {
                memory.known.remove(&oldest);
            }
        }
        all.extend(current);
        all.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_secrets_are_credentials_unknown_query_values_and_the_fragment() {
        let found = in_url("https://user1:pass1@h.test/p?key=a%20b&prompt=login&bare#frag");
        for expected in ["user1", "pass1", "a%20b", "a b", "bare", "frag"] {
            assert!(found.iter().any(|f| f == expected), "{expected}: {found:?}");
        }
        assert!(!found.iter().any(|f| f == "login"));
        assert!(in_url("not a url").is_empty());
    }

    #[test]
    fn extra_params_are_secret_unless_their_name_is_harmless() {
        let found = in_extra_params(r#"{"prompt":"consent","x_pin":"1234abcd","resource":"https://h.test/?sig=s1"}"#);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found.contains(&"1234abcd".to_string()) && found.contains(&"s1".to_string()));
        assert_eq!(in_extra_params("broken{"), ["broken{"]);
        assert!(in_extra_params("").is_empty());
    }

    #[test]
    fn memory_keeps_old_secrets_within_a_bound() {
        let memory = SecretMemory::default();
        memory.add(vec!["old".into()]);
        assert!(memory.add(vec!["new".into()]).contains(&"old".to_string()));
        let many: Vec<String> = (0..MAX_REMEMBERED + 50).map(|i| format!("s{i}")).collect();
        assert!(memory.add(many.clone()).len() >= many.len(), "current secrets are never dropped");
        assert_eq!(memory.add(Vec::new()).len(), MAX_REMEMBERED);
    }

    #[test]
    fn a_server_clients_jwks_url_can_carry_secrets() {
        let conn = crate::db::open_test_connection();
        conn.execute_batch(
            "INSERT INTO server_configs (config_name, auth_server_url, token_url) VALUES ('s', 'http://localhost:1', 'http://localhost:1/token');
             INSERT INTO auth_server_clients (client_id, client_secret, auth_server_id, jwks_uri)
             VALUES ('c', '', 1, 'https://keys.example/jwks?access=KEY-IN-URL');",
        )
        .unwrap();
        assert!(stored(&conn).unwrap().contains(&"KEY-IN-URL".to_string()));
    }
}
