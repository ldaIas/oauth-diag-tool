// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The newest access token of each client config, in memory only. Kept apart from the results
//! store, which never holds a raw token, and without `Debug` or `Serialize` so a token cannot
//! be printed by accident.

use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;

/// The `access_token` string of a JSON object body, whatever the HTTP status. The same rule as
/// `findAccessToken` in `ui/src/lib/accessToken.ts`.
pub fn find_access_token(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    value.as_object()?.get("access_token")?.as_str().map(str::to_string)
}

#[derive(Default)]
pub struct AccessTokens(Mutex<HashMap<i64, String>>);

impl AccessTokens {
    pub fn set(&self, config_id: i64, token: String) {
        if let Ok(mut tokens) = self.0.lock() {
            tokens.insert(config_id, token);
        }
    }

    pub fn get(&self, config_id: i64) -> Option<String> {
        self.0.lock().ok()?.get(&config_id).cloned()
    }

    pub fn all(&self) -> Vec<String> {
        self.0.lock().map(|tokens| tokens.values().cloned().collect()).unwrap_or_default()
    }

    pub fn remove(&self, config_id: i64) {
        if let Ok(mut tokens) = self.0.lock() {
            tokens.remove(&config_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_a_string_access_token_on_a_json_object() {
        assert_eq!(find_access_token(r#"{"access_token":"t","x":1}"#).as_deref(), Some("t"));
        assert_eq!(find_access_token(r#"{"access_token":""}"#).as_deref(), Some(""));
        assert_eq!(find_access_token(r#"{"access_token":"a\"é"}"#).as_deref(), Some("a\"é"));
        for body in [
            r#"{"access_token":5}"#,
            r#"{"access_token":null}"#,
            r#"{"nested":{"access_token":"t"}}"#,
            r#"[{"access_token":"t"}]"#,
            r#""access_token""#,
            "access_token=t",
            "",
        ] {
            assert_eq!(find_access_token(body), None, "{body}");
        }
    }

    #[test]
    fn tokens_are_kept_per_config_until_replaced_or_removed() {
        let tokens = AccessTokens::default();
        tokens.set(1, "one".to_string());
        tokens.set(2, "two".to_string());
        tokens.set(1, "newer".to_string());
        assert_eq!(tokens.get(1).as_deref(), Some("newer"));
        tokens.remove(1);
        assert_eq!(tokens.get(1), None);
        assert_eq!(tokens.get(2).as_deref(), Some("two"));
    }
}
