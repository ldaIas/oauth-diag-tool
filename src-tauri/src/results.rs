// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The most recent results of OAuth operations, in memory only.
//!
//! Only redacted text is stored. The secrets of one operation (its access token, the code and
//! verifier of a login) are known while it runs and gone afterwards, so this is the one point
//! where all of them can be hidden, and a reader has no raw copy to leak. Redaction runs before
//! truncation because half a secret at the cut would not be recognized.

use crate::auth_client::AuthResponse;
use crate::client_registration::CheckResult;
use crate::discovery::{DiscoveryFailure, DiscoveryStep, ServerMetadataResponse};
use crate::mcp_probe::ProbeReport;
use crate::redact::Redactor;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// Results kept per client config, and for all operations without a config together.
pub const MAX_RESULTS: usize = 20;
pub const MAX_BODY_BYTES: usize = 32 * 1024;
/// Headers, errors and other short texts.
pub const MAX_TEXT_BYTES: usize = 4 * 1024;
const MAX_ITEMS: usize = 100;
/// Bounds the time spent redacting one body.
const MAX_REDACTION_INPUT: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Authorize,
    Refresh,
    Resource,
    McpProbe,
    VerifyDocument,
    VerifyToken,
    Introspect,
    Discovery,
    Registration,
}

/// Redacted text, cut to a size limit.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredText {
    pub text: String,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredProbeStep {
    pub method: StoredText,
    pub request: StoredText,
    pub status: u16,
    pub headers: Vec<(String, StoredText)>,
    pub body: StoredText,
    pub ok: bool,
    pub problem: StoredText,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredCheck {
    pub passed: bool,
    pub message: StoredText,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredTraceStep {
    pub url: StoredText,
    pub status: u16,
    pub outcome: StoredText,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", rename_all_fields = "camelCase")]
pub enum StoredOutcome {
    /// Any HTTP answer, including error statuses.
    Response { status_code: u16, headers: Vec<(String, StoredText)>, body: StoredText },
    Probe { steps: Vec<StoredProbeStep>, success: bool, hint: StoredText },
    Checks { checks: Vec<StoredCheck> },
    Discovery { issuer_url: StoredText, body: StoredText, resource_metadata: StoredText, trace: Vec<StoredTraceStep> },
    /// The operation produced no answer.
    Failed { error: StoredText, trace: Vec<StoredTraceStep> },
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredResult {
    /// Unique across all configs and increasing in order of completion.
    pub id: u64,
    pub kind: OperationKind,
    /// RFC 3339, when the operation finished.
    pub timestamp: String,
    /// None for operations that are not tied to a saved config.
    pub config_id: Option<i64>,
    /// The URL an operation without a config was aimed at, redacted.
    pub target: StoredText,
    pub outcome: StoredOutcome,
}

/// Cuts at a character boundary at or below `limit`.
fn truncate(text: String, limit: usize) -> StoredText {
    if text.len() <= limit {
        return StoredText { text, truncated: false };
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    StoredText { text: text[..end].to_string(), truncated: true }
}

fn stored(raw: &str, limit: usize, redact: impl Fn(&str) -> String) -> StoredText {
    if raw.len() <= MAX_REDACTION_INPUT {
        return truncate(redact(raw), limit);
    }
    let cut = truncate(raw.to_string(), MAX_REDACTION_INPUT).text;
    let redacted = redact(&cut);
    // The input cut may split a secret, which then sits at the end of the redacted text. That
    // end must fall well outside what is stored.
    if redacted.len() < limit * 2 {
        return StoredText { text: format!("[omitted: {} bytes]", raw.len()), truncated: true };
    }
    StoredText { truncated: true, ..truncate(redacted, limit) }
}

/// Turns operation outcomes into their stored form.
pub struct Recorder<'a>(pub &'a Redactor);

impl Recorder<'_> {
    pub fn text(&self, raw: &str) -> StoredText {
        stored(raw, MAX_TEXT_BYTES, |s| self.0.text(s))
    }

    fn body(&self, raw: &str) -> StoredText {
        stored(raw, MAX_BODY_BYTES, |s| self.0.body(s))
    }

    fn headers(&self, headers: &[(String, String)]) -> Vec<(String, StoredText)> {
        let kept = &headers[..headers.len().min(MAX_ITEMS)];
        self.0.headers(kept).into_iter().map(|(name, value)| (name, truncate(value, MAX_TEXT_BYTES))).collect()
    }

    fn trace(&self, steps: &[DiscoveryStep]) -> Vec<StoredTraceStep> {
        steps
            .iter()
            .take(MAX_ITEMS)
            .map(|s| StoredTraceStep { url: self.text(&s.url), status: s.status, outcome: self.text(&s.outcome) })
            .collect()
    }

    pub fn failed(&self, error: &str) -> StoredOutcome {
        StoredOutcome::Failed { error: self.text(error), trace: Vec::new() }
    }

    pub fn response(&self, response: &AuthResponse) -> StoredOutcome {
        StoredOutcome::Response {
            status_code: response.status_code,
            headers: self.headers(&response.headers),
            body: self.body(&response.body),
        }
    }

    pub fn probe(&self, report: &ProbeReport) -> StoredOutcome {
        let steps = report.steps.iter().take(MAX_ITEMS).map(|step| StoredProbeStep {
            method: self.text(&step.method),
            request: self.text(&step.request),
            status: step.status,
            headers: self.headers(&step.headers),
            body: self.body(&step.body),
            ok: step.ok,
            problem: self.text(&step.problem),
        });
        StoredOutcome::Probe { steps: steps.collect(), success: report.success, hint: self.text(&report.hint) }
    }

    pub fn checks(&self, checks: &[CheckResult]) -> StoredOutcome {
        let checks = checks
            .iter()
            .take(MAX_ITEMS)
            .map(|check| StoredCheck { passed: check.passed, message: self.text(&check.message) });
        StoredOutcome::Checks { checks: checks.collect() }
    }

    pub fn discovery(&self, result: &Result<ServerMetadataResponse, DiscoveryFailure>) -> StoredOutcome {
        match result {
            Ok(found) => StoredOutcome::Discovery {
                issuer_url: self.text(&found.issuer_url),
                body: self.body(&found.body),
                resource_metadata: self.body(&found.resource_metadata),
                trace: self.trace(&found.trace),
            },
            Err(failure) => StoredOutcome::Failed { error: self.text(&failure.error), trace: self.trace(&failure.trace) },
        }
    }
}

#[derive(Default)]
struct Entries {
    last_id: u64,
    by_config: HashMap<i64, VecDeque<StoredResult>>,
    without_config: VecDeque<StoredResult>,
}

#[derive(Default)]
pub struct ResultStore(Mutex<Entries>);

impl ResultStore {
    /// Callers adding a result for a config must hold the database lock and have checked that
    /// the config exists; deletion holds the same lock, so entries cannot outlive their config.
    /// Returns the result's id.
    pub fn add(&self, config_id: Option<i64>, kind: OperationKind, target: StoredText, outcome: StoredOutcome) -> u64 {
        let mut entries = self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.last_id += 1;
        let result = StoredResult {
            id: entries.last_id,
            kind,
            timestamp: chrono::Utc::now().to_rfc3339(),
            config_id,
            target,
            outcome,
        };
        let list = match config_id {
            Some(id) => entries.by_config.entry(id).or_default(),
            None => &mut entries.without_config,
        };
        list.push_front(result);
        list.truncate(MAX_RESULTS);
        entries.last_id
    }

    pub fn get(&self, id: u64) -> Option<StoredResult> {
        let entries = self.0.lock().ok()?;
        let mut all = entries.by_config.values().flatten().chain(&entries.without_config);
        all.find(|result| result.id == id).cloned()
    }

    pub fn remove_config(&self, config_id: i64) {
        if let Ok(mut entries) = self.0.lock() {
            entries.by_config.remove(&config_id);
        }
    }

    /// Replaces every result, for hiding a secret that is about to be forgotten.
    pub fn rewrite(&self, rewrite: impl Fn(&StoredResult) -> StoredResult) {
        if let Ok(mut entries) = self.0.lock() {
            let entries = &mut *entries;
            for result in entries.by_config.values_mut().flatten().chain(&mut entries.without_config) {
                *result = rewrite(result);
            }
        }
    }

    /// Newest first.
    pub fn for_config(&self, config_id: i64) -> Vec<StoredResult> {
        let entries = self.0.lock().ok();
        entries.and_then(|e| e.by_config.get(&config_id).map(|list| list.iter().cloned().collect())).unwrap_or_default()
    }

    /// Discovery and registration results, newest first.
    pub fn without_config(&self) -> Vec<StoredResult> {
        self.0.lock().map(|entries| entries.without_config.iter().cloned().collect()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(text: &str) -> StoredOutcome {
        StoredOutcome::Failed { error: truncate(text.to_string(), MAX_TEXT_BYTES), trace: Vec::new() }
    }

    fn add(store: &ResultStore, config_id: Option<i64>, text: &str) {
        store.add(config_id, OperationKind::Authorize, StoredText::default(), failed(text));
    }

    fn redactor(secrets: &[&str]) -> Redactor {
        Redactor::new(secrets)
    }

    #[test]
    fn keeps_the_newest_results_of_each_config_newest_first() {
        let store = ResultStore::default();
        for i in 0..MAX_RESULTS + 5 {
            add(&store, Some(1), &format!("r{i}"));
            add(&store, None, &format!("n{i}"));
        }
        add(&store, Some(2), "other");

        for list in [store.for_config(1), store.without_config()] {
            assert_eq!(list.len(), MAX_RESULTS);
            assert!(list.windows(2).all(|w| w[0].id > w[1].id));
        }
        assert_eq!(store.for_config(1)[0].outcome, failed(&format!("r{}", MAX_RESULTS + 4)));
        assert_eq!(store.for_config(1).last().unwrap().outcome, failed("r5"));
        assert_eq!(store.for_config(2).len(), 1);
        assert!(chrono::DateTime::parse_from_rfc3339(&store.for_config(2)[0].timestamp).is_ok());

        let newest = store.for_config(1)[0].id;
        assert_eq!(store.get(newest).unwrap().config_id, Some(1));
        assert_eq!(store.get(store.without_config()[3].id).unwrap().config_id, None);
        assert!(store.get(1).is_none(), "results that were pushed out are gone");
        store.remove_config(1);
        assert!(store.get(newest).is_none());
        assert!(store.for_config(1).is_empty());
        assert_eq!(store.for_config(2).len(), 1);
        assert_eq!(store.without_config().len(), MAX_RESULTS);
    }

    #[test]
    fn truncation_respects_character_boundaries() {
        assert_eq!(truncate("abc".into(), 3), StoredText { text: "abc".into(), truncated: false });
        assert_eq!(truncate("aéé".into(), 4), StoredText { text: "aé".into(), truncated: true });
        assert_eq!(truncate("😀".into(), 3), StoredText { text: String::new(), truncated: true });
    }

    #[test]
    fn a_secret_across_the_cut_leaves_no_part_behind() {
        let r = redactor(&["plantedliteral0123456789"]);
        let recorder = Recorder(&r);
        for secret in ["plantedliteral0123456789", "access_token=plantedtoken0123456789"] {
            for back in 1..secret.len() {
                let body = format!("{} {} {}", "x".repeat(MAX_BODY_BYTES - back - 1), secret, "y".repeat(100));
                let stored = recorder.body(&body);
                assert!(stored.truncated);
                assert!(stored.text.len() <= MAX_BODY_BYTES);
                assert!(!stored.text.contains("pla"), "back {back}");
            }
        }
    }

    #[test]
    fn oversized_input_is_cut_or_omitted_without_leaving_a_partial_secret() {
        let r = redactor(&["plantedliteral0123456789"]);
        let recorder = Recorder(&r);
        let long = format!("{}{}", "word ".repeat(MAX_REDACTION_INPUT / 5), "plantedliteral0123456789".repeat(10));
        let stored = recorder.body(&long);
        assert!(stored.truncated && stored.text.len() <= MAX_BODY_BYTES && !stored.text.contains("planted"));

        // One huge secret shrinks the redacted text to almost nothing.
        let shrinking = format!("access_token={} plantedliteral01", "x".repeat(MAX_REDACTION_INPUT - 25));
        let shrinking = format!("{shrinking}{}", "z".repeat(50));
        let stored = recorder.body(&shrinking);
        assert!(stored.truncated && stored.text.starts_with("[omitted"), "{}", stored.text);
    }

    #[test]
    fn every_outcome_is_redacted() {
        let r = redactor(&["plantedknown"]);
        let recorder = Recorder(&r);
        let headers = vec![("set-cookie".to_string(), "sid=plantedA".to_string()), ("x".to_string(), "plantedknown".to_string())];
        let body = r#"{"access_token":"plantedB","scope":"kept"}"#.to_string();
        let step = DiscoveryStep { url: "https://u:plantedC@h.test/".into(), status: 200, outcome: "code=plantedD".into() };
        let outcomes = [
            recorder.response(&AuthResponse { status_code: 200, headers: headers.clone(), body: body.clone() }),
            recorder.probe(&ProbeReport {
                steps: vec![crate::mcp_probe::ProbeStep {
                    method: "initialize".into(),
                    request: "POST https://h.test/?token=plantedE\nMcp-Session-Id: plantedF".into(),
                    status: 200,
                    headers,
                    body: body.clone(),
                    ok: false,
                    problem: "saw plantedknown".into(),
                }],
                success: false,
                hint: "token=plantedG".into(),
            }),
            recorder.checks(&[CheckResult { passed: false, message: "Could not fetch https://h.test/?token=plantedH".into() }]),
            recorder.discovery(&Ok(ServerMetadataResponse {
                body: body.clone(),
                resource_metadata: body,
                issuer_url: "https://u:plantedI@h.test".into(),
                authorization_endpoint: String::new(),
                token_endpoint: String::new(),
                registration_endpoint: String::new(),
                introspection_endpoint: String::new(),
                client_id_metadata_document_supported: false,
                token_endpoint_auth_methods_supported: String::new(),
                scopes_supported: String::new(),
                challenge_scope: String::new(),
                jwks_uri: String::new(),
                id_token_signing_alg_values_supported: String::new(),
                trace: vec![step.clone()],
            })),
            recorder.discovery(&Err(DiscoveryFailure { error: "password=plantedJ".into(), trace: vec![step] })),
            recorder.failed("bad code: plantedK"),
        ];
        for outcome in outcomes {
            let text = serde_json::to_string(&outcome).unwrap();
            assert!(!text.contains("planted"), "{text}");
            assert!(text.contains("REDACTED"), "{text}");
        }
    }
}
