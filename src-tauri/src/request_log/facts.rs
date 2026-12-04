// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! What an exchange says about who takes part in it, and the secrets it carries.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use reqwest::Url;

use super::store::{Body, Entry};
use crate::redact;

/// Per direction of one exchange.
const MAX_SECRETS: usize = 64;
const MIN_SECRET: usize = 5;

#[derive(Default)]
pub struct Facts {
    pub client_id: Option<String>,
    pub state: Option<String>,
    /// Codes and tokens the request presents.
    pub presented: Vec<String>,
    /// Codes and tokens the response hands out.
    pub issued: Vec<String>,
    /// The ID a registration response hands out.
    pub registered_client_id: Option<String>,
    pub request_secrets: Vec<String>,
    pub response_secrets: Vec<String>,
}

pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
}

fn is_form(headers: &[(String, String)]) -> bool {
    header(headers, "content-type").is_some_and(|value| value.to_ascii_lowercase().starts_with("application/x-www-form-urlencoded"))
}

fn query_pairs(url: &str) -> Vec<(String, String)> {
    // A Location can be relative.
    let parsed = Url::parse(url).or_else(|_| Url::parse("http://localhost").and_then(|base| base.join(url)));
    let Ok(parsed) = parsed else {
        return Vec::new();
    };
    let mut pairs: Vec<_> = parsed.query_pairs().into_owned().collect();
    if let Some(fragment) = parsed.fragment() {
        pairs.extend(form_urlencoded::parse(fragment.as_bytes()).into_owned());
    }
    pairs
}

fn userinfo(url: &str) -> Vec<String> {
    Url::parse(url)
        .map(|url| [Some(url.username().to_string()), url.password().map(str::to_string)].into_iter().flatten().collect())
        .unwrap_or_default()
}

/// Words like `invalid_grant` under the name `code` are error codes.
fn is_error_word(name: &str, value: &str) -> bool {
    name.eq_ignore_ascii_case("code") && value.contains('_') && value.chars().all(|c| c.is_ascii_lowercase() || c == '_')
}

fn in_pairs(pairs: &[(String, String)]) -> impl Iterator<Item = String> + '_ {
    pairs.iter().filter(|(name, value)| redact::is_secret_name(name) && !is_error_word(name, value)).map(|(_, value)| value.clone())
}

fn in_json(body: &Body) -> Vec<String> {
    redact::secrets_in_json(&body.text()).into_iter().filter(|value| !is_error_word("code", value)).collect()
}

fn in_headers(headers: &[(String, String)]) -> Vec<String> {
    let mut found = Vec::new();
    for (name, value) in headers.iter().filter(|(name, _)| redact::is_secret_name(name)) {
        match name.to_ascii_lowercase().as_str() {
            "authorization" | "proxy-authorization" => {
                let credential = value.split_once(' ').map_or(value.as_str(), |(_, rest)| rest.trim());
                found.push(credential.to_string());
                found.extend(basic(value).map(|(_, secret)| secret));
            }
            "cookie" | "set-cookie" => {
                found.extend(value.split(';').filter_map(|part| part.split_once('=')).map(|(_, cookie)| cookie.trim().to_string()));
            }
            _ => found.push(value.clone()),
        }
    }
    found
}

fn basic(authorization: &str) -> Option<(String, String)> {
    let (scheme, encoded) = authorization.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    decoded.split_once(':').map(|(id, secret)| (id.to_string(), secret.to_string()))
}

fn bearer(authorization: &str) -> Option<String> {
    let (scheme, token) = authorization.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim().to_string())
}

fn pick(pairs: &[(String, String)], name: &str) -> Option<String> {
    pairs.iter().find(|(key, value)| key == name && !value.is_empty()).map(|(_, value)| value.clone())
}

fn bounded(mut found: Vec<String>) -> Vec<String> {
    found.retain(|value| value.len() >= MIN_SECRET && value != redact::PLACEHOLDER);
    found.sort_unstable();
    found.dedup();
    found.truncate(MAX_SECRETS);
    found
}

/// The client ID and state in the query of an authorization request.
pub fn authorization_request(url: &str) -> Option<(String, String)> {
    let pairs = query_pairs(url);
    Some((pick(&pairs, "client_id")?, pick(&pairs, "state")?))
}

pub fn of(entry: &Entry) -> Facts {
    let mut facts = Facts::default();
    let mut pairs = query_pairs(&entry.url);
    if is_form(&entry.request_headers) {
        pairs.extend(form_urlencoded::parse(entry.request_body.bytes()).into_owned());
    }
    let authorization = header(&entry.request_headers, "authorization");
    facts.client_id = pick(&pairs, "client_id").or_else(|| authorization.and_then(basic).map(|(id, _)| id));
    facts.state = pick(&pairs, "state");
    facts.presented = ["code", "refresh_token"].iter().filter_map(|name| pick(&pairs, name)).collect();
    facts.presented.extend(authorization.and_then(bearer));

    let mut request_secrets: Vec<String> = in_pairs(&pairs).collect();
    request_secrets.extend(userinfo(&entry.url));
    request_secrets.extend(in_headers(&entry.request_headers));
    request_secrets.extend(in_json(&entry.request_body));

    let mut response_secrets = in_headers(&entry.response_headers);
    response_secrets.extend(in_json(&entry.response_body));
    if let Some(location) = header(&entry.response_headers, "location") {
        let pairs = query_pairs(location);
        facts.issued.extend(pick(&pairs, "code"));
        response_secrets.extend(in_pairs(&pairs));
        response_secrets.extend(userinfo(location));
    }
    if let Ok(serde_json::Value::Object(body)) = serde_json::from_slice(entry.response_body.bytes()) {
        let text = |name: &str| body.get(name).and_then(|value| value.as_str()).map(str::to_string);
        facts.issued.extend(["access_token", "refresh_token"].iter().filter_map(|name| text(name)));
        facts.registered_client_id = text("client_id").filter(|_| entry.status == Some(201));
    }
    facts.request_secrets = bounded(request_secrets);
    facts.response_secrets = bounded(response_secrets);
    facts
}
