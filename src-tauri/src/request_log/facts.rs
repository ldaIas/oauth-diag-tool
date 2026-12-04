// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! What an exchange says about who takes part in it, and the secrets it carries.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use reqwest::Url;

use super::body;
use super::store::Entry;
use crate::redact;

/// Per direction of one exchange.
const MAX_SECRETS: usize = 64;
const MIN_SECRET: usize = 5;
const MAX_IDENTITY_BYTES: usize = 1024;
/// Codes and tokens of one exchange.
const MAX_PRESENTED: usize = 4;

#[derive(Default)]
pub struct Facts {
    pub client_id: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    /// Codes and tokens the request presents.
    pub presented: Vec<String>,
    /// Codes and tokens the response hands out.
    pub issued: Vec<String>,
    /// The ID a registration response hands out.
    pub registered_client_id: Option<String>,
    pub request_secrets: Vec<String>,
    pub response_secrets: Vec<String>,
    /// The ones one of the app's servers made itself. Others can repeat what a caller sent.
    pub made_secrets: Vec<String>,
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

fn in_body(body: &body::Body, headers: &[(String, String)]) -> Vec<String> {
    body::secrets(body, headers).into_iter().filter(|value| !is_error_word("code", value)).collect()
}

/// Some tunnels set a cookie to their own host name, which the URL shows anyway.
fn is_host_of(url: &str, value: &str) -> bool {
    let Ok(url) = Url::parse(url) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let with_port = url.port().map(|port| format!("{host}:{port}"));
    value.eq_ignore_ascii_case(host) || with_port.is_some_and(|authority| value.eq_ignore_ascii_case(&authority))
}

fn in_headers(headers: &[(String, String)], url: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (name, value) in headers.iter().filter(|(name, _)| redact::is_secret_name(name)) {
        match name.to_ascii_lowercase().as_str() {
            "authorization" | "proxy-authorization" => {
                let credential = value.split_once(' ').map_or(value.as_str(), |(_, rest)| rest.trim());
                found.push(credential.to_string());
                found.extend(basic(value).map(|(_, secret)| secret));
            }
            "cookie" => found.extend(value.split(';').filter_map(cookie_value).filter(|value| !is_host_of(url, value))),
            // What follows the first pair are attributes such as the path.
            "set-cookie" => found.extend(value.split(';').next().and_then(cookie_value).filter(|value| !is_host_of(url, value))),
            _ => found.push(value.clone()),
        }
    }
    found
}

fn cookie_value(pair: &str) -> Option<String> {
    pair.split_once('=').map(|(_, value)| value.trim().to_string())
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

pub fn of(entry: &Entry) -> Facts {
    let mut facts = Facts::default();
    let mut pairs = query_pairs(&entry.url);
    if is_form(&entry.request_headers) {
        pairs.extend(form_urlencoded::parse(entry.request_body.text(&entry.request_headers).as_bytes()).into_owned());
    }
    let authorization = header(&entry.request_headers, "authorization");
    facts.client_id = pick(&pairs, "client_id").or_else(|| authorization.and_then(basic).map(|(id, _)| id));
    facts.state = pick(&pairs, "state");
    facts.code_challenge = pick(&pairs, "code_challenge");
    for identity in [&mut facts.client_id, &mut facts.state, &mut facts.code_challenge] {
        // Too long to be kept as an identity.
        if identity.as_ref().is_some_and(|value| value.len() > MAX_IDENTITY_BYTES) {
            *identity = None;
        }
    }
    facts.presented = ["code", "refresh_token", "token"].iter().filter_map(|name| pick(&pairs, name)).collect();
    facts.presented.extend(authorization.and_then(bearer));

    let mut request_secrets: Vec<String> = in_pairs(&pairs).collect();
    request_secrets.extend(userinfo(&entry.url));
    request_secrets.extend(in_headers(&entry.request_headers, &entry.url));
    request_secrets.extend(in_body(&entry.request_body, &entry.request_headers));

    let mut response_secrets = in_headers(&entry.response_headers, &entry.url);
    response_secrets.extend(in_body(&entry.response_body, &entry.response_headers));
    if let Some(location) = header(&entry.response_headers, "location") {
        let pairs = query_pairs(location);
        facts.issued.extend(pick(&pairs, "code"));
        response_secrets.extend(in_pairs(&pairs));
        response_secrets.extend(userinfo(location));
    }
    if let Ok(serde_json::Value::Object(body)) = serde_json::from_str(&entry.response_body.text(&entry.response_headers)) {
        let text = |name: &str| body.get(name).and_then(|value| value.as_str()).map(str::to_string);
        facts.issued.extend(["access_token", "refresh_token", "id_token"].iter().filter_map(|name| text(name)));
        facts.registered_client_id = text("client_id").filter(|id| entry.status == Some(201) && id.len() <= MAX_IDENTITY_BYTES);
    }
    facts.presented.truncate(MAX_PRESENTED);
    if matches!(super::store::path_of(&entry.url).as_str(), "/token" | "/register") {
        facts.made_secrets = bounded(in_body(&entry.response_body, &entry.response_headers));
    }
    facts.request_secrets = bounded(request_secrets);
    facts.response_secrets = bounded(response_secrets);
    facts
}
