// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document):
//! recognizing URL client IDs, fetching their metadata document, validating it
//! against the authorization request, and caching fetched documents. Validation
//! is pure over the parsed JSON so every rejection reason is unit-testable.

use crate::net::{reach_of, Reach, Resolver};
use reqwest::Url;
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DOCUMENT_BYTES: usize = 5 * 1024;
const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(300);
const MAX_CACHE_TTL: Duration = Duration::from_secs(3600);

/// What a `client_id` string is, as far as metadata documents are concerned.
#[derive(Debug, PartialEq)]
pub enum ClientIdKind {
    MetadataDocument(Url),
    /// An http(s) URL that cannot be a metadata document URL; the reason names the rule it breaks.
    Ineligible(String),
    NotAUrl,
}

pub fn classify_client_id(client_id: &str, allow_http: bool) -> ClientIdKind {
    // Url::parse trims surrounding whitespace, which would let a padded ID alias the real one.
    if client_id.trim() != client_id {
        return ClientIdKind::NotAUrl;
    }
    let Ok(url) = Url::parse(client_id) else {
        return ClientIdKind::NotAUrl;
    };
    if url.scheme() != "https" && url.scheme() != "http" {
        return ClientIdKind::NotAUrl;
    }

    let ineligible = |reason: &str| ClientIdKind::Ineligible(reason.to_string());
    if url.scheme() == "http" && !(allow_http && is_loopback_host(&url)) {
        return ineligible(
            "client ID URLs must use https (http is accepted only for localhost, 127.0.0.1 and [::1] when the server's \"Allow http client ID URLs on localhost\" setting is on)",
        );
    }
    if url.fragment().is_some() {
        return ineligible("client ID URLs must not contain a fragment");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return ineligible("client ID URLs must not contain a username or password");
    }
    if url.path() == "/" || url.path().is_empty() {
        return ineligible("client ID URLs must have a path component");
    }
    if has_dot_segment(client_id) {
        return ineligible("client ID URLs must not contain \".\" or \"..\" path segments");
    }
    ClientIdKind::MetadataDocument(url)
}

fn is_loopback_host(url: &Url) -> bool {
    // Exact literals, not "any loopback address": these are the hosts the spec's local-testing allowance names.
    matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// Checked on the raw string because `Url::parse` resolves dot segments away.
fn has_dot_segment(raw: &str) -> bool {
    let after_scheme = raw.split_once("://").map_or(raw, |(_, rest)| rest);
    let path = after_scheme.split(['?', '#']).next().unwrap_or("");
    path.split('/').skip(1).any(|segment| segment == "." || segment == "..")
}

/// `host[:port]` of a client ID URL, shown to the user so they can see who is asking.
pub fn host_label(url: &Url) -> String {
    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{}:{}", host, port),
        (Some(host), None) => host.to_string(),
        (None, _) => String::new(),
    }
}

/// The validated parts of a metadata document that the server uses.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientMetadata {
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    pub logo_uri: Option<String>,
    pub client_uri: Option<String>,
    /// Checked by the server when it signs a token: an unavailable algorithm falls back to its default.
    pub id_token_signed_response_alg: Option<String>,
    /// `token_endpoint_auth_method` is `private_key_jwt`: the client authenticates with a
    /// client assertion checked against `jwks` or the JWKS at `jwks_uri`, exactly one of which is set.
    pub private_key_jwt: bool,
    pub jwks: Option<Value>,
    pub jwks_uri: Option<String>,
}

impl ClientMetadata {
    pub fn check_redirect_uri(&self, redirect_uri: &str) -> Result<(), String> {
        self.check_redirect_uri_as(redirect_uri, true)
    }

    /// With `reveal` off the error leaves out the document's own `redirect_uris`.
    pub fn check_redirect_uri_as(&self, redirect_uri: &str, reveal: bool) -> Result<(), String> {
        if redirect_uri.is_empty() {
            return Err("The authorization request has no redirect_uri".to_string());
        }
        if self.redirect_uris.iter().any(|registered| registered == redirect_uri) {
            Ok(())
        } else if reveal {
            Err(format!(
                "redirect_uri \"{}\" is not listed in the document's redirect_uris ({})",
                redirect_uri,
                self.redirect_uris
                    .iter()
                    .map(|uri| format!("\"{}\"", uri))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        } else {
            Err(format!("redirect_uri \"{}\" is not listed in the document's redirect_uris", redirect_uri))
        }
    }
}

/// Checks the document for `client_id_url` on its own, without a request to compare against.
pub fn parse_metadata(client_id_url: &str, doc: &Value) -> Result<ClientMetadata, String> {
    parse_metadata_as(client_id_url, doc, true)
}

/// With `reveal` off, errors name the rule a document breaks but never repeat what the
/// document says.
pub fn parse_metadata_as(client_id_url: &str, doc: &Value, reveal: bool) -> Result<ClientMetadata, String> {
    let object = doc
        .as_object()
        .ok_or_else(|| "The metadata document is not a JSON object".to_string())?;

    match object.get("client_id") {
        Some(Value::String(id)) if id == client_id_url => {}
        Some(Value::String(id)) if reveal => {
            return Err(format!("client_id in document is \"{}\", expected \"{}\"", id, client_id_url));
        }
        Some(Value::String(_)) => {
            return Err(format!("client_id in document does not equal the document URL \"{}\"", client_id_url));
        }
        Some(_) => return Err("client_id in document must be a string".to_string()),
        None => {
            return Err(format!(
                "The document has no client_id; it must equal the document URL \"{}\"",
                client_id_url
            ));
        }
    }

    let redirect_uris = parse_redirect_uris(object.get("redirect_uris"))?;

    let private_key_jwt = match object.get("token_endpoint_auth_method") {
        None | Some(Value::Null) => false,
        Some(Value::String(method)) if method == "none" => false,
        Some(Value::String(method)) if method == crate::client_assertion::PRIVATE_KEY_JWT => true,
        Some(Value::String(_)) if !reveal => {
            return Err("token_endpoint_auth_method must be absent, \"none\" or \"private_key_jwt\"".to_string());
        }
        Some(Value::String(method)) if method.starts_with("client_secret_") => {
            return Err(format!(
                "token_endpoint_auth_method \"{}\" is not allowed in a client metadata document because it would need a shared secret; use \"none\" or \"private_key_jwt\"",
                method
            ));
        }
        Some(Value::String(method)) => {
            return Err(format!("Unsupported token_endpoint_auth_method \"{}\"; use \"none\" or \"private_key_jwt\"", method));
        }
        Some(_) => return Err("token_endpoint_auth_method must be a string".to_string()),
    };
    let (jwks, jwks_uri) = parse_keys(object)?;
    if private_key_jwt && jwks.is_none() && jwks_uri.is_none() {
        return Err("token_endpoint_auth_method \"private_key_jwt\" needs the client's public keys: the document must have jwks or jwks_uri".to_string());
    }

    for forbidden in ["client_secret", "client_secret_expires_at"] {
        if object.contains_key(forbidden) {
            return Err(format!(
                "The document contains {}, but client metadata documents must not carry shared secrets",
                forbidden
            ));
        }
    }

    let text = |key: &str| object.get(key).and_then(Value::as_str).map(str::to_string);
    Ok(ClientMetadata {
        client_name: text("client_name"),
        redirect_uris,
        logo_uri: text("logo_uri"),
        client_uri: text("client_uri"),
        id_token_signed_response_alg: text("id_token_signed_response_alg"),
        private_key_jwt,
        jwks,
        jwks_uri,
    })
}

/// Where `jwks_uri` may point is checked when it is fetched, under the server's settings.
fn parse_keys(object: &serde_json::Map<String, Value>) -> Result<(Option<Value>, Option<String>), String> {
    let jwks = match object.get("jwks") {
        None | Some(Value::Null) => None,
        Some(jwks) => {
            crate::client_assertion::validate_jwks(jwks).map_err(|e| format!("jwks in the document: {}", e))?;
            Some(jwks.clone())
        }
    };
    let jwks_uri = match object.get("jwks_uri") {
        None | Some(Value::Null) => None,
        Some(Value::String(uri)) => Some(uri.clone()),
        Some(_) => return Err("jwks_uri must be a string".to_string()),
    };
    if jwks.is_some() && jwks_uri.is_some() {
        return Err("The document has both jwks and jwks_uri; it must have only one".to_string());
    }
    Ok((jwks, jwks_uri))
}

fn parse_redirect_uris(value: Option<&Value>) -> Result<Vec<String>, String> {
    let items = match value {
        None => return Err("The document has no redirect_uris".to_string()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err("redirect_uris must be an array of strings".to_string()),
    };
    if items.is_empty() {
        return Err("redirect_uris is empty; it must list at least one redirect URI".to_string());
    }
    items
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_string)
                .ok_or_else(|| "redirect_uris must be an array of strings".to_string())
        })
        .collect()
}

#[cfg(test)]
pub fn validate_metadata(
    client_id_url: &str,
    doc: &Value,
    redirect_uri: Option<&str>,
) -> Result<ClientMetadata, String> {
    validate_metadata_as(client_id_url, doc, redirect_uri, true)
}

/// Full validation of a document against an authorization request. `redirect_uri` is None
/// where no request is being checked, such as at the token endpoint. See [`parse_metadata_as`]
/// for `reveal`.
pub fn validate_metadata_as(
    client_id_url: &str,
    doc: &Value,
    redirect_uri: Option<&str>,
    reveal: bool,
) -> Result<ClientMetadata, String> {
    let metadata = parse_metadata_as(client_id_url, doc, reveal)?;
    if let Some(redirect_uri) = redirect_uri {
        metadata.check_redirect_uri_as(redirect_uri, reveal)?;
    }
    Ok(metadata)
}

/// How long a fetched document may be reused, from its `Cache-Control` header.
pub fn cache_ttl(cache_control: Option<&str>) -> Duration {
    let Some(header) = cache_control else {
        return DEFAULT_CACHE_TTL;
    };
    let mut ttl = DEFAULT_CACHE_TTL;
    for directive in header.split(',').map(|d| d.trim().to_ascii_lowercase()) {
        if directive == "no-store" || directive == "no-cache" {
            return Duration::ZERO;
        }
        if let Some(seconds) = directive.strip_prefix("max-age=") {
            if let Ok(seconds) = seconds.trim_matches('"').parse::<u64>() {
                ttl = Duration::from_secs(seconds).min(MAX_CACHE_TTL);
            }
        }
    }
    ttl
}

struct CachedDocument {
    doc: Value,
    expires_at: Instant,
}

/// Documents that passed `parse_metadata`, keyed by client ID URL.
#[derive(Clone, Default)]
pub struct DocumentCache(Arc<Mutex<HashMap<String, CachedDocument>>>);

impl DocumentCache {
    pub fn get(&self, url: &str) -> Option<Value> {
        let cache = self.0.lock().ok()?;
        cache
            .get(url)
            .filter(|entry| entry.expires_at > Instant::now())
            .map(|entry| entry.doc.clone())
    }

    pub fn put(&self, url: &str, doc: Value, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        if let Ok(mut cache) = self.0.lock() {
            crate::limits::make_room(&mut cache, crate::limits::MAX_CIMD_CACHE_ENTRIES, Instant::now(), |entry| entry.expires_at);
            let now = Instant::now();
            cache.insert(url.to_string(), CachedDocument { doc, expires_at: now + ttl });
        }
    }
}

pub struct FetchedDocument {
    pub doc: Value,
    pub ttl: Duration,
}

/// Redirects are not followed: the document must be served from the client ID URL itself.
pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_default()
}

/// The most client ID hosts a server can list.
pub const MAX_ALLOWED_HOSTS: usize = 32;
const MAX_ALLOWED_HOST_LEN: usize = 260;

/// The paths of the documents and public keys this app serves for its own client configs on its
/// callback port.
const OWN_DOCUMENT_PREFIXES: [&str; 2] = ["/client-metadata/", "/client-jwks/"];

/// Where the server may fetch client metadata documents from. A server with a public URL can be
/// reached by anyone who has the tunnel address, so the client ID URL is untrusted input that
/// must not lead into this computer or the user's network, unless the user listed the host.
#[derive(Clone, Default)]
pub struct FetchPolicy {
    restriction: Option<Restriction>,
    pub resolver: Resolver,
}

#[derive(Clone)]
struct Restriction {
    allowed_hosts: Vec<String>,
    /// The port this app serves its own client documents on.
    own_port: u16,
}

impl FetchPolicy {
    /// `allowed_hosts` are normalized entries, see [`normalize_allowed_hosts`]. They count only
    /// when `public_url` is set.
    pub fn new(public_url: &str, allowed_hosts: &[String]) -> Self {
        let restriction = (!public_url.is_empty()).then(|| Restriction {
            allowed_hosts: allowed_hosts.to_vec(),
            own_port: crate::auth_client::CALLBACK_PORT,
        });
        Self { restriction, resolver: Resolver::default() }
    }

    #[cfg(test)]
    pub fn with_own_port(mut self, port: u16) -> Self {
        if let Some(restriction) = &mut self.restriction {
            restriction.own_port = port;
        }
        self
    }

    /// Whether errors must leave out what a fetched document says.
    pub fn is_restricted(&self) -> bool {
        self.restriction.is_some()
    }

    /// The client for one fetch of `url`. When restricted it connects only to the addresses that
    /// were checked here, so a name that changes its address afterwards gains nothing.
    pub async fn client(&self, open: &reqwest::Client, url: &Url) -> Result<reqwest::Client, String> {
        let Some(restriction) = &self.restriction else {
            return Ok(open.clone());
        };
        let addresses = restriction.addresses(url, &self.resolver).await?;
        let mut builder = reqwest::Client::builder()
            .timeout(FETCH_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            // A proxy would look the name up again.
            .no_proxy();
        let host = url.host_str().unwrap_or_default();
        if host.trim_matches(['[', ']']).parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(host, &addresses);
        }
        builder.build().map_err(|e| e.to_string())
    }
}

impl Restriction {
    fn is_own_document(&self, url: &Url) -> bool {
        let id = OWN_DOCUMENT_PREFIXES.iter().find_map(|prefix| url.path().strip_prefix(prefix)).unwrap_or_default();
        url.scheme() == "http"
            && matches!(url.host_str(), Some("127.0.0.1" | "localhost"))
            && url.port() == Some(self.own_port)
            && url.query().is_none()
            && !id.is_empty()
            && id.bytes().all(|b| b.is_ascii_digit())
    }

    async fn addresses(&self, url: &Url, resolver: &Resolver) -> Result<Vec<SocketAddr>, String> {
        let port = url.port_or_known_default().unwrap_or_default();
        if self.is_own_document(url) {
            return Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)]);
        }
        let host = url.host_str().unwrap_or_default();
        let name = host.trim_end_matches('.');
        let ips: Vec<IpAddr> = if let Ok(ip) = name.trim_matches(['[', ']']).parse() {
            vec![ip]
        } else if name == "localhost" || name.ends_with(".localhost") {
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)]
        } else {
            resolver
                .lookup(name, port)
                .await
                .map_err(|why| format!("{host} could not be looked up, so no client metadata document or JWKS can be fetched from it: {why}"))?
        };
        if ips.is_empty() {
            return Err(format!("{host} has no address, so no client metadata document or JWKS can be fetched from it"));
        }
        check_reach(url, &ips, &self.allowed_hosts)?;
        Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect())
    }
}

/// Whether a server with a public URL may fetch from `url` when it is at `ips`.
fn check_reach(url: &Url, ips: &[IpAddr], allowed_hosts: &[String]) -> Result<(), String> {
    let host = url.host_str().unwrap_or_default();
    for ip in ips {
        let place = match reach_of(*ip) {
            None => {
                return Err(format!(
                    "{host} is, or resolves to, a link-local, cloud metadata or reserved address. Because this server has a public URL set, client metadata documents and JWKS are never fetched from these, even from a host on the allowed client ID hosts list"
                ));
            }
            Some(Reach::Public) => continue,
            Some(Reach::Loopback) => "this computer",
            Some(Reach::Private) => "a private network",
        };
        if !is_listed(allowed_hosts, url) {
            return Err(format!(
                "{host} is, or resolves to, an address on {place}. Because this server has a public URL set, only this app's own client metadata document and hosts on the server's allowed client ID hosts list are fetched from there, for documents and JWKS alike"
            ));
        }
    }
    Ok(())
}

fn is_listed(allowed_hosts: &[String], url: &Url) -> bool {
    let host = url.host_str().unwrap_or_default().trim_end_matches('.');
    let with_port = url.port_or_known_default().map(|port| format!("{host}:{port}"));
    allowed_hosts.iter().any(|entry| entry == host || Some(entry) == with_port.as_ref())
}

/// The canonical form of one allowed host: a lowercase host name or IP address, IPv6 in
/// brackets, optionally followed by `:port`. Without a port the host matches on any port.
/// Schemes, paths, wildcards and non-ASCII names are refused.
pub fn normalize_allowed_host(entry: &str) -> Result<String, String> {
    let raw = entry.trim().to_ascii_lowercase();
    let shown: String = entry.trim().chars().take(40).collect();
    let bad = |why: &str| format!("Allowed client ID host \"{shown}\" {why}");
    if raw.is_empty() {
        return Err("An allowed client ID host is empty".to_string());
    }
    if raw.len() > MAX_ALLOWED_HOST_LEN {
        return Err(bad(&format!("is longer than {MAX_ALLOWED_HOST_LEN} characters")));
    }
    if !raw.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']')) {
        return Err(bad("must be a host name or IP address with an optional port, without a scheme, path, wildcard or spaces"));
    }
    let port = |text: &str| text.parse::<u16>().ok().filter(|port| *port != 0 && text.bytes().all(|b| b.is_ascii_digit()));
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let (inside, after) = rest.split_once(']').ok_or_else(|| bad("has an unclosed ["))?;
        let port = match after {
            "" => None,
            after => Some(after.strip_prefix(':').and_then(port).ok_or_else(|| bad("has an invalid port"))?),
        };
        (format!("[{inside}]"), port)
    } else {
        match raw.matches(':').count() {
            0 => (raw.clone(), None),
            1 => {
                let (host, text) = raw.split_once(':').unwrap_or_default();
                (host.to_string(), Some(port(text).ok_or_else(|| bad("has an invalid port"))?))
            }
            _ => (format!("[{raw}]"), None),
        }
    };
    let parsed = Url::parse(&format!("http://{host}/")).map_err(|_| bad("is not a valid host name or IP address"))?;
    let canonical = parsed.host_str().unwrap_or_default().trim_end_matches('.');
    if canonical.is_empty() || parsed.port().is_some() || parsed.path() != "/" {
        return Err(bad("is not a valid host name or IP address"));
    }
    Ok(match port {
        Some(port) => format!("{canonical}:{port}"),
        None => canonical.to_string(),
    })
}

/// Normalizes a whole list: at most [`MAX_ALLOWED_HOSTS`] entries, duplicates dropped.
pub fn normalize_allowed_hosts(entries: &[String]) -> Result<Vec<String>, String> {
    if entries.len() > MAX_ALLOWED_HOSTS {
        return Err(format!("At most {MAX_ALLOWED_HOSTS} allowed client ID hosts can be listed"));
    }
    let mut hosts: Vec<String> = Vec::new();
    for entry in entries {
        let host = normalize_allowed_host(entry)?;
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    Ok(hosts)
}

pub async fn fetch_document(client: &crate::net::Client, url: &Url) -> Result<FetchedDocument, String> {
    fetch_json_object(client, url, MAX_DOCUMENT_BYTES, "document", None).await
}

/// Fetches a JSON object the way documents are fetched: no redirects, at most `max_bytes`, and a
/// time to keep it from `Cache-Control`. `what` names it in errors.
pub async fn fetch_json_object(
    client: &crate::net::Client,
    url: &Url,
    max_bytes: usize,
    what: &str,
    purpose: Option<crate::request_log::Purpose>,
) -> Result<FetchedDocument, String> {
    let mut response = client
        .send_for(purpose, |client| client.get(url.clone()).header(reqwest::header::ACCEPT, "application/json"))
        .await
        .map_err(|e| {
            if e.is_timeout() {
                format!("Fetching {} timed out after {} seconds", url, FETCH_TIMEOUT.as_secs())
            } else if e.is_connect() {
                format!("Could not connect to {}: {}", url, e)
            } else {
                format!("Fetching {} failed: {}", url, e)
            }
        })?;

    let status = response.status();
    if status.is_redirection() {
        return Err(format!(
            "{} responded with HTTP {}, a redirect; redirects are not followed, so the {} must be served at that URL itself",
            url, status.as_u16(), what
        ));
    }
    if !status.is_success() {
        return Err(format!("{} returned HTTP {}", url, status.as_u16()));
    }

    let ttl = cache_ttl(
        response
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
    );
    let too_large = || format!("The {} at {} is larger than {} bytes", what, url, max_bytes);
    if response.content_length().is_some_and(|len| len > max_bytes as u64) {
        response.refuse_body(&too_large());
        return Err(too_large());
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("Reading the {} from {} failed: {}", what, url, e))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > max_bytes {
            response.refuse_body(&too_large());
            return Err(too_large());
        }
    }

    let doc: Value = serde_json::from_slice(&body)
        .map_err(|e| format!("The {} at {} is not valid JSON: {}", what, url, e))?;
    if !doc.is_object() {
        return Err(format!("The {} at {} is not a JSON object", what, url));
    }
    Ok(FetchedDocument { doc, ttl })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const URL: &str = "https://app.example.com/oauth/client.json";

    fn doc() -> Value {
        json!({
            "client_id": URL,
            "client_name": "Example App",
            "redirect_uris": ["http://127.0.0.1:3000/callback", "http://localhost:3000/callback"],
            "token_endpoint_auth_method": "none",
            "logo_uri": "https://app.example.com/logo.png",
            "client_uri": "https://app.example.com"
        })
    }

    fn with(key: &str, value: Value) -> Value {
        let mut d = doc();
        d[key] = value;
        d
    }

    fn without(key: &str) -> Value {
        let mut d = doc();
        d.as_object_mut().unwrap().remove(key);
        d
    }

    fn metadata_url(client_id: &str, allow_http: bool) -> Option<String> {
        match classify_client_id(client_id, allow_http) {
            ClientIdKind::MetadataDocument(url) => Some(url.to_string()),
            _ => None,
        }
    }

    #[test]
    fn classify_accepts_https_urls_with_a_path() {
        assert_eq!(metadata_url(URL, false), Some(URL.to_string()));
        assert!(metadata_url("https://example.com:8443/a/b?x=1", false).is_some());
    }

    #[test]
    fn classify_treats_non_urls_as_not_a_url() {
        for id in ["abc123DEF", "", "not a url", "urn:example:client", "ftp://example.com/c", " https://example.com/c", "https://example.com/c "] {
            assert_eq!(classify_client_id(id, true), ClientIdKind::NotAUrl, "{id:?}");
        }
    }

    #[test]
    fn classify_rejects_http_unless_allowed_on_loopback() {
        assert!(matches!(classify_client_id("http://localhost:4000/c.json", false), ClientIdKind::Ineligible(_)));
        assert!(metadata_url("http://localhost:4000/c.json", true).is_some());
        assert!(metadata_url("http://127.0.0.1:4000/c.json", true).is_some());
        assert!(metadata_url("http://[::1]:4000/c.json", true).is_some());
        assert!(matches!(classify_client_id("http://example.com/c.json", true), ClientIdKind::Ineligible(_)));
        assert!(matches!(classify_client_id("http://127.0.0.2/c.json", true), ClientIdKind::Ineligible(_)));
    }

    #[test]
    fn classify_rejects_missing_path_fragment_userinfo_and_dot_segments() {
        for id in [
            "https://example.com",
            "https://example.com/",
            "https://example.com/c.json#frag",
            "https://user@example.com/c.json",
            "https://user:pw@example.com/c.json",
            "https://example.com/a/../c.json",
            "https://example.com/./c.json",
        ] {
            assert!(matches!(classify_client_id(id, false), ClientIdKind::Ineligible(_)), "{id}");
        }
    }

    #[test]
    fn dot_segments_in_the_query_are_not_path_segments() {
        assert!(metadata_url("https://example.com/c.json?next=/../x", false).is_some());
    }

    #[test]
    fn host_label_includes_port_when_present() {
        assert_eq!(host_label(&Url::parse(URL).unwrap()), "app.example.com");
        assert_eq!(host_label(&Url::parse("http://localhost:4000/c").unwrap()), "localhost:4000");
    }

    #[test]
    fn valid_document_yields_its_display_fields() {
        let metadata = validate_metadata(URL, &doc(), Some("http://localhost:3000/callback")).unwrap();
        assert_eq!(metadata.client_name.as_deref(), Some("Example App"));
        assert_eq!(metadata.logo_uri.as_deref(), Some("https://app.example.com/logo.png"));
        assert_eq!(metadata.client_uri.as_deref(), Some("https://app.example.com"));
        assert_eq!(metadata.redirect_uris.len(), 2);
    }

    #[test]
    fn auth_method_may_be_absent_or_none() {
        assert!(validate_metadata(URL, &without("token_endpoint_auth_method"), None).is_ok());
        assert!(validate_metadata(URL, &with("token_endpoint_auth_method", json!("none")), None).is_ok());
    }

    #[test]
    fn rejects_non_object_document() {
        let err = validate_metadata(URL, &json!(["x"]), None).unwrap_err();
        assert!(err.contains("not a JSON object"), "{err}");
    }

    #[test]
    fn rejects_client_id_mismatch_naming_both_values() {
        let err = validate_metadata(URL, &with("client_id", json!("https://evil.example/c.json")), None).unwrap_err();
        assert_eq!(
            err,
            format!("client_id in document is \"https://evil.example/c.json\", expected \"{URL}\"")
        );
    }

    #[test]
    fn client_id_must_match_exactly_not_after_normalization() {
        let err = validate_metadata(URL, &with("client_id", json!(format!("{URL}/"))), None).unwrap_err();
        assert!(err.contains("expected"), "{err}");
    }

    #[test]
    fn rejects_missing_or_non_string_client_id() {
        assert!(validate_metadata(URL, &without("client_id"), None).unwrap_err().contains("no client_id"));
        assert!(validate_metadata(URL, &with("client_id", json!(7)), None).unwrap_err().contains("must be a string"));
    }

    #[test]
    fn rejects_bad_redirect_uris() {
        assert!(validate_metadata(URL, &without("redirect_uris"), None).unwrap_err().contains("no redirect_uris"));
        assert!(validate_metadata(URL, &with("redirect_uris", json!([])), None).unwrap_err().contains("empty"));
        assert!(validate_metadata(URL, &with("redirect_uris", json!("http://x/cb")), None).unwrap_err().contains("array of strings"));
        assert!(validate_metadata(URL, &with("redirect_uris", json!([1])), None).unwrap_err().contains("array of strings"));
    }

    #[test]
    fn redirect_uri_must_match_exactly() {
        let err = validate_metadata(URL, &doc(), Some("http://localhost:3000/callback/")).unwrap_err();
        assert!(err.contains("not listed in the document's redirect_uris"), "{err}");
        assert!(err.contains("\"http://127.0.0.1:3000/callback\""), "{err}");
        assert!(validate_metadata(URL, &doc(), Some("http://127.0.0.1:3000/callback")).is_ok());
    }

    #[test]
    fn missing_request_redirect_uri_is_rejected() {
        let err = validate_metadata(URL, &doc(), Some("")).unwrap_err();
        assert!(err.contains("no redirect_uri"), "{err}");
    }

    #[test]
    fn redirect_uri_is_not_checked_when_no_request_is_given() {
        assert!(validate_metadata(URL, &doc(), None).is_ok());
    }

    #[test]
    fn rejects_shared_secret_auth_methods() {
        for method in ["client_secret_basic", "client_secret_post", "client_secret_jwt"] {
            let err = validate_metadata(URL, &with("token_endpoint_auth_method", json!(method)), None).unwrap_err();
            assert!(err.contains("shared secret"), "{method}: {err}");
        }
    }

    fn with_all(pairs: &[(&str, Value)]) -> Value {
        let mut doc = doc();
        for (key, value) in pairs {
            doc[*key] = value.clone();
        }
        doc
    }

    #[test]
    fn private_key_jwt_documents_carry_their_keys() {
        let jwks = json!({ "keys": [{ "kty": "AKP", "alg": "ML-DSA-65", "pub": "x" }] });
        let by_value = with_all(&[("token_endpoint_auth_method", json!("private_key_jwt")), ("jwks", jwks.clone())]);
        let metadata = validate_metadata(URL, &by_value, None).unwrap();
        assert!(metadata.private_key_jwt);
        assert_eq!(metadata.jwks, Some(jwks));

        let by_uri = with_all(&[
            ("token_endpoint_auth_method", json!("private_key_jwt")),
            ("jwks_uri", json!("https://app.example.com/jwks")),
        ]);
        assert_eq!(validate_metadata(URL, &by_uri, None).unwrap().jwks_uri.as_deref(), Some("https://app.example.com/jwks"));
        assert!(!validate_metadata(URL, &doc(), None).unwrap().private_key_jwt);
    }

    #[test]
    fn private_key_jwt_documents_need_exactly_one_source_of_keys() {
        let err = validate_metadata(URL, &with("token_endpoint_auth_method", json!("private_key_jwt")), None).unwrap_err();
        assert!(err.contains("must have jwks or jwks_uri"), "{err}");
        let both = with_all(&[
            ("token_endpoint_auth_method", json!("private_key_jwt")),
            ("jwks", json!({ "keys": [{ "kty": "EC" }] })),
            ("jwks_uri", json!("https://app.example.com/jwks")),
        ]);
        assert!(validate_metadata(URL, &both, None).unwrap_err().contains("only one"));
        assert!(validate_metadata(URL, &with("jwks", json!({ "keys": [] })), None).unwrap_err().contains("no keys"));
        assert!(validate_metadata(URL, &with("jwks_uri", json!(1)), None).unwrap_err().contains("must be a string"));
    }

    #[test]
    fn rejects_unknown_and_non_string_auth_methods() {
        assert!(validate_metadata(URL, &with("token_endpoint_auth_method", json!("tls_client_auth")), None)
            .unwrap_err()
            .contains("Unsupported"));
        assert!(validate_metadata(URL, &with("token_endpoint_auth_method", json!(3)), None)
            .unwrap_err()
            .contains("must be a string"));
    }

    #[test]
    fn rejects_client_secret_fields() {
        let err = validate_metadata(URL, &with("client_secret", json!("shh")), None).unwrap_err();
        assert!(err.contains("client_secret"), "{err}");
        let err = validate_metadata(URL, &with("client_secret_expires_at", json!(0)), None).unwrap_err();
        assert!(err.contains("client_secret_expires_at"), "{err}");
    }

    #[test]
    fn display_fields_are_optional_and_ignore_wrong_types() {
        let mut d = without("client_name");
        d["logo_uri"] = json!(5);
        let metadata = validate_metadata(URL, &d, None).unwrap();
        assert_eq!(metadata.client_name, None);
        assert_eq!(metadata.logo_uri, None);
    }

    fn url(raw: &str) -> Url {
        Url::parse(raw).unwrap()
    }

    fn ip(raw: &str) -> IpAddr {
        raw.parse().unwrap()
    }

    fn hosts(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|entry| entry.to_string()).collect()
    }

    fn refusal(raw: &str, addresses: &[&str], listed: &[&str]) -> Option<String> {
        let ips: Vec<IpAddr> = addresses.iter().map(|a| ip(a)).collect();
        check_reach(&url(raw), &ips, &hosts(listed)).err()
    }

    #[test]
    fn public_addresses_are_always_fetched() {
        for address in ["8.8.8.8", "93.184.216.34", "172.15.0.1", "172.32.0.1", "100.63.0.1", "2606:4700::1", "64:ff9b::808:808"] {
            assert_eq!(refusal("https://app.example/c.json", &[address], &[]), None, "{address}");
        }
    }

    #[test]
    fn loopback_and_private_addresses_need_the_host_on_the_list() {
        for address in [
            "127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1", "10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255",
            "192.168.1.1", "100.64.0.1", "100.127.255.255", "fc00::1", "fd12:3456::1", "::ffff:10.0.0.1", "64:ff9b::7f00:1",
        ] {
            let why = refusal("https://intranet.example/c.json", &[address], &[]).unwrap_or_else(|| panic!("{address} was allowed"));
            assert!(why.contains("public URL set"), "{address}: {why}");
            assert_eq!(refusal("https://intranet.example/c.json", &[address], &["intranet.example"]), None, "{address}");
        }
    }

    #[test]
    fn link_local_metadata_and_reserved_addresses_are_refused_even_when_listed() {
        for address in [
            "169.254.169.254", "169.254.0.1", "fe80::1", "fd00:ec2::254", "100.100.100.200", "168.63.129.16", "0.0.0.0", "::",
            "224.0.0.1", "255.255.255.255", "240.0.0.1", "198.18.0.1", "192.0.2.1", "::ffff:169.254.169.254", "2002:a9fe:a9fe::",
        ] {
            let why = refusal("https://metadata.example/c.json", &[address], &["metadata.example"]).unwrap_or_else(|| panic!("{address} was allowed"));
            assert!(why.contains("never fetched") && why.contains("public URL set"), "{address}: {why}");
        }
    }

    #[test]
    fn one_bad_address_of_a_name_refuses_the_name() {
        assert!(refusal("https://mixed.example/c.json", &["8.8.8.8", "10.0.0.1"], &[]).is_some());
        assert!(refusal("https://mixed.example/c.json", &["8.8.8.8", "169.254.169.254"], &["mixed.example"]).is_some());
        assert_eq!(refusal("https://mixed.example/c.json", &["8.8.8.8", "10.0.0.1"], &["mixed.example"]), None);
    }

    #[test]
    fn a_listed_port_matches_that_port_only() {
        let listed = ["10.0.0.5:8443", "intranet.example"];
        assert_eq!(refusal("https://10.0.0.5:8443/c.json", &["10.0.0.5"], &listed), None);
        assert!(refusal("https://10.0.0.5:9000/c.json", &["10.0.0.5"], &listed).is_some());
        assert!(refusal("https://10.0.0.5/c.json", &["10.0.0.5"], &listed).is_some());
        assert_eq!(refusal("https://10.0.0.5/c.json", &["10.0.0.5"], &["10.0.0.5:443"]), None, "the scheme's default port counts");
        assert_eq!(refusal("https://intranet.example:9000/c.json", &["10.0.0.5"], &listed), None);
        assert_eq!(refusal("http://[::1]:3000/c.json", &["::1"], &["[::1]"]), None);
        assert_eq!(refusal("http://127.0.0.1:3000/c.json", &["127.0.0.1"], &["127.0.0.1:3000"]), None);
        assert!(refusal("http://127.0.0.1:3001/c.json", &["127.0.0.1"], &["127.0.0.1:3000"]).is_some());
    }

    #[test]
    fn a_listed_name_does_not_allow_other_names() {
        assert!(refusal("https://other.example/c.json", &["10.0.0.1"], &["intranet.example"]).is_some());
        assert!(refusal("https://sub.intranet.example/c.json", &["10.0.0.1"], &["intranet.example"]).is_some());
        assert!(refusal("https://10.0.0.1/c.json", &["10.0.0.1"], &["intranet.example"]).is_some());
    }

    #[test]
    fn refusals_do_not_name_the_address_a_name_resolves_to() {
        let why = refusal("https://intranet.example/c.json", &["10.1.2.3"], &[]).unwrap();
        assert!(!why.contains("10.1.2.3"), "{why}");
    }

    #[test]
    fn allowed_hosts_are_normalized() {
        for (entry, expected) in [
            ("intranet.example", "intranet.example"),
            ("  Intranet.Example  ", "intranet.example"),
            ("intranet.example.", "intranet.example"),
            ("10.0.0.5", "10.0.0.5"),
            ("10.0.0.5:8443", "10.0.0.5:8443"),
            ("localhost:3000", "localhost:3000"),
            ("::1", "[::1]"),
            ("[::1]", "[::1]"),
            ("[::1]:3000", "[::1]:3000"),
            ("FD00::A", "[fd00::a]"),
            ("[::ffff:127.0.0.1]", "[::ffff:7f00:1]"),
            ("0x7f.1", "127.0.0.1"),
            ("my_host.internal", "my_host.internal"),
        ] {
            assert_eq!(normalize_allowed_host(entry).as_deref(), Ok(expected), "{entry:?}");
        }
    }

    #[test]
    fn malformed_allowed_hosts_are_refused() {
        for entry in [
            "", "   ", "https://intranet.example", "intranet.example/path", "intranet.example?x", "intranet.example#x", "user@intranet.example",
            "*.example", "*", "intranet example", "intranet.example:", "intranet.example:0", "intranet.example:65536", "intranet.example:80a",
            "[::1", "[::1]x", "[::1]:", "[zz]", "::1:80:90x", "bücher.example", "a%41.example", "intranet.example:80:90:x", ".",
            &"a".repeat(MAX_ALLOWED_HOST_LEN + 1),
        ] {
            assert!(normalize_allowed_host(entry).is_err(), "{entry:?} was accepted");
        }
    }

    #[test]
    fn allowed_host_lists_are_bounded_and_deduplicated() {
        assert_eq!(normalize_allowed_hosts(&hosts(&["A.example", "a.example", "::1", "[::1]"])).unwrap(), hosts(&["a.example", "[::1]"]));
        assert_eq!(normalize_allowed_hosts(&[]).unwrap(), Vec::<String>::new());
        let full: Vec<String> = (0..MAX_ALLOWED_HOSTS).map(|n| format!("h{n}.example")).collect();
        assert_eq!(normalize_allowed_hosts(&full).unwrap().len(), MAX_ALLOWED_HOSTS);
        let mut over = full;
        over.push("extra.example".to_string());
        assert!(normalize_allowed_hosts(&over).is_err());
        assert!(normalize_allowed_hosts(&hosts(&["ok.example", "bad/host"])).is_err());
    }

    fn restricted(listed: &[&str]) -> FetchPolicy {
        FetchPolicy::new("https://tunnel.example", &hosts(listed)).with_own_port(5757)
    }

    fn pin(policy: &FetchPolicy, raw: &str) -> Result<Vec<SocketAddr>, String> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let restriction = policy.restriction.as_ref().unwrap();
        runtime.block_on(restriction.addresses(&url(raw), &policy.resolver))
    }

    #[test]
    fn the_apps_own_document_is_always_fetched_from_loopback() {
        let policy = restricted(&[]);
        for raw in ["http://127.0.0.1:5757/client-metadata/1", "http://localhost:5757/client-metadata/42", "http://127.0.0.1:5757/client-jwks/7"] {
            assert_eq!(pin(&policy, raw).unwrap(), vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5757)], "{raw}");
        }
        for raw in [
            "http://127.0.0.1:5758/client-metadata/1",
            "http://127.0.0.1:5757/client-metadata/",
            "http://127.0.0.1:5757/client-metadata/1/x",
            "http://127.0.0.1:5757/client-metadata/x",
            "http://127.0.0.1:5757/client-jwks/x",
            "http://127.0.0.1:5757/client-jwks/1/x",
            "http://127.0.0.1:5757/client-metadata/1?a=b",
            "http://127.0.0.1:5757/callback",
            "http://127.0.0.2:5757/client-metadata/1",
            "http://[::1]:5757/client-metadata/1",
            "https://127.0.0.1:5757/client-metadata/1",
            "http://localhost.:5757/client-metadata/1",
        ] {
            let why = pin(&policy, raw).unwrap_err();
            assert!(why.contains("public URL set"), "{raw}: {why}");
        }
    }

    #[test]
    fn literal_addresses_and_local_names_are_checked_without_a_lookup() {
        let policy = restricted(&["127.0.0.1:9000", "localhost:9001", "10.0.0.5", "[fd00::1]"]);
        assert!(pin(&policy, "http://127.0.0.1:9000/c.json").is_ok());
        assert!(pin(&policy, "http://127.0.0.1:9002/c.json").is_err());
        assert!(pin(&policy, "http://localhost:9001/c.json").is_ok());
        assert!(pin(&policy, "http://localhost:9002/c.json").is_err());
        assert!(pin(&policy, "http://app.localhost:9001/c.json").is_err());
        assert!(pin(&policy, "https://10.0.0.5/c.json").is_ok());
        assert!(pin(&policy, "https://[fd00::1]/c.json").is_ok());
        assert!(pin(&policy, "https://10.0.0.6/c.json").is_err());
        assert!(pin(&policy, "https://169.254.169.254/c.json").is_err());
        assert!(pin(&restricted(&["169.254.169.254"]), "https://169.254.169.254/c.json").is_err());
        assert!(pin(&restricted(&[]), "https://8.8.8.8/c.json").is_ok());
        // Other spellings of loopback addresses are the same address once parsed.
        assert!(pin(&restricted(&[]), "http://127.1:3000/c.json").is_err());
        assert!(pin(&restricted(&[]), "http://2130706433:3000/c.json").is_err());
        assert!(pin(&restricted(&[]), "http://[::ffff:127.0.0.1]:3000/c.json").is_err());
    }

    #[test]
    fn names_are_checked_at_the_addresses_they_resolve_to() {
        let policy = restricted(&["internal.example"]);
        {
            let mut fixed = policy.resolver.fixed.lock().unwrap();
            fixed.insert("public.example".to_string(), vec![ip("8.8.8.8")]);
            fixed.insert("internal.example".to_string(), vec![ip("10.0.0.7")]);
            fixed.insert("rebound.example".to_string(), vec![ip("127.0.0.1")]);
            fixed.insert("metadata.example".to_string(), vec![ip("169.254.169.254")]);
        }
        assert_eq!(pin(&policy, "https://public.example/c.json").unwrap(), vec![SocketAddr::new(ip("8.8.8.8"), 443)]);
        assert_eq!(pin(&policy, "https://internal.example:8443/c.json").unwrap(), vec![SocketAddr::new(ip("10.0.0.7"), 8443)]);
        assert!(pin(&policy, "https://rebound.example/c.json").unwrap_err().contains("this computer"));
        assert!(pin(&policy, "https://metadata.example/c.json").is_err());
        policy.resolver.fixed.lock().unwrap().insert("internal.example".to_string(), vec![ip("169.254.169.254")]);
        assert!(pin(&policy, "https://internal.example/c.json").is_err(), "a listed name that moves to a metadata address");
        assert!(pin(&policy, "https://unknown.invalid/c.json").unwrap_err().contains("could not be looked up"));
    }

    #[test]
    fn an_open_policy_does_not_restrict() {
        let policy = FetchPolicy::new("", &hosts(&["10.0.0.5"]));
        assert!(!policy.is_restricted());
        assert!(restricted(&[]).is_restricted());
    }

    #[test]
    fn restricted_errors_leave_out_what_the_document_says() {
        let secret = "INTERNAL-SECRET-123";
        let revealed = validate_metadata_as(URL, &with("client_id", json!(secret)), None, true).unwrap_err();
        assert!(revealed.contains(secret));
        for doc in [
            with("client_id", json!(secret)),
            with("token_endpoint_auth_method", json!(secret)),
            with("token_endpoint_auth_method", json!("client_secret_basic")),
        ] {
            let hidden = validate_metadata_as(URL, &doc, None, false).unwrap_err();
            assert!(!hidden.contains(secret) && !hidden.contains("client_secret_basic"), "{hidden}");
        }
        let hidden = validate_metadata_as(URL, &with("redirect_uris", json!([secret])), Some("http://x.test/cb"), false).unwrap_err();
        assert!(!hidden.contains(secret) && hidden.contains("http://x.test/cb"), "{hidden}");
    }

    #[test]
    fn cache_ttl_defaults_and_honours_cache_control() {
        assert_eq!(cache_ttl(None), Duration::from_secs(300));
        assert_eq!(cache_ttl(Some("public")), Duration::from_secs(300));
        assert_eq!(cache_ttl(Some("public, max-age=60")), Duration::from_secs(60));
        assert_eq!(cache_ttl(Some("max-age=999999")), Duration::from_secs(3600));
        assert_eq!(cache_ttl(Some("max-age=0")), Duration::ZERO);
        assert_eq!(cache_ttl(Some("no-store")), Duration::ZERO);
        assert_eq!(cache_ttl(Some("No-Cache")), Duration::ZERO);
        assert_eq!(cache_ttl(Some("max-age=abc")), Duration::from_secs(300));
    }

    #[test]
    fn document_cache_returns_live_entries_only() {
        let cache = DocumentCache::default();
        cache.put("a", json!({"x": 1}), Duration::from_secs(60));
        cache.put("b", json!({"x": 2}), Duration::from_millis(1));
        cache.put("c", json!({"x": 3}), Duration::ZERO);
        std::thread::sleep(Duration::from_millis(10));

        assert_eq!(cache.get("a"), Some(json!({"x": 1})));
        assert_eq!(cache.get("b"), None);
        assert_eq!(cache.get("c"), None);
        assert_eq!(cache.get("missing"), None);
    }

    #[test]
    fn document_cache_holds_a_bounded_number_of_documents() {
        let cache = DocumentCache::default();
        for i in 0..crate::limits::MAX_CIMD_CACHE_ENTRIES + 10 {
            // Later entries expire later, so the earliest ones are the ones evicted.
            cache.put(&format!("https://c{i}.example/doc"), json!(i), Duration::from_secs(60 + i as u64));
        }
        assert_eq!(cache.0.lock().unwrap().len(), crate::limits::MAX_CIMD_CACHE_ENTRIES);
        assert_eq!(cache.get("https://c0.example/doc"), None);
        let newest = crate::limits::MAX_CIMD_CACHE_ENTRIES + 9;
        assert_eq!(cache.get(&format!("https://c{newest}.example/doc")), Some(json!(newest)));
    }
}
