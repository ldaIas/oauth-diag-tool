// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! RFC 7523 client authentication with a signed JWT: `private_key_jwt` (checked against the
//! client's JWKS) and `client_secret_jwt` (HMAC with the client's secret). Pure over the token
//! and keys, except for the replay cache; fetching a JWKS is the server's job.

use jsonwebtoken::{Algorithm as HmacAlgorithm, DecodingKey};
use reqwest::Url;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::jwks_verify;
use crate::jws::split_jws;
use crate::limits;

pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
pub const PRIVATE_KEY_JWT: &str = "private_key_jwt";
pub const CLIENT_SECRET_JWT: &str = "client_secret_jwt";

/// Large enough for an ML-DSA-87 signature.
const MAX_ASSERTION_CHARS: usize = 16 * 1024;
const MAX_JTI_CHARS: usize = 256;
/// An assertion is meant for one request, so one that stays valid longer is refused.
pub const MAX_LIFETIME_SECS: i64 = 600;
const LEEWAY_SECS: i64 = 60;
/// Enough for several RSA and ML-DSA-87 keys.
pub const MAX_JWKS_BYTES: usize = 32 * 1024;
const MAX_JWKS_KEYS: usize = 20;
const MAX_SEEN_JTIS: usize = 5_000;

pub const SECRET_ALGORITHMS: [&str; 3] = ["HS256", "HS384", "HS512"];
/// The algorithms `jwks_verify::verify_signature` checks.
pub const KEY_ALGORITHMS: [&str; 7] = ["RS256", "RS384", "RS512", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

/// Every algorithm an assertion may be signed with, as the server metadata advertises them.
pub fn signing_algorithms() -> Vec<String> {
    SECRET_ALGORITHMS.iter().chain(KEY_ALGORITHMS.iter()).map(|alg| alg.to_string()).collect()
}

/// A client assertion taken from a request, decoded but not yet checked.
#[derive(Debug)]
pub struct Assertion {
    pub token: String,
    /// The client it claims to be: its `sub`, which RFC 7523 requires to be the client ID.
    pub client_id: String,
    pub alg: String,
    pub kid: Option<String>,
    pub claims: Value,
}

impl Assertion {
    /// Whether it is a `client_secret_jwt`, signed with the client's secret.
    pub fn uses_secret(&self) -> bool {
        SECRET_ALGORITHMS.contains(&self.alg.as_str())
    }
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
}

/// The assertion of a request: None when it carries neither `client_assertion` nor
/// `client_assertion_type`, an error when it carries one of them wrong.
pub fn from_params(params: &[(String, String)]) -> Option<Result<Assertion, String>> {
    let token = param(params, "client_assertion");
    let kind = param(params, "client_assertion_type");
    if token.is_none() && kind.is_none() {
        return None;
    }
    Some(parse(token, kind, param(params, "client_id")))
}

fn parse(token: Option<&str>, kind: Option<&str>, client_id: Option<&str>) -> Result<Assertion, String> {
    match kind {
        Some(ASSERTION_TYPE) => {}
        Some(other) => {
            return Err(format!("client_assertion_type is \"{}\"; the only supported type is \"{}\"", other, ASSERTION_TYPE));
        }
        None => return Err(format!("The request has a client_assertion but no client_assertion_type; send \"{}\"", ASSERTION_TYPE)),
    }
    let token = token.filter(|token| !token.is_empty()).ok_or_else(|| {
        "The request has a client_assertion_type but no client_assertion".to_string()
    })?;
    if limits::exceeds(token, MAX_ASSERTION_CHARS) {
        return Err(limits::too_long("The client_assertion", MAX_ASSERTION_CHARS));
    }
    let parts = split_jws(token).map_err(|e| format!("The client_assertion is not a usable JWT: {}", e))?;
    let alg = parts.header.get("alg").and_then(Value::as_str).unwrap_or_default().to_string();
    if alg.is_empty() || alg == "none" {
        return Err("The client_assertion is not signed: its header has no alg, or alg \"none\"".to_string());
    }
    if !SECRET_ALGORITHMS.contains(&alg.as_str()) && !KEY_ALGORITHMS.contains(&alg.as_str()) {
        return Err(format!(
            "The client_assertion is signed with \"{}\"; supported: {}",
            alg,
            signing_algorithms().join(", ")
        ));
    }
    let sub = parts.payload.get("sub").and_then(Value::as_str).filter(|sub| !sub.is_empty());
    let sub = sub.ok_or_else(|| "The client_assertion has no sub claim; it must be the client ID".to_string())?;
    if let Some(client_id) = client_id {
        if client_id != sub {
            return Err(format!(
                "The request's client_id \"{}\" differs from the client_assertion's sub \"{}\"; both must be the client ID",
                client_id, sub
            ));
        }
    }
    Ok(Assertion {
        token: token.to_string(),
        client_id: sub.to_string(),
        kid: parts.header.get("kid").and_then(Value::as_str).map(str::to_string),
        alg,
        claims: parts.payload,
    })
}

/// Checks a `client_secret_jwt` signature with the client's secret.
pub fn verify_with_secret(assertion: &Assertion, secret: &str) -> Result<(), String> {
    let algorithm = match assertion.alg.as_str() {
        "HS256" => HmacAlgorithm::HS256,
        "HS384" => HmacAlgorithm::HS384,
        "HS512" => HmacAlgorithm::HS512,
        other => return Err(format!("\"{}\" is not an HMAC algorithm", other)),
    };
    let (signing_input, signature) = assertion
        .token
        .rsplit_once('.')
        .ok_or_else(|| "The client_assertion is not a JWT".to_string())?;
    let valid = jsonwebtoken::crypto::verify(signature, signing_input.as_bytes(), &DecodingKey::from_secret(secret.as_bytes()), algorithm)
        .unwrap_or(false);
    if valid {
        Ok(())
    } else {
        Err(format!("The client_assertion's {} signature does not match the client's secret", assertion.alg))
    }
}

/// Checks a `private_key_jwt` signature with the client's JWKS. Returns the key's `kid`.
pub fn verify_with_jwks(assertion: &Assertion, jwks: &Value) -> Result<String, String> {
    jwks_verify::verify_signature(&assertion.token, jwks)
        .map(|verified| verified.kid)
        .map_err(|e| format!("The client_assertion's signature could not be verified with the client's JWKS: {}", e))
}

/// Whether the JWKS has a key with `kid`, so that a cached copy that lacks it is fetched again.
pub fn has_kid(jwks: &Value, kid: &str) -> bool {
    jwks.get("keys")
        .and_then(Value::as_array)
        .is_some_and(|keys| keys.iter().any(|key| key.get("kid").and_then(Value::as_str) == Some(kid)))
}

fn same_url(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

/// Checks the claims RFC 7523 section 3 requires. `audiences` are the values this server
/// accepts as `aud`: its issuer and the URL of the endpoint the assertion was sent to.
pub fn check_claims(assertion: &Assertion, audiences: &[&str], now: i64) -> Result<(), String> {
    let claims = &assertion.claims;
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    match text("iss") {
        Some(iss) if iss == assertion.client_id => {}
        Some(iss) => return Err(format!("The client_assertion's iss \"{}\" must equal its sub \"{}\", the client ID", iss, assertion.client_id)),
        None => return Err("The client_assertion has no iss claim; it must be the client ID".to_string()),
    }

    let expected = audiences.iter().map(|aud| format!("\"{}\"", aud)).collect::<Vec<_>>().join(" or ");
    let given: Vec<&str> = match claims.get("aud") {
        Some(Value::String(aud)) => vec![aud.as_str()],
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        _ => return Err(format!("The client_assertion has no aud claim; it must be {}", expected)),
    };
    if !given.iter().any(|aud| audiences.iter().any(|accepted| same_url(aud, accepted))) {
        let given = given.iter().map(|aud| format!("\"{}\"", aud)).collect::<Vec<_>>().join(", ");
        return Err(format!("The client_assertion's aud is {}; this server accepts {}", given, expected));
    }

    let exp = claims.get("exp").and_then(Value::as_i64).ok_or_else(|| "The client_assertion has no exp claim".to_string())?;
    if exp + LEEWAY_SECS <= now {
        return Err(format!("The client_assertion expired {} seconds ago", now - exp));
    }
    if exp - now > MAX_LIFETIME_SECS + LEEWAY_SECS {
        return Err(format!(
            "The client_assertion expires {} seconds from now; this server accepts at most {} seconds",
            exp - now,
            MAX_LIFETIME_SECS
        ));
    }
    if let Some(nbf) = claims.get("nbf").and_then(Value::as_i64) {
        if nbf > now + LEEWAY_SECS {
            return Err(format!("The client_assertion is not valid until {} seconds from now (nbf)", nbf - now));
        }
    }
    if let Some(iat) = claims.get("iat").and_then(Value::as_i64) {
        if iat > now + LEEWAY_SECS {
            return Err(format!("The client_assertion was issued {} seconds in the future (iat)", iat - now));
        }
    }
    match text("jti") {
        Some(jti) if !jti.is_empty() && !limits::exceeds(jti, MAX_JTI_CHARS) => Ok(()),
        Some(jti) if !jti.is_empty() => Err(limits::too_long("The client_assertion's jti", MAX_JTI_CHARS)),
        _ => Err("The client_assertion has no jti claim; this server needs one to refuse a reused assertion".to_string()),
    }
}

/// The `jti`s of accepted assertions, until they expire, so each assertion is used once.
#[derive(Clone, Default)]
pub struct ReplayCache(Arc<Mutex<HashMap<String, i64>>>);

impl ReplayCache {
    /// Records an assertion that passed every other check. Call it last, so that assertions
    /// that fail cannot fill the cache.
    pub fn record(&self, assertion: &Assertion, now: i64) -> Result<(), String> {
        let jti = assertion.claims.get("jti").and_then(Value::as_str).unwrap_or_default();
        let exp = assertion.claims.get("exp").and_then(Value::as_i64).unwrap_or(now);
        // The client ID is part of the key, so one client cannot spend another's jti.
        let key = format!("{}\n{}", assertion.client_id, jti);
        let mut seen = self.0.lock().map_err(|_| "The replay cache is unavailable".to_string())?;
        let expired_before = now - LEEWAY_SECS;
        if seen.get(&key).is_some_and(|until| *until > expired_before) {
            return Err(format!("The client_assertion with jti \"{}\" was already used; send a new assertion for each request", jti));
        }
        limits::make_room(&mut seen, MAX_SEEN_JTIS, expired_before, |until| *until);
        seen.insert(key, exp);
        Ok(())
    }
}

/// A JWKS a client registered or serves: a JSON object with a non-empty `keys` array of objects
/// that each name their `kty`. Signatures are checked against it later.
pub fn validate_jwks(jwks: &Value) -> Result<(), String> {
    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| "The JWKS must be a JSON object with a \"keys\" array".to_string())?;
    if keys.is_empty() {
        return Err("The JWKS has no keys".to_string());
    }
    if keys.len() > MAX_JWKS_KEYS {
        return Err(format!("The JWKS has {} keys; at most {} are accepted", keys.len(), MAX_JWKS_KEYS));
    }
    if keys.iter().any(|key| key.get("kty").and_then(Value::as_str).is_none()) {
        return Err("Every key in the JWKS must be an object with a \"kty\"".to_string());
    }
    if keys.iter().any(|key| key.get("d").is_some()) {
        return Err("The JWKS contains a private key (\"d\"); register only public keys".to_string());
    }
    Ok(())
}

/// Parses a JWKS given as text, checks it, and returns its compact form; empty stays empty.
pub fn normalize_jwks(text: &str) -> Result<String, String> {
    if text.trim().is_empty() {
        return Ok(String::new());
    }
    if text.len() > MAX_JWKS_BYTES {
        return Err(format!("The JWKS is larger than {} bytes", MAX_JWKS_BYTES));
    }
    let jwks: Value = serde_json::from_str(text).map_err(|e| format!("The JWKS is not valid JSON: {}", e))?;
    validate_jwks(&jwks)?;
    Ok(jwks.to_string())
}

/// Where a server may fetch a client's JWKS from: an https URL, or http on localhost,
/// 127.0.0.1 or [::1] when `allow_http` is on. No credentials and no fragment.
pub fn check_jwks_uri(uri: &str, allow_http: bool) -> Result<Url, String> {
    if limits::exceeds(uri, limits::MAX_REDIRECT_URI_CHARS) {
        return Err(limits::too_long("The jwks_uri", limits::MAX_REDIRECT_URI_CHARS));
    }
    let url = Url::parse(uri).map_err(|e| format!("The jwks_uri \"{}\" is not an absolute URL: {}", uri, e))?;
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    match url.scheme() {
        "https" => {}
        "http" if allow_http && loopback => {}
        "http" if loopback => {
            return Err(format!(
                "The jwks_uri \"{}\" uses http; for a metadata-document client, http is accepted only when the server's \"Allow http client ID URLs on localhost\" setting is on",
                uri
            ));
        }
        _ => return Err(format!("The jwks_uri \"{}\" must use https (http only on localhost, 127.0.0.1 or [::1])", uri)),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("The jwks_uri must not contain a username or password".to_string());
    }
    if url.fragment().is_some() {
        return Err("The jwks_uri must not contain a fragment".to_string());
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jws::{b64, test_keys, Algorithm};
    use jsonwebtoken::EncodingKey;
    use serde_json::json;

    const TOKEN_URL: &str = "http://127.0.0.1:9000/token";
    const ISSUER: &str = "http://127.0.0.1:9000";
    const NOW: i64 = 1_000_000;

    fn claims() -> Value {
        json!({ "iss": "client-1", "sub": "client-1", "aud": TOKEN_URL, "exp": NOW + 60, "iat": NOW, "jti": "j1" })
    }

    fn hmac_token(alg: &str, claims: &Value, secret: &str) -> String {
        let input = format!("{}.{}", b64(json!({ "alg": alg, "typ": "JWT" }).to_string().as_bytes()), b64(claims.to_string().as_bytes()));
        let algorithm = match alg {
            "HS384" => HmacAlgorithm::HS384,
            "HS512" => HmacAlgorithm::HS512,
            _ => HmacAlgorithm::HS256,
        };
        let signature = jsonwebtoken::crypto::sign(input.as_bytes(), &EncodingKey::from_secret(secret.as_bytes()), algorithm).unwrap();
        format!("{}.{}", input, signature)
    }

    fn params(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn assertion(token: &str) -> Assertion {
        from_params(&params(&[("client_assertion", token), ("client_assertion_type", ASSERTION_TYPE)])).unwrap().unwrap()
    }

    fn assertion_with(claims: Value) -> Assertion {
        assertion(&hmac_token("HS256", &claims, "s"))
    }

    fn with(changes: Value) -> Value {
        let mut base = claims();
        for (key, value) in changes.as_object().unwrap() {
            if value.is_null() {
                base.as_object_mut().unwrap().remove(key);
            } else {
                base[key] = value.clone();
            }
        }
        base
    }

    #[test]
    fn requests_without_assertion_parameters_are_not_assertions() {
        assert!(from_params(&params(&[("client_id", "c"), ("client_secret", "s")])).is_none());
    }

    #[test]
    fn the_assertion_type_must_be_jwt_bearer() {
        let token = hmac_token("HS256", &claims(), "s");
        let wrong = from_params(&params(&[("client_assertion", &token), ("client_assertion_type", "saml")])).unwrap();
        assert!(wrong.unwrap_err().contains("only supported type"));
        let missing = from_params(&params(&[("client_assertion", &token)])).unwrap();
        assert!(missing.unwrap_err().contains("no client_assertion_type"));
        let no_token = from_params(&params(&[("client_assertion_type", ASSERTION_TYPE)])).unwrap();
        assert!(no_token.unwrap_err().contains("no client_assertion"));
    }

    #[test]
    fn the_client_is_the_sub_and_must_match_a_client_id_parameter() {
        let token = hmac_token("HS256", &claims(), "s");
        assert_eq!(assertion(&token).client_id, "client-1");
        let other = from_params(&params(&[
            ("client_id", "client-2"),
            ("client_assertion", &token),
            ("client_assertion_type", ASSERTION_TYPE),
        ]))
        .unwrap();
        assert!(other.unwrap_err().contains("differs from the client_assertion's sub"));
        let no_sub = hmac_token("HS256", &with(json!({ "sub": null })), "s");
        let result = from_params(&params(&[("client_assertion", &no_sub), ("client_assertion_type", ASSERTION_TYPE)])).unwrap();
        assert!(result.unwrap_err().contains("no sub claim"));
    }

    #[test]
    fn unsigned_and_unknown_algorithms_are_refused() {
        for (alg, expected) in [("none", "not signed"), ("EdDSA", "supported:")] {
            let token = format!("{}.{}.{}", b64(json!({ "alg": alg }).to_string().as_bytes()), b64(claims().to_string().as_bytes()), b64(b"x"));
            let result = from_params(&params(&[("client_assertion", &token), ("client_assertion_type", ASSERTION_TYPE)])).unwrap();
            assert!(result.unwrap_err().contains(expected), "{alg}");
        }
    }

    #[test]
    fn client_secret_jwt_is_checked_with_the_secret_for_each_hmac_algorithm() {
        for alg in SECRET_ALGORITHMS {
            let parsed = assertion(&hmac_token(alg, &claims(), "the-secret"));
            assert!(parsed.uses_secret());
            assert_eq!(verify_with_secret(&parsed, "the-secret"), Ok(()), "{alg}");
            assert!(verify_with_secret(&parsed, "another").unwrap_err().contains("does not match the client's secret"));
        }
    }

    #[test]
    fn private_key_jwt_is_checked_with_the_jwks_for_rsa_and_ml_dsa() {
        let keys = test_keys::both();
        for algorithm in [Algorithm::Rs256, Algorithm::MlDsa65] {
            let parsed = assertion(&keys.sign(algorithm, "JWT", &claims()).unwrap());
            assert!(!parsed.uses_secret());
            let kid = verify_with_jwks(&parsed, &keys.jwks(0)).unwrap();
            assert_eq!(Some(kid.as_str()), parsed.kid.as_deref());
            assert!(has_kid(&keys.jwks(0), &kid));
            let other = json!({ "keys": [{ "kty": "RSA", "kid": "other", "n": "AQAB", "e": "AQAB" }] });
            assert!(verify_with_jwks(&parsed, &other).unwrap_err().contains("client's JWKS"));
        }
    }

    #[test]
    fn valid_claims_pass_with_either_audience() {
        assert_eq!(check_claims(&assertion_with(claims()), &[ISSUER, TOKEN_URL], NOW), Ok(()));
        let issuer = assertion_with(with(json!({ "aud": [format!("{}/", ISSUER)] })));
        assert_eq!(check_claims(&issuer, &[ISSUER, TOKEN_URL], NOW), Ok(()));
    }

    #[test]
    fn each_broken_claim_is_named() {
        let cases = [
            (json!({ "iss": "someone" }), "must equal its sub"),
            (json!({ "iss": null }), "no iss claim"),
            (json!({ "aud": "https://elsewhere/token" }), "this server accepts \"http://127.0.0.1:9000\" or \"http://127.0.0.1:9000/token\""),
            (json!({ "aud": null }), "no aud claim"),
            (json!({ "exp": null }), "no exp claim"),
            (json!({ "exp": NOW - 61 }), "expired 61 seconds ago"),
            (json!({ "exp": NOW + MAX_LIFETIME_SECS + 61 }), "at most 600 seconds"),
            (json!({ "nbf": NOW + 120 }), "not valid until"),
            (json!({ "iat": NOW + 120 }), "in the future"),
            (json!({ "jti": null }), "no jti claim"),
            (json!({ "jti": "x".repeat(MAX_JTI_CHARS + 1) }), "jti"),
        ];
        for (changes, expected) in cases {
            let error = check_claims(&assertion_with(with(changes.clone())), &[ISSUER, TOKEN_URL], NOW).unwrap_err();
            assert!(error.contains(expected), "{changes}: {error}");
        }
    }

    #[test]
    fn expiry_allows_a_minute_of_clock_skew() {
        let late = assertion_with(with(json!({ "exp": NOW - 30 })));
        assert_eq!(check_claims(&late, &[TOKEN_URL], NOW), Ok(()));
    }

    #[test]
    fn a_jti_is_accepted_once_per_client_until_it_expires() {
        let cache = ReplayCache::default();
        let first = assertion_with(claims());
        assert_eq!(cache.record(&first, NOW), Ok(()));
        assert!(cache.record(&first, NOW + 1).unwrap_err().contains("already used"));

        let other_client = assertion_with(with(json!({ "iss": "client-2", "sub": "client-2" })));
        assert_eq!(cache.record(&other_client, NOW), Ok(()), "the same jti from another client");

        let much_later = NOW + 60 + LEEWAY_SECS + 1;
        assert_eq!(cache.record(&first, much_later), Ok(()), "an expired entry is forgotten");
    }

    #[test]
    fn jwks_must_list_public_keys() {
        assert!(validate_jwks(&json!({ "keys": [{ "kty": "RSA", "n": "x", "e": "AQAB" }] })).is_ok());
        assert!(validate_jwks(&json!([])).unwrap_err().contains("\"keys\" array"));
        assert!(validate_jwks(&json!({ "keys": [] })).unwrap_err().contains("no keys"));
        assert!(validate_jwks(&json!({ "keys": [{ "n": "x" }] })).unwrap_err().contains("kty"));
        assert!(validate_jwks(&json!({ "keys": [{ "kty": "RSA", "d": "secret" }] })).unwrap_err().contains("private key"));
        let many: Vec<Value> = (0..=MAX_JWKS_KEYS).map(|_| json!({ "kty": "RSA" })).collect();
        assert!(validate_jwks(&json!({ "keys": many })).unwrap_err().contains("at most"));
    }

    #[test]
    fn normalize_jwks_compacts_and_keeps_empty() {
        assert_eq!(normalize_jwks("  ").unwrap(), "");
        assert_eq!(normalize_jwks("{ \"keys\": [ { \"kty\": \"EC\" } ] }").unwrap(), r#"{"keys":[{"kty":"EC"}]}"#);
        assert!(normalize_jwks("{").unwrap_err().contains("not valid JSON"));
        assert!(normalize_jwks(&"x".repeat(MAX_JWKS_BYTES + 1)).unwrap_err().contains("larger than"));
    }

    #[test]
    fn jwks_uris_must_be_https_or_loopback_http_when_allowed() {
        assert!(check_jwks_uri("https://client.example/jwks", false).is_ok());
        assert!(check_jwks_uri("http://127.0.0.1:5757/jwks", true).is_ok());
        assert!(check_jwks_uri("http://localhost/jwks", false).unwrap_err().contains("Allow http client ID URLs"));
        assert!(check_jwks_uri("http://client.example/jwks", true).unwrap_err().contains("must use https"));
        assert!(check_jwks_uri("ftp://client.example/jwks", true).unwrap_err().contains("must use https"));
        assert!(check_jwks_uri("https://u:p@client.example/jwks", true).unwrap_err().contains("username"));
        assert!(check_jwks_uri("https://client.example/jwks#a", true).unwrap_err().contains("fragment"));
        assert!(check_jwks_uri("/jwks", true).unwrap_err().contains("not an absolute URL"));
    }
}
