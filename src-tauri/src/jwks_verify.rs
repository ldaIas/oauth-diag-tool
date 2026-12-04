// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! Client-side token verification: discovers an issuer's `jwks_uri`, fetches the JWK Set and
//! checks a JWT's signature, issuer and expiry against it. Supports RS256/384/512, ES256 and
//! ML-DSA-44/65/87 (JWK key type `AKP`).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Verifier as _};
use rsa::pkcs1v15;
use rsa::signature::Verifier;
use serde_json::Value;
use std::time::Duration;

use crate::client_registration::CheckResult;
use crate::discovery::{self, ResourceKind};
use crate::jws::split_jws;
use crate::net::{self, Net, Redirects};
use crate::request_log::Purpose;

pub const JWKS_UNAVAILABLE: &str = "Unable to verify token - server JWKS not available";

const FETCH_TIMEOUT: Duration = Duration::from_secs(15);

/// The key a signature was verified with.
#[derive(Debug, PartialEq)]
pub struct Verified {
    pub alg: String,
    pub kid: String,
}

fn decode(value: Option<&Value>) -> Option<Vec<u8>> {
    value.and_then(Value::as_str).and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
}

fn rsa_verify<D>(jwk: &Value, input: &[u8], signature: &[u8]) -> Result<bool, String>
where
    D: sha2::Digest + rsa::pkcs8::AssociatedOid,
{
    let (Some(n), Some(e)) = (decode(jwk.get("n")), decode(jwk.get("e"))) else {
        return Err("The RSA key has no usable n and e".to_string());
    };
    let public = rsa::RsaPublicKey::new(rsa::BigUint::from_bytes_be(&n), rsa::BigUint::from_bytes_be(&e))
        .map_err(|e| format!("The RSA key is not valid: {}", e))?;
    let verifying = pkcs1v15::VerifyingKey::<D>::new(public);
    Ok(pkcs1v15::Signature::try_from(signature).is_ok_and(|sig| verifying.verify(input, &sig).is_ok()))
}

fn es256_verify(jwk: &Value, input: &[u8], signature: &[u8]) -> Result<bool, String> {
    if jwk.get("crv").and_then(Value::as_str) != Some("P-256") {
        return Err("The EC key is not on curve P-256".to_string());
    }
    let (Some(x), Some(y)) = (decode(jwk.get("x")), decode(jwk.get("y"))) else {
        return Err("The EC key has no usable x and y".to_string());
    };
    if x.len() != 32 || y.len() != 32 {
        return Err("The EC key's x and y must be 32 bytes each".to_string());
    }
    let point = p256::EncodedPoint::from_affine_coordinates(x.as_slice().into(), y.as_slice().into(), false);
    let verifying = p256::ecdsa::VerifyingKey::from_encoded_point(&point).map_err(|_| "The EC key is not a point on P-256".to_string())?;
    Ok(p256::ecdsa::Signature::from_slice(signature).is_ok_and(|sig| verifying.verify(input, &sig).is_ok()))
}

fn ml_dsa_verify<P: MlDsaParams>(jwk: &Value, input: &[u8], signature: &[u8]) -> Result<bool, String> {
    let public = decode(jwk.get("pub")).ok_or_else(|| "The ML-DSA key has no usable pub".to_string())?;
    let encoded = ml_dsa::EncodedVerifyingKey::<P>::try_from(public.as_slice())
        .map_err(|_| "The ML-DSA key's pub has the wrong length for its algorithm".to_string())?;
    let verifying = ml_dsa::VerifyingKey::<P>::decode(&encoded);
    Ok(ml_dsa::Signature::<P>::try_from(signature).is_ok_and(|sig| verifying.verify(input, &sig).is_ok()))
}

/// Checks the token's signature with the JWKS key its header names.
pub fn verify_signature(token: &str, jwks: &Value) -> Result<Verified, String> {
    let parts = split_jws(token)?;
    let alg = parts.header.get("alg").and_then(Value::as_str).unwrap_or("").to_string();
    if alg == "none" || alg.starts_with("HS") {
        return Err(format!("Token is signed with \"{}\", which uses no public key, so a JWKS cannot verify it", alg));
    }
    let kid = parts.header.get("kid").and_then(Value::as_str);
    let keys: Vec<&Value> = jwks.get("keys").and_then(Value::as_array).map(|keys| keys.iter().collect()).unwrap_or_default();
    let candidates: Vec<&Value> = keys
        .into_iter()
        .filter(|key| key.get("alg").and_then(Value::as_str).is_none_or(|key_alg| key_alg == alg))
        .filter(|key| key.get("use").and_then(Value::as_str).is_none_or(|key_use| key_use == "sig"))
        .collect();
    let jwk = match kid {
        Some(kid) => candidates.iter().find(|key| key.get("kid").and_then(Value::as_str) == Some(kid)).copied().ok_or_else(|| {
            format!("The JWKS has no {} key with kid \"{}\"; the server may have rotated its keys or restarted", alg, kid)
        })?,
        None => match candidates[..] {
            [only] => only,
            [] => return Err(format!("The token has no kid and the JWKS has no {} key", alg)),
            _ => return Err(format!("The token has no kid and the JWKS has several {} keys, so the key is ambiguous", alg)),
        },
    };
    let input = parts.signing_input.as_bytes();
    let signature = &parts.signature;
    let valid = match alg.as_str() {
        "RS256" => rsa_verify::<sha2::Sha256>(jwk, input, signature)?,
        "RS384" => rsa_verify::<sha2::Sha384>(jwk, input, signature)?,
        "RS512" => rsa_verify::<sha2::Sha512>(jwk, input, signature)?,
        "ES256" => es256_verify(jwk, input, signature)?,
        "ML-DSA-44" => ml_dsa_verify::<MlDsa44>(jwk, input, signature)?,
        "ML-DSA-65" => ml_dsa_verify::<MlDsa65>(jwk, input, signature)?,
        "ML-DSA-87" => ml_dsa_verify::<MlDsa87>(jwk, input, signature)?,
        other => return Err(format!("Token algorithm \"{}\" is not one this app can verify (RS256, RS384, RS512, ES256, ML-DSA-44, ML-DSA-65, ML-DSA-87)", other)),
    };
    let kid = jwk.get("kid").and_then(Value::as_str).unwrap_or("").to_string();
    if !valid {
        return Err(format!("The signature does not match the JWKS {} key \"{}\"", alg, kid));
    }
    Ok(Verified { alg, kid })
}

fn same_issuer(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

fn timestamp(seconds: i64) -> String {
    chrono::DateTime::from_timestamp(seconds, 0).map(|time| time.to_rfc3339()).unwrap_or_else(|| seconds.to_string())
}

/// The checks of a token against a JWKS: signature, then issuer and expiry.
pub fn check_token(token: &str, jwks: &Value, issuer: &str, now: i64) -> Vec<CheckResult> {
    let fail = |message: String| CheckResult { passed: false, message };
    let pass = |message: String| CheckResult { passed: true, message };
    let mut checks = vec![match verify_signature(token, jwks) {
        Ok(verified) => pass(format!("Signature verified with the {} key \"{}\"", verified.alg, verified.kid)),
        Err(error) => fail(error),
    }];
    let Ok(parts) = split_jws(token) else {
        return checks;
    };
    checks.push(match parts.payload.get("iss").and_then(Value::as_str) {
        Some(iss) if same_issuer(iss, issuer) => pass(format!("Issuer is \"{}\"", iss)),
        Some(iss) => fail(format!("Issuer is \"{}\", expected \"{}\"", iss, issuer)),
        None => fail("The token has no iss claim".to_string()),
    });
    checks.push(match parts.payload.get("exp").and_then(Value::as_i64) {
        Some(exp) if exp > now => pass(format!("Not expired: valid until {}", timestamp(exp))),
        Some(exp) => fail(format!("Expired at {}", timestamp(exp))),
        None => fail("The token has no exp claim".to_string()),
    });
    checks
}

/// Fetches the issuer's JWKS and checks the token against it. Err(JWKS_UNAVAILABLE) when the
/// issuer advertises no `jwks_uri` or the JWKS cannot be fetched.
pub async fn verify_token(net: &Net, issuer_url: &str, token: &str) -> Result<Vec<CheckResult>, String> {
    if issuer_url.trim().is_empty() {
        return Err(JWKS_UNAVAILABLE.to_string());
    }
    let metadata = discovery::discover(net, "", ResourceKind::Resource, issuer_url)
        .await
        .map_err(|_| JWKS_UNAVAILABLE.to_string())?;
    if metadata.jwks_uri.is_empty() {
        return Err(JWKS_UNAVAILABLE.to_string());
    }
    let jwks = fetch_jwks(net, &metadata.jwks_uri).await.ok_or_else(|| JWKS_UNAVAILABLE.to_string())?;
    let count = jwks["keys"].as_array().map_or(0, Vec::len);
    let mut checks = vec![CheckResult {
        passed: true,
        message: format!("Fetched the JWKS from {} ({} key{})", metadata.jwks_uri, count, if count == 1 { "" } else { "s" }),
    }];
    checks.extend(check_token(token, &jwks, &metadata.issuer_url, chrono::Utc::now().timestamp()));
    Ok(checks)
}

async fn fetch_jwks(net: &Net, url: &str) -> Option<Value> {
    let client = net.client(url, Redirects::Anywhere, FETCH_TIMEOUT).await.ok()?;
    let response = client.send_for(Some(Purpose::Jwks), |client| client.get(url)).await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    let body = net::read_text(response).await.ok()?;
    serde_json::from_str::<Value>(&body).ok().filter(|jwks| jwks.get("keys").is_some_and(Value::is_array))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jws::{b64, test_keys, Algorithm};
    use p256::ecdsa::signature::Signer as _;
    use serde_json::json;

    #[test]
    fn verifies_the_servers_own_tokens_with_each_algorithm() {
        let keys = test_keys::both();
        let jwks = keys.jwks(0);
        for algorithm in [Algorithm::Rs256, Algorithm::MlDsa65] {
            let token = keys.sign(algorithm, "JWT", &json!({ "iss": "https://i.test/", "exp": 2000 })).unwrap();
            let checks = check_token(&token, &jwks, "https://i.test", 1000);
            assert!(checks.iter().all(|check| check.passed), "{:?}", checks.iter().map(|c| &c.message).collect::<Vec<_>>());
            assert!(checks[0].message.contains(algorithm.name()));
        }
    }

    #[test]
    fn reports_issuer_and_expiry_problems_separately_from_the_signature() {
        let keys = test_keys::both();
        let token = keys.sign(Algorithm::MlDsa65, "JWT", &json!({ "iss": "https://other.test", "exp": 10 })).unwrap();
        let checks = check_token(&token, &keys.jwks(0), "https://i.test", 1000);
        assert_eq!(checks.iter().map(|c| c.passed).collect::<Vec<_>>(), [true, false, false]);
        assert!(checks[1].message.contains("expected \"https://i.test\""));
        assert!(checks[2].message.starts_with("Expired at"));
    }

    #[test]
    fn verifies_es256_and_names_missing_keys() {
        let signing = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let point = signing.verifying_key().to_encoded_point(false);
        let jwks = json!({ "keys": [{ "kty": "EC", "crv": "P-256", "kid": "ec1", "x": b64(point.x().unwrap()), "y": b64(point.y().unwrap()) }] });
        let input = format!("{}.{}", b64(br#"{"alg":"ES256","kid":"ec1"}"#), b64(b"{}"));
        let signature: p256::ecdsa::Signature = signing.sign(input.as_bytes());
        let token = format!("{}.{}", input, b64(&signature.to_bytes()));
        assert_eq!(verify_signature(&token, &jwks).unwrap(), Verified { alg: "ES256".into(), kid: "ec1".into() });

        let unknown = format!("{}.{}.{}", b64(br#"{"alg":"ES256","kid":"gone"}"#), b64(b"{}"), b64(&signature.to_bytes()));
        assert!(verify_signature(&unknown, &jwks).unwrap_err().contains("no ES256 key with kid \"gone\""));
        let forged = format!("{}.{}.{}", b64(br#"{"alg":"ES256","kid":"ec1"}"#), b64(br#"{"a":1}"#), b64(&signature.to_bytes()));
        assert!(verify_signature(&forged, &jwks).unwrap_err().contains("does not match"));
    }

    #[test]
    fn refuses_shared_secret_and_unknown_algorithms() {
        let hs256 = format!("{}.{}.{}", b64(br#"{"alg":"HS256"}"#), b64(b"{}"), b64(b"sig"));
        assert!(verify_signature(&hs256, &json!({ "keys": [] })).unwrap_err().contains("no public key"));
        let other = format!("{}.{}.{}", b64(br#"{"alg":"EdDSA","kid":"k"}"#), b64(b"{}"), b64(b"sig"));
        let jwks = json!({ "keys": [{ "kty": "OKP", "kid": "k" }] });
        assert!(verify_signature(&other, &jwks).unwrap_err().contains("not one this app can verify"));
    }
}
