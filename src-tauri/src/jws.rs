// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! Asymmetric signing for OpenID Connect servers: RS256 and ML-DSA-65 key pairs, JWS compact
//! serialization, and the JWK Set (RFC 7517) that publishes the public keys. ML-DSA follows
//! the JOSE draft for it (draft-ietf-cose-dilithium): key type `AKP` with the encoded public
//! key in `pub`, signed as pure ML-DSA with an empty context. A server's keys live in memory only;
//! a client's `ClientKey` is saved as a PKCS#8 PEM.
//!
//! A `KeyRing` signs with its current keys. Rotating replaces them and keeps the old ones,
//! published and accepted, until the tokens they signed have expired.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ml_dsa::{Keypair as _, MlDsa65, Signer as _, Verifier as _};
use rand::RngCore;
use rsa::pkcs1v15;
use rsa::signature::{SignatureEncoding, Signer, Verifier};
use rsa::traits::PublicKeyParts;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::RwLock;

const RSA_BITS: usize = 2048;

/// Retired key sets kept at most; older ones leave the JWKS early.
const MAX_RETIRED: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Rs256,
    MlDsa65,
}

impl Algorithm {
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Rs256 => "RS256",
            Algorithm::MlDsa65 => "ML-DSA-65",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "RS256" => Some(Algorithm::Rs256),
            "ML-DSA-65" => Some(Algorithm::MlDsa65),
            _ => None,
        }
    }
}

enum KeyPair {
    Rsa {
        signing: Box<pkcs1v15::SigningKey<Sha256>>,
        verifying: Box<pkcs1v15::VerifyingKey<Sha256>>,
        public: Box<rsa::RsaPublicKey>,
        kid: String,
    },
    MlDsa {
        signing: Box<ml_dsa::SigningKey<MlDsa65>>,
        verifying: Box<ml_dsa::VerifyingKey<MlDsa65>>,
        kid: String,
    },
}

pub(crate) fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// RFC 7638 thumbprint of the required members, which `members` lists in lexicographic order.
fn thumbprint(members: &Value) -> String {
    b64(&Sha256::digest(members.to_string().as_bytes()))
}

impl KeyPair {
    fn generate(algorithm: Algorithm) -> Result<Self, String> {
        match algorithm {
            Algorithm::Rs256 => {
                let private = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), RSA_BITS)
                    .map_err(|e| format!("Failed to generate an RSA key: {}", e))?;
                Ok(Self::from_rsa(private))
            }
            Algorithm::MlDsa65 => {
                let mut seed = ml_dsa::Seed::default();
                rand::thread_rng().fill_bytes(&mut seed[..]);
                Ok(Self::from_ml_dsa(ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed)))
            }
        }
    }

    fn from_rsa(private: rsa::RsaPrivateKey) -> Self {
        let public = private.to_public_key();
        let kid = thumbprint(&json!({
            "e": b64(&public.e().to_bytes_be()),
            "kty": "RSA",
            "n": b64(&public.n().to_bytes_be()),
        }));
        KeyPair::Rsa {
            signing: Box::new(pkcs1v15::SigningKey::new(private)),
            verifying: Box::new(pkcs1v15::VerifyingKey::new(public.clone())),
            public: Box::new(public),
            kid,
        }
    }

    fn from_ml_dsa(signing: ml_dsa::SigningKey<MlDsa65>) -> Self {
        let verifying = signing.verifying_key();
        let kid = thumbprint(&json!({
            "alg": Algorithm::MlDsa65.name(),
            "kty": "AKP",
            "pub": b64(&verifying.encode()),
        }));
        KeyPair::MlDsa { signing: Box::new(signing), verifying: Box::new(verifying), kid }
    }

    /// A compact JWS of `claims` with `alg`, `typ` and `kid` in its header.
    fn compact(&self, typ: &str, claims: &Value) -> String {
        let header = json!({ "alg": self.algorithm().name(), "typ": typ, "kid": self.kid() });
        let input = format!("{}.{}", b64(header.to_string().as_bytes()), b64(claims.to_string().as_bytes()));
        let signature = self.sign(input.as_bytes());
        format!("{}.{}", input, b64(&signature))
    }

    fn algorithm(&self) -> Algorithm {
        match self {
            KeyPair::Rsa { .. } => Algorithm::Rs256,
            KeyPair::MlDsa { .. } => Algorithm::MlDsa65,
        }
    }

    fn kid(&self) -> &str {
        match self {
            KeyPair::Rsa { kid, .. } | KeyPair::MlDsa { kid, .. } => kid,
        }
    }

    fn sign(&self, input: &[u8]) -> Vec<u8> {
        match self {
            KeyPair::Rsa { signing, .. } => signing.sign(input).to_vec(),
            KeyPair::MlDsa { signing, .. } => signing.sign(input).encode().to_vec(),
        }
    }

    fn verify(&self, input: &[u8], signature: &[u8]) -> bool {
        match self {
            KeyPair::Rsa { verifying, .. } => {
                pkcs1v15::Signature::try_from(signature).is_ok_and(|sig| verifying.verify(input, &sig).is_ok())
            }
            KeyPair::MlDsa { verifying, .. } => {
                ml_dsa::Signature::<MlDsa65>::try_from(signature).is_ok_and(|sig| verifying.verify(input, &sig).is_ok())
            }
        }
    }

    fn jwk(&self) -> Value {
        match self {
            KeyPair::Rsa { public, kid, .. } => json!({
                "kty": "RSA",
                "use": "sig",
                "alg": Algorithm::Rs256.name(),
                "kid": kid,
                "n": b64(&public.n().to_bytes_be()),
                "e": b64(&public.e().to_bytes_be()),
            }),
            KeyPair::MlDsa { verifying, kid, .. } => json!({
                "kty": "AKP",
                "use": "sig",
                "alg": Algorithm::MlDsa65.name(),
                "kid": kid,
                "pub": b64(&verifying.encode()),
            }),
        }
    }
}

/// One published key, as the server card lists it.
#[derive(Clone, Debug, PartialEq, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct PublishedKey {
    pub kid: String,
    pub alg: String,
    /// Unix seconds when a retired key leaves the JWKS; None for a key that signs new tokens.
    pub retired_until: Option<i64>,
}

struct Ring {
    current: Vec<KeyPair>,
    /// Newest first, each with the time it leaves the JWKS.
    retired: Vec<(Vec<KeyPair>, i64)>,
}

impl Ring {
    /// Current keys, then the retired ones that are still published.
    fn live(&self, now: i64) -> impl Iterator<Item = (&KeyPair, Option<i64>)> {
        let current = self.current.iter().map(|key| (key, None));
        let retired = self
            .retired
            .iter()
            .filter(move |(_, until)| *until > now)
            .flat_map(|(keys, until)| keys.iter().map(move |key| (key, Some(*until))));
        current.chain(retired)
    }
}

/// The key pairs of one running server: one per enabled algorithm, plus retired ones.
pub struct KeyRing {
    algorithms: Vec<Algorithm>,
    ring: RwLock<Ring>,
}

fn generate_set(algorithms: &[Algorithm]) -> Result<Vec<KeyPair>, String> {
    algorithms.iter().map(|algorithm| KeyPair::generate(*algorithm)).collect()
}

impl KeyRing {
    pub fn generate(rsa: bool, ml_dsa: bool) -> Result<Self, String> {
        let algorithms: Vec<Algorithm> = [(rsa, Algorithm::Rs256), (ml_dsa, Algorithm::MlDsa65)]
            .into_iter()
            .filter_map(|(on, algorithm)| on.then_some(algorithm))
            .collect();
        if algorithms.is_empty() {
            return Err("An OpenID Connect server needs at least one signing algorithm".to_string());
        }
        let current = generate_set(&algorithms)?;
        Ok(KeyRing { algorithms, ring: RwLock::new(Ring { current, retired: Vec::new() }) })
    }

    /// In JWKS order: RS256, then ML-DSA-65.
    pub fn algorithms(&self) -> &[Algorithm] {
        &self.algorithms
    }

    pub fn has(&self, algorithm: Algorithm) -> bool {
        self.algorithms.contains(&algorithm)
    }

    pub fn algorithm_names(&self) -> String {
        self.algorithms.iter().map(|a| a.name()).collect::<Vec<_>>().join(", ")
    }

    /// The algorithm a client asked for (`id_token_signed_response_alg`) when this ring has its
    /// key, else RS256 when present, else ML-DSA-65.
    pub fn choose(&self, requested: Option<&str>) -> Algorithm {
        requested
            .and_then(Algorithm::from_name)
            .filter(|alg| self.has(*alg))
            .unwrap_or(self.algorithms[0])
    }

    /// Replaces the signing keys with new ones. The old keys stay published, and tokens they
    /// signed stay valid, until `retire_until` (Unix seconds).
    pub fn rotate(&self, now: i64, retire_until: i64) -> Result<(), String> {
        // Generated before the lock: an RSA key takes a moment, and requests keep being served.
        let fresh = generate_set(&self.algorithms)?;
        let mut ring = self.ring.write().map_err(|_| "The key ring is unavailable".to_string())?;
        let old = std::mem::replace(&mut ring.current, fresh);
        ring.retired.retain(|(_, until)| *until > now);
        ring.retired.insert(0, (old, retire_until));
        ring.retired.truncate(MAX_RETIRED);
        Ok(())
    }

    /// A compact JWS of `claims` with `alg`, `typ` and `kid` in its header, signed with the
    /// current key for `algorithm`.
    pub fn sign(&self, algorithm: Algorithm, typ: &str, claims: &Value) -> Result<String, String> {
        let ring = self.ring.read().map_err(|_| "The key ring is unavailable".to_string())?;
        let key = ring
            .current
            .iter()
            .find(|key| key.algorithm() == algorithm)
            .ok_or_else(|| format!("This server has no {} key", algorithm.name()))?;
        Ok(key.compact(typ, claims))
    }

    /// Checks the signature of a compact JWS against the published keys and returns its header
    /// and payload. Errors say what is wrong in words a person can act on.
    pub fn verify(&self, token: &str, now: i64) -> Result<(Value, Value), String> {
        let parts = split_jws(token)?;
        let alg = parts.header.get("alg").and_then(Value::as_str).unwrap_or("");
        let Some(algorithm) = Algorithm::from_name(alg).filter(|a| self.has(*a)) else {
            return Err(format!("Token is signed with \"{}\", but this server signs with {}", alg, self.algorithm_names()));
        };
        let kid = parts.header.get("kid").and_then(Value::as_str).unwrap_or("");
        let ring = self.ring.read().map_err(|_| "The key ring is unavailable".to_string())?;
        let Some((key, _)) = ring.live(now).find(|(key, _)| key.kid() == kid && key.algorithm() == algorithm) else {
            return Err(format!(
                "Token key ID \"{}\" is not in this server's JWKS. Keys change each time the server starts or its keys are rotated, and a rotated key leaves the JWKS once the tokens it signed have expired: get a new token.",
                kid
            ));
        };
        if !key.verify(parts.signing_input.as_bytes(), &parts.signature) {
            return Err(format!("Token signature is not valid for this server's {} key \"{}\"", algorithm.name(), kid));
        }
        Ok((parts.header, parts.payload))
    }

    /// The public keys as an RFC 7517 JWK Set, current keys first.
    pub fn jwks(&self, now: i64) -> Value {
        let keys: Vec<Value> = match self.ring.read() {
            Ok(ring) => ring.live(now).map(|(key, _)| key.jwk()).collect(),
            Err(_) => Vec::new(),
        };
        json!({ "keys": keys })
    }

    pub fn published(&self, now: i64) -> Vec<PublishedKey> {
        match self.ring.read() {
            Ok(ring) => ring
                .live(now)
                .map(|(key, until)| PublishedKey { kid: key.kid().to_string(), alg: key.algorithm().name().to_string(), retired_until: until })
                .collect(),
            Err(_) => Vec::new(),
        }
    }
}

/// A client's own key pair for `private_key_jwt`. Unlike a server's keys it is saved, as a
/// PKCS#8 PEM, because servers keep its public key.
pub struct ClientKey(KeyPair);

/// RSA keys shorter than this are refused on import.
const MIN_RSA_BITS: usize = 2048;

impl ClientKey {
    pub fn generate(algorithm: Algorithm) -> Result<Self, String> {
        KeyPair::generate(algorithm).map(ClientKey)
    }

    /// Reads an unencrypted PKCS#8 PEM (`PRIVATE KEY`) holding an RSA or ML-DSA-65 key, or a
    /// PKCS#1 PEM (`RSA PRIVATE KEY`).
    pub fn from_pem(pem: &str) -> Result<Self, String> {
        use ml_dsa::pkcs8::DecodePrivateKey as _;
        use rsa::pkcs1::DecodeRsaPrivateKey as _;
        use rsa::pkcs8::DecodePrivateKey as _;

        let (label, der) = decode_pem(pem)?;
        let rsa = match label.as_str() {
            "PRIVATE KEY" => match rsa::RsaPrivateKey::from_pkcs8_der(&der) {
                Ok(key) => key,
                Err(_) => {
                    let signing = ml_dsa::SigningKey::<MlDsa65>::from_pkcs8_der(&der).map_err(|_| {
                        "The PEM holds a private key that is neither RSA nor ML-DSA-65".to_string()
                    })?;
                    return Ok(ClientKey(KeyPair::from_ml_dsa(signing)));
                }
            },
            "RSA PRIVATE KEY" => rsa::RsaPrivateKey::from_pkcs1_der(&der).map_err(|e| format!("The RSA private key cannot be read: {}", e))?,
            "ENCRYPTED PRIVATE KEY" => {
                return Err("The private key is encrypted. Remove the passphrase first, for example with: openssl pkcs8 -in key.pem -nocrypt -out plain.pem".to_string());
            }
            other => return Err(format!("The PEM holds a \"{}\", not a private key (expected \"PRIVATE KEY\" or \"RSA PRIVATE KEY\")", other)),
        };
        let bits = rsa.size() * 8;
        if bits < MIN_RSA_BITS {
            return Err(format!("The RSA key has {} bits; at least {} are needed", bits, MIN_RSA_BITS));
        }
        Ok(ClientKey(KeyPair::from_rsa(rsa)))
    }

    /// The private key as a PKCS#8 PEM.
    pub fn to_pem(&self) -> Result<String, String> {
        use ml_dsa::pkcs8::EncodePrivateKey as _;
        use rsa::pkcs8::EncodePrivateKey as _;
        let der = match &self.0 {
            KeyPair::Rsa { signing, .. } => {
                let private: &rsa::RsaPrivateKey = signing.as_ref().as_ref();
                private.to_pkcs8_der().map_err(|e| e.to_string())?.as_bytes().to_vec()
            }
            KeyPair::MlDsa { signing, .. } => signing.to_pkcs8_der().map_err(|e| e.to_string())?.as_bytes().to_vec(),
        };
        Ok(encode_pem("PRIVATE KEY", &der))
    }

    pub fn algorithm(&self) -> Algorithm {
        self.0.algorithm()
    }

    /// The public key as a JWK Set.
    pub fn jwks(&self) -> Value {
        json!({ "keys": [self.0.jwk()] })
    }

    pub fn sign(&self, claims: &Value) -> String {
        self.0.compact("JWT", claims)
    }
}

fn decode_pem(pem: &str) -> Result<(String, Vec<u8>), String> {
    let text = pem.trim();
    let first = text.lines().next().unwrap_or_default().trim();
    let label = first
        .strip_prefix("-----BEGIN ")
        .and_then(|rest| rest.strip_suffix("-----"))
        .ok_or_else(|| "Not a PEM: it must start with a -----BEGIN ...----- line".to_string())?
        .to_string();
    let end = format!("-----END {}-----", label);
    let body: String = text
        .lines()
        .skip(1)
        .take_while(|line| line.trim() != end)
        .filter(|line| !line.contains(':'))
        .collect::<Vec<_>>()
        .concat();
    if !text.lines().any(|line| line.trim() == end) {
        return Err(format!("The PEM has no {} line", end));
    }
    let der = base64::engine::general_purpose::STANDARD
        .decode(body.split_whitespace().collect::<String>())
        .map_err(|_| "The PEM body is not valid base64".to_string())?;
    Ok((label, der))
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = body.as_bytes().chunks(64).map(|chunk| std::str::from_utf8(chunk).unwrap_or_default()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// The parts of a compact JWS, with header and payload decoded.
pub(crate) struct JwsParts {
    pub header: Value,
    pub payload: Value,
    /// `header.payload` as sent, which the signature covers
    pub signing_input: String,
    pub signature: Vec<u8>,
}

pub(crate) fn split_jws(token: &str) -> Result<JwsParts, String> {
    let parts: Vec<&str> = token.split('.').collect();
    let [header, payload, signature] = parts[..] else {
        return Err("Token is not a JWT: it must have three dot-separated parts".to_string());
    };
    let decode_json = |part: &str, what: &str| {
        URL_SAFE_NO_PAD
            .decode(part)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .filter(Value::is_object)
            .ok_or_else(|| format!("Token {} is not base64url-encoded JSON", what))
    };
    Ok(JwsParts {
        header: decode_json(header, "header")?,
        payload: decode_json(payload, "payload")?,
        signing_input: format!("{}.{}", header, payload),
        signature: URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| "Token signature is not base64url-encoded".to_string())?,
    })
}

/// A key ring shared by tests, because RSA key generation is slow in debug builds. Tests that
/// rotate keys make their own.
#[cfg(test)]
pub(crate) mod test_keys {
    use super::KeyRing;
    use std::sync::{Arc, OnceLock};

    pub fn both() -> Arc<KeyRing> {
        static KEYS: OnceLock<Arc<KeyRing>> = OnceLock::new();
        Arc::clone(KEYS.get_or_init(|| Arc::new(KeyRing::generate(true, true).unwrap())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_000_000;

    #[test]
    fn client_keys_survive_a_pem_round_trip_and_sign_verifiably() {
        for algorithm in [Algorithm::Rs256, Algorithm::MlDsa65] {
            let key = ClientKey::generate(algorithm).unwrap();
            let pem = key.to_pem().unwrap();
            assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"), "{pem}");
            let loaded = ClientKey::from_pem(&pem).unwrap();
            assert_eq!((loaded.algorithm(), loaded.jwks()), (algorithm, key.jwks()));
            let token = loaded.sign(&json!({ "sub": "c" }));
            let verified = crate::jwks_verify::verify_signature(&token, &key.jwks()).unwrap();
            assert_eq!(verified.alg, algorithm.name());
        }
    }

    #[test]
    fn client_keys_also_load_from_pkcs1_and_refuse_the_unusable() {
        use rsa::pkcs1::EncodeRsaPrivateKey as _;
        let rsa = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
        let pkcs1 = encode_pem("RSA PRIVATE KEY", rsa.to_pkcs1_der().unwrap().as_bytes());
        assert_eq!(ClientKey::from_pem(&pkcs1).unwrap().algorithm(), Algorithm::Rs256);

        let small = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 1024).unwrap();
        let small = encode_pem("RSA PRIVATE KEY", small.to_pkcs1_der().unwrap().as_bytes());
        assert!(ClientKey::from_pem(&small).err().unwrap().contains("at least 2048"));

        let encrypted = encode_pem("ENCRYPTED PRIVATE KEY", b"x");
        assert!(ClientKey::from_pem(&encrypted).err().unwrap().contains("encrypted"));
        assert!(ClientKey::from_pem(&encode_pem("CERTIFICATE", b"x")).err().unwrap().contains("not a private key"));
        assert!(ClientKey::from_pem(&encode_pem("PRIVATE KEY", b"junk")).err().unwrap().contains("neither RSA nor ML-DSA-65"));
        assert!(ClientKey::from_pem("hello").err().unwrap().contains("Not a PEM"));
        assert!(ClientKey::from_pem("-----BEGIN PRIVATE KEY-----\nAAAA").err().unwrap().contains("no -----END"));
    }

    fn keys() -> std::sync::Arc<KeyRing> {
        test_keys::both()
    }

    #[test]
    fn signs_and_verifies_with_each_algorithm() {
        let claims = json!({ "sub": "alice" });
        for algorithm in [Algorithm::Rs256, Algorithm::MlDsa65] {
            let token = keys().sign(algorithm, "at+jwt", &claims).unwrap();
            let (header, payload) = keys().verify(&token, NOW).unwrap();
            assert_eq!(header["alg"], algorithm.name());
            assert_eq!(header["typ"], "at+jwt");
            assert_eq!(payload, claims);
        }
    }

    #[test]
    fn rejects_tampered_tokens_and_unknown_keys() {
        let token = keys().sign(Algorithm::MlDsa65, "JWT", &json!({ "sub": "a" })).unwrap();
        let (head, rest) = token.split_once('.').unwrap();
        let (_, signature) = rest.split_once('.').unwrap();
        let forged = format!("{}.{}.{}", head, b64(br#"{"sub":"b"}"#), signature);
        assert!(keys().verify(&forged, NOW).unwrap_err().contains("not valid"));

        let other = KeyRing::generate(false, true).unwrap();
        let foreign = other.sign(Algorithm::MlDsa65, "JWT", &json!({})).unwrap();
        assert!(keys().verify(&foreign, NOW).unwrap_err().contains("is not in this server's JWKS"));

        let rs256 = keys().sign(Algorithm::Rs256, "JWT", &json!({})).unwrap();
        assert!(other.verify(&rs256, NOW).unwrap_err().contains("signs with ML-DSA-65"));
        assert!(keys().verify("a.b", NOW).is_err());
    }

    #[test]
    fn hmac_tokens_are_refused_by_name() {
        let hs256 = jsonwebtoken::encode(
            &jsonwebtoken::Header::default(),
            &json!({ "sub": "a" }),
            &jsonwebtoken::EncodingKey::from_secret(b"secret"),
        )
        .unwrap();
        assert_eq!(
            keys().verify(&hs256, NOW).unwrap_err(),
            "Token is signed with \"HS256\", but this server signs with RS256, ML-DSA-65"
        );
    }

    #[test]
    fn choose_prefers_the_requested_algorithm_then_rs256() {
        let keys = keys();
        assert_eq!(keys.choose(Some("ML-DSA-65")), Algorithm::MlDsa65);
        assert_eq!(keys.choose(Some("RS256")), Algorithm::Rs256);
        assert_eq!(keys.choose(Some("ES256")), Algorithm::Rs256);
        assert_eq!(keys.choose(None), Algorithm::Rs256);
        let ml_dsa_only = KeyRing::generate(false, true).unwrap();
        assert_eq!(ml_dsa_only.choose(Some("RS256")), Algorithm::MlDsa65);
        assert!(KeyRing::generate(false, false).is_err());
    }

    #[test]
    fn jwks_publishes_each_public_key_under_its_thumbprint() {
        let keys = keys();
        let jwks = keys.jwks(NOW);
        let published = jwks["keys"].as_array().unwrap();
        assert_eq!(published.len(), 2);
        let rsa = &published[0];
        assert_eq!((rsa["kty"].as_str(), rsa["alg"].as_str()), (Some("RSA"), Some("RS256")));
        assert_eq!(rsa["e"], "AQAB");
        assert!(rsa.get("d").is_none());

        let ml_dsa = &published[1];
        assert_eq!((ml_dsa["kty"].as_str(), ml_dsa["alg"].as_str()), (Some("AKP"), Some("ML-DSA-65")));
        assert!(ml_dsa.get("priv").is_none());
        let expected_kid = thumbprint(&json!({ "alg": "ML-DSA-65", "kty": "AKP", "pub": ml_dsa["pub"] }));
        assert_eq!(ml_dsa["kid"], expected_kid);

        // A verifier holding only the JWKS can check a token.
        let token = keys.sign(Algorithm::MlDsa65, "JWT", &json!({ "sub": "a" })).unwrap();
        assert_eq!(crate::jwks_verify::verify_signature(&token, &jwks).unwrap().alg, "ML-DSA-65");
    }

    #[test]
    fn rotation_keeps_old_keys_published_and_valid_until_they_retire() {
        let ring = KeyRing::generate(false, true).unwrap();
        let old = ring.sign(Algorithm::MlDsa65, "JWT", &json!({})).unwrap();
        let old_kid = ring.published(NOW)[0].kid.clone();

        ring.rotate(NOW, NOW + 100).unwrap();
        let published = ring.published(NOW);
        assert_eq!(published.len(), 2);
        assert_eq!(published[0].retired_until, None);
        assert_ne!(published[0].kid, old_kid);
        assert_eq!((published[1].kid.as_str(), published[1].retired_until), (old_kid.as_str(), Some(NOW + 100)));

        let new = ring.sign(Algorithm::MlDsa65, "JWT", &json!({})).unwrap();
        assert!(ring.verify(&new, NOW).is_ok());
        assert!(ring.verify(&old, NOW + 99).is_ok());
        assert!(ring.verify(&old, NOW + 100).unwrap_err().contains("not in this server's JWKS"));
        assert_eq!(ring.jwks(NOW + 100)["keys"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn rotation_keeps_a_bounded_number_of_retired_keys() {
        let ring = KeyRing::generate(false, true).unwrap();
        for _ in 0..MAX_RETIRED + 3 {
            ring.rotate(NOW, NOW + 100).unwrap();
        }
        assert_eq!(ring.published(NOW).len(), MAX_RETIRED + 1);
    }
}
