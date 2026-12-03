// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The saved settings of the control MCP server, and its access key. Only the key's hash is
//! stored.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::auth_client::CALLBACK_PORT;
use crate::auth_server;

/// Below the range operating systems hand out to outgoing connections, and away from the
/// callback port, the Vite port and the OAuth servers' ports from 9500 up.
pub const DEFAULT_PORT: u16 = 5767;
const MIN_PORT: u16 = 1024;

pub type KeyHash = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Settings {
    pub enabled: bool,
    pub port: u16,
    /// None until the first key is made.
    pub key_hash: Option<KeyHash>,
}

impl Default for Settings {
    fn default() -> Self {
        Self { enabled: false, port: DEFAULT_PORT, key_hash: None }
    }
}

pub fn load(conn: &Connection) -> Result<Settings, String> {
    let row = conn
        .query_row("SELECT enabled, port, key_hash FROM control_mcp_settings WHERE id = 1", [], |row| {
            Ok((row.get::<_, i64>(0)? != 0, row.get::<_, u16>(1)?, row.get::<_, String>(2)?))
        })
        .optional()
        .map_err(|e| e.to_string())?;
    Ok(row.map_or_else(Settings::default, |(enabled, port, hash)| Settings {
        enabled,
        port,
        key_hash: STANDARD.decode(hash).ok().and_then(|bytes| bytes.try_into().ok()),
    }))
}

pub fn save(conn: &Connection, settings: &Settings) -> Result<(), String> {
    let hash = settings.key_hash.map(|hash| STANDARD.encode(hash)).unwrap_or_default();
    conn.execute(
        "INSERT INTO control_mcp_settings (id, enabled, port, key_hash) VALUES (1, ?1, ?2, ?3)
         ON CONFLICT (id) DO UPDATE SET enabled = ?1, port = ?2, key_hash = ?3",
        rusqlite::params![settings.enabled, settings.port, hash],
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

pub fn check_port(conn: &Connection, port: u16) -> Result<(), String> {
    if port < MIN_PORT {
        return Err(format!("Port must be between {} and {}", MIN_PORT, u16::MAX));
    }
    if port == CALLBACK_PORT {
        return Err(format!("Port {} is used for login callbacks", port));
    }
    match auth_server::server_name_on_port(conn, port)? {
        Some(name) => Err(format!("Port {} belongs to the server \"{}\"", port, name)),
        None => Ok(()),
    }
}

/// 256 random bits behind a prefix that makes the key recognizable to secret scanners.
pub fn generate_key() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("odt_{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// The key has full entropy, so an unsalted fast hash cannot be reversed.
pub fn hash_key(key: &str) -> KeyHash {
    Sha256::digest(key.as_bytes()).into()
}

/// Takes the same time wherever the hashes differ.
pub fn same_hash(a: &KeyHash, b: &KeyHash) -> bool {
    let difference = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(difference) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::open_test_connection;

    #[test]
    fn settings_default_to_off_and_survive_saving() {
        let conn = open_test_connection();
        assert_eq!(load(&conn).unwrap(), Settings { enabled: false, port: DEFAULT_PORT, key_hash: None });
        let saved = Settings { enabled: true, port: 6001, key_hash: Some(hash_key("k")) };
        save(&conn, &saved).unwrap();
        save(&conn, &saved).unwrap();
        assert_eq!(load(&conn).unwrap(), saved);
    }

    #[test]
    fn an_unreadable_key_hash_counts_as_no_key() {
        let conn = open_test_connection();
        for hash in ["", "short", "####"] {
            conn.execute("INSERT OR REPLACE INTO control_mcp_settings VALUES (1, 1, 6001, ?1)", [hash]).unwrap();
            assert_eq!(load(&conn).unwrap().key_hash, None);
        }
    }

    #[test]
    fn keys_are_long_unique_and_matched_by_hash() {
        let (a, b) = (generate_key(), generate_key());
        assert_ne!(a, b);
        assert_eq!(URL_SAFE_NO_PAD.decode(a.strip_prefix("odt_").unwrap()).unwrap().len(), 32);
        assert!(same_hash(&hash_key(&a), &hash_key(&a)));
        assert!(!same_hash(&hash_key(&a), &hash_key(&b)));
    }

    #[test]
    fn ports_in_use_by_the_app_are_refused() {
        let conn = open_test_connection();
        auth_server::create(&conn, "local", "http://localhost:9500", "http://localhost:9500/token").unwrap();
        assert!(check_port(&conn, 80).is_err());
        assert!(check_port(&conn, CALLBACK_PORT).is_err());
        assert_eq!(check_port(&conn, 9500).unwrap_err(), "Port 9500 belongs to the server \"local\"");
        assert!(check_port(&conn, DEFAULT_PORT).is_ok());
    }
}
