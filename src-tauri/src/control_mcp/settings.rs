// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The saved settings of the control MCP server, and its access key. Only the key's hash is
//! stored.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth_client::CALLBACK_PORT;
use crate::auth_server;

/// Below the range operating systems hand out to outgoing connections, and away from the
/// callback port, the Vite port and the OAuth servers' ports from 9500 up.
pub const DEFAULT_PORT: u16 = 5767;
pub const MIN_PORT: u16 = 1024;

pub type KeyHash = [u8; 32];

/// What AI tools may do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum AccessMode {
    #[default]
    ReadOnly,
    FullControl,
}

impl AccessMode {
    fn as_str(self) -> &'static str {
        match self {
            AccessMode::ReadOnly => "read_only",
            AccessMode::FullControl => "full_control",
        }
    }

    fn from_db(value: &str) -> Self {
        if value == "full_control" { AccessMode::FullControl } else { AccessMode::ReadOnly }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Settings {
    pub enabled: bool,
    pub port: u16,
    /// None until the first key is made.
    pub key_hash: Option<KeyHash>,
    pub access_mode: AccessMode,
}

impl Default for Settings {
    fn default() -> Self {
        Self { enabled: false, port: DEFAULT_PORT, key_hash: None, access_mode: AccessMode::ReadOnly }
    }
}

pub fn load(conn: &Connection) -> Result<Settings, String> {
    let row = conn
        .query_row("SELECT enabled, port, key_hash, access_mode FROM control_mcp_settings WHERE id = 1", [], |row| {
            Ok((row.get::<_, i64>(0)? != 0, row.get::<_, u16>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?))
        })
        .optional()
        .map_err(|e| e.to_string())?;
    Ok(row.map_or_else(Settings::default, |(enabled, port, hash, mode)| Settings {
        enabled,
        port,
        key_hash: STANDARD.decode(hash).ok().and_then(|bytes| bytes.try_into().ok()),
        access_mode: AccessMode::from_db(&mode),
    }))
}

pub fn save(conn: &Connection, settings: &Settings) -> Result<(), String> {
    let hash = settings.key_hash.map(|hash| STANDARD.encode(hash)).unwrap_or_default();
    conn.execute(
        "INSERT INTO control_mcp_settings (id, enabled, port, key_hash, access_mode) VALUES (1, ?1, ?2, ?3, ?4)
         ON CONFLICT (id) DO UPDATE SET enabled = ?1, port = ?2, key_hash = ?3, access_mode = ?4",
        rusqlite::params![settings.enabled, settings.port, hash, settings.access_mode.as_str()],
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/// For the port of a new server: the control MCP server needs its port while it is turned on.
pub fn check_not_control_port(conn: &Connection, port: u16) -> Result<(), String> {
    let settings = load(conn)?;
    if settings.enabled && settings.port == port {
        return Err(format!("Port {} is used by the MCP server for AI tools. Choose another port, or change that one in the settings menu.", port));
    }
    Ok(())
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
        assert_eq!(load(&conn).unwrap(), Settings::default());
        let saved = Settings { enabled: true, port: 6001, key_hash: Some(hash_key("k")), access_mode: AccessMode::FullControl };
        save(&conn, &saved).unwrap();
        save(&conn, &saved).unwrap();
        assert_eq!(load(&conn).unwrap(), saved);
    }

    #[test]
    fn an_unknown_access_mode_counts_as_read_only() {
        let conn = open_test_connection();
        assert_eq!(load(&conn).unwrap().access_mode, AccessMode::ReadOnly);
        for mode in ["", "full", "FULL_CONTROL"] {
            conn.execute("INSERT OR REPLACE INTO control_mcp_settings VALUES (1, 1, 6001, '', ?1)", [mode]).unwrap();
            assert_eq!(load(&conn).unwrap().access_mode, AccessMode::ReadOnly);
        }
    }

    #[test]
    fn new_servers_keep_off_the_control_port_while_it_is_turned_on() {
        let conn = open_test_connection();
        assert!(check_not_control_port(&conn, DEFAULT_PORT).is_ok());
        save(&conn, &Settings { enabled: true, ..Settings::default() }).unwrap();
        assert!(check_not_control_port(&conn, DEFAULT_PORT).is_err());
        assert!(check_not_control_port(&conn, DEFAULT_PORT + 1).is_ok());
    }

    #[test]
    fn an_unreadable_key_hash_counts_as_no_key() {
        let conn = open_test_connection();
        for hash in ["", "short", "####"] {
            conn.execute("INSERT OR REPLACE INTO control_mcp_settings VALUES (1, 1, 6001, ?1, 'read_only')", [hash]).unwrap();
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
