// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! Size limits for what callers of an OAuth server can make the app store or keep in memory.
//! A server's port may be reachable from outside the machine (through a tunnel, for example),
//! and its callers need no credentials, so everything an unauthenticated request can write
//! is bounded. The values are far above what a real OAuth client sends.

use std::collections::HashMap;

/// Largest request body any OAuth server endpoint reads; a bigger one is answered with 413.
pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;

/// `client_id`, which is a URL for metadata document clients.
pub const MAX_CLIENT_ID_CHARS: usize = 2000;
pub const MAX_REDIRECT_URI_CHARS: usize = 2000;
pub const MAX_REDIRECT_URIS: usize = 20;
pub const MAX_SCOPE_CHARS: usize = 2000;
pub const MAX_STATE_CHARS: usize = 2000;
pub const MAX_NONCE_CHARS: usize = 512;
/// RFC 7636 allows 43 to 128 characters for the verifier, and the challenge is as long as its encoding.
pub const MAX_CODE_CHALLENGE_CHARS: usize = 256;
pub const MAX_CODE_CHALLENGE_METHOD_CHARS: usize = 32;
/// `id_token_signed_response_alg` at registration.
pub const MAX_ALGORITHM_CHARS: usize = 64;

pub const MAX_USERNAME_CHARS: usize = 256;
pub const MAX_PASSWORD_CHARS: usize = 1024;
pub const MAX_USER_DATA_CHARS: usize = 10_000;

/// Clients registered through `POST /register`, per server. Clients added in the app do not count.
pub const MAX_DYNAMIC_CLIENTS_PER_SERVER: usize = 500;
/// Users created from the login page, per server. Users added in the app do not count.
pub const MAX_SELF_REGISTERED_USERS_PER_SERVER: usize = 500;

/// Entries in each server's in-memory stores. Past these the expired entries go first, then the
/// ones that would expire soonest.
pub const MAX_AUTH_CODES: usize = 5_000;
pub const MAX_REFRESH_TOKENS: usize = 5_000;
pub const MAX_CIMD_CACHE_ENTRIES: usize = 1_000;

/// An explanation of which limit a value broke, for error responses and pages. The value itself
/// is never echoed, so the message stays short and safe to show.
pub fn too_long(field: &str, limit: usize) -> String {
    format!("{field} is longer than the {limit} characters this server accepts")
}

/// Whether `value` has more than `limit` characters.
pub fn exceeds(value: &str, limit: usize) -> bool {
    value.chars().nth(limit).is_some()
}

/// Makes room for one more entry in `entries`: drops the expired ones, then, while the map is
/// still full, the one that expires first. Entries of one kind live equally long, so that is
/// the oldest.
pub fn make_room<V, T: Ord + Copy>(
    entries: &mut HashMap<String, V>,
    max_entries: usize,
    now: T,
    expires_at: impl Fn(&V) -> T,
) {
    entries.retain(|_, entry| expires_at(entry) > now);
    if entries.len() < max_entries {
        return;
    }
    let mut by_expiry: Vec<(T, String)> = entries.iter().map(|(key, entry)| (expires_at(entry), key.clone())).collect();
    by_expiry.sort();
    let surplus = entries.len() + 1 - max_entries;
    for (_, key) in by_expiry.into_iter().take(surplus) {
        entries.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: &[(&str, i64)]) -> HashMap<String, i64> {
        entries.iter().map(|(key, expiry)| (key.to_string(), *expiry)).collect()
    }

    #[test]
    fn exceeds_counts_characters_not_bytes() {
        assert!(!exceeds("ééé", 3));
        assert!(exceeds("éééé", 3));
        assert!(!exceeds("", 0));
    }

    #[test]
    fn make_room_drops_expired_entries_first() {
        let mut entries = map(&[("old", 5), ("a", 20), ("b", 30)]);
        make_room(&mut entries, 3, 10, |expiry| *expiry);
        assert_eq!(entries.len(), 2);
        assert!(!entries.contains_key("old"));
    }

    #[test]
    fn make_room_evicts_the_entry_that_expires_first_when_full() {
        let mut entries = map(&[("a", 20), ("b", 30), ("c", 40)]);
        make_room(&mut entries, 3, 10, |expiry| *expiry);
        assert_eq!(entries.len(), 2);
        assert!(!entries.contains_key("a"));
    }

    #[test]
    fn make_room_shrinks_a_map_that_is_over_the_limit() {
        let mut entries = map(&[("a", 20), ("b", 30), ("c", 40), ("d", 50)]);
        make_room(&mut entries, 2, 10, |expiry| *expiry);
        assert_eq!(entries.len(), 1);
        assert!(entries.contains_key("d"));
    }

    #[test]
    fn make_room_leaves_a_map_with_space_alone() {
        let mut entries = map(&[("a", 20)]);
        make_room(&mut entries, 3, 10, |expiry| *expiry);
        assert_eq!(entries.len(), 1);
    }
}
