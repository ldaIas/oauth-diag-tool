// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! Changes that wait for the user's decision in the app. Each one is bound to the exact change,
//! the state it was planned from and the access key that asked for it. Nothing here is saved:
//! closing the app drops every waiting change.

use serde::Serialize;
use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::changes::{Change, Target};
use super::settings::KeyHash;

/// More dialogs than this would only wear the user down.
pub const MAX_WAITING: usize = 3;
pub const LIFETIME: Duration = Duration::from_secs(5 * 60);
/// How long a denied change is refused without asking again.
const DENIAL_LASTS: Duration = Duration::from_secs(5 * 60);
const MAX_KEPT: usize = 30;

pub type Fingerprint = [u8; 32];

/// What the dialog shows. The app writes all of it, apart from values, which are made harmless
/// by [`display`].
#[derive(Clone, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalPrompt {
    pub title: String,
    /// Why the user is asked.
    pub reasons: Vec<String>,
    pub changes: Vec<PromptChange>,
    /// What else to know before deciding.
    pub notes: Vec<String>,
}

#[derive(Clone, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct PromptChange {
    pub label: String,
    pub before: String,
    pub after: String,
    /// Scheme, host and port of a new URL, as the app will understand it.
    pub destination: Option<String>,
    /// False for something to know, which has no value before.
    pub is_change: bool,
}

/// A waiting change, for the app's dialog.
#[derive(Clone, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct WaitingApproval {
    pub id: i64,
    pub prompt: ApprovalPrompt,
    pub expires_in_seconds: i64,
}

#[derive(Clone, PartialEq, Debug)]
pub enum Status {
    Waiting,
    /// Approved and being carried out.
    Applying,
    Approved(Target),
    /// Approved, but it could not be done.
    Failed(String),
    Denied,
    Expired,
    /// Not decided, because the mode, key or server was switched.
    Cancelled,
    /// Refused because what it was planned from has changed.
    Stale,
}

struct Entry {
    id: i64,
    change: Change,
    key: KeyHash,
    fingerprint: Fingerprint,
    prompt: ApprovalPrompt,
    created: Instant,
    /// When it was denied.
    decided: Option<Instant>,
    status: Status,
}

#[derive(Default)]
struct Entries {
    last_id: i64,
    list: VecDeque<Entry>,
}

impl Entries {
    fn expire(&mut self) {
        for entry in &mut self.list {
            if entry.status == Status::Waiting && entry.created.elapsed() >= LIFETIME {
                entry.status = Status::Expired;
            }
        }
    }

    fn find(&mut self, id: i64) -> Option<&mut Entry> {
        self.list.iter_mut().find(|entry| entry.id == id)
    }
}

/// A waiting change that the user approved.
pub struct Requested {
    pub change: Change,
    pub key: KeyHash,
    pub fingerprint: Fingerprint,
}

pub enum Refusal {
    TooMany,
    RecentlyDenied,
}

#[derive(Default)]
pub struct Approvals(Mutex<Entries>);

impl Approvals {
    /// Ids continue after `last_id`, so that an id from before a restart does not name another change.
    pub fn starting_after(last_id: i64) -> Self {
        Self(Mutex::new(Entries { last_id, list: VecDeque::new() }))
    }

    fn lock(&self) -> MutexGuard<'_, Entries> {
        let mut entries = self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.expire();
        entries
    }

    /// Returns the approval's id, and whether it is new: asking twice for the same change on the
    /// same state waits for one decision.
    pub fn add(&self, change: &Change, key: KeyHash, fingerprint: Fingerprint, prompt: ApprovalPrompt) -> Result<(i64, bool), Refusal> {
        let mut entries = self.lock();
        let same = |entry: &&Entry| entry.change == *change && entry.key == key;
        if let Some(entry) = entries.list.iter().find(|e| same(e) && e.status == Status::Waiting && e.fingerprint == fingerprint) {
            return Ok((entry.id, false));
        }
        let denied = |entry: &&Entry| entry.decided.is_some_and(|at| at.elapsed() < DENIAL_LASTS);
        if entries.list.iter().any(|e| same(&e) && denied(&e)) {
            return Err(Refusal::RecentlyDenied);
        }
        if entries.list.iter().filter(|entry| entry.status == Status::Waiting).count() >= MAX_WAITING {
            return Err(Refusal::TooMany);
        }
        entries.last_id += 1;
        let id = entries.last_id;
        let entry = Entry {
            id,
            change: change.clone(),
            key,
            fingerprint,
            prompt,
            created: Instant::now(),
            decided: None,
            status: Status::Waiting,
        };
        entries.list.push_back(entry);
        while entries.list.len() > MAX_KEPT {
            let Some(oldest) = entries.list.iter().position(|e| !matches!(e.status, Status::Waiting | Status::Applying)) else {
                break;
            };
            entries.list.remove(oldest);
        }
        Ok((id, true))
    }

    pub fn status(&self, id: i64) -> Option<Status> {
        self.lock().find(id).map(|entry| entry.status.clone())
    }

    /// Oldest first.
    pub fn waiting(&self) -> Vec<WaitingApproval> {
        let entries = self.lock();
        let waiting = entries.list.iter().filter(|entry| entry.status == Status::Waiting);
        waiting
            .map(|entry| WaitingApproval {
                id: entry.id,
                prompt: entry.prompt.clone(),
                expires_in_seconds: LIFETIME.saturating_sub(entry.created.elapsed()).as_secs() as i64,
            })
            .collect()
    }

    /// What an undecided change asks for; None when it is not waiting any more.
    pub fn requested(&self, id: i64) -> Option<Requested> {
        let mut entries = self.lock();
        let entry = entries.find(id).filter(|entry| entry.status == Status::Waiting)?;
        Some(Requested { change: entry.change.clone(), key: entry.key, fingerprint: entry.fingerprint })
    }

    pub fn set(&self, id: i64, status: Status) {
        if let Some(entry) = self.lock().find(id) {
            entry.status = status;
        }
    }

    pub fn deny(&self, id: i64) -> Result<(), String> {
        let mut entries = self.lock();
        let entry = entries.find(id).filter(|entry| entry.status == Status::Waiting).ok_or_else(not_waiting)?;
        entry.status = Status::Denied;
        entry.decided = Some(Instant::now());
        Ok(())
    }

    /// Whether anything was waiting.
    pub fn cancel_all(&self) -> bool {
        let mut cancelled = false;
        for entry in self.lock().list.iter_mut().filter(|entry| entry.status == Status::Waiting) {
            entry.status = Status::Cancelled;
            cancelled = true;
        }
        cancelled
    }

    #[cfg(test)]
    pub fn make_older(&self, by: Duration) {
        let mut entries = self.0.lock().unwrap();
        for entry in &mut entries.list {
            entry.created = entry.created.checked_sub(by).unwrap();
            entry.decided = entry.decided.map(|at| at.checked_sub(by).unwrap());
        }
    }
}

pub fn not_waiting() -> String {
    "This change is not waiting for a decision any more.".to_string()
}

/// Characters that show nothing or change how the text around them is shown.
pub fn is_deceptive(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202f}' | '\u{205f}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

/// Text for the dialog: nothing in it can hide, reorder or imitate other text, and what is cut
/// off is counted.
pub fn display(raw: &str, limit: usize) -> String {
    let mut out = String::new();
    for c in raw.chars().take(limit) {
        if is_deceptive(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    let total = raw.chars().count();
    if total > limit {
        out.push_str(&format!("… (cut, {total} characters in all)"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prompt() -> ApprovalPrompt {
        ApprovalPrompt { title: String::new(), reasons: Vec::new(), changes: Vec::new(), notes: Vec::new() }
    }

    fn add(approvals: &Approvals, id: i64) -> Result<(i64, bool), Refusal> {
        approvals.add(&Change::StartServer { id }, [1; 32], [0; 32], prompt())
    }

    #[test]
    fn only_a_few_changes_wait_and_they_expire() {
        let approvals = Approvals::default();
        for i in 0..MAX_WAITING as i64 {
            assert!(matches!(add(&approvals, i), Ok((_, true))));
        }
        assert!(matches!(add(&approvals, 0), Ok((1, false))), "the same request waits once");
        assert!(matches!(add(&approvals, 99), Err(Refusal::TooMany)));
        approvals.make_older(LIFETIME);
        assert_eq!(approvals.status(1), Some(Status::Expired));
        assert!(approvals.waiting().is_empty() && approvals.requested(1).is_none() && approvals.deny(1).is_err());
        assert!(matches!(add(&approvals, 99), Ok((4, true))));
    }

    #[test]
    fn a_denied_change_is_not_asked_again_for_a_while() {
        let approvals = Approvals::default();
        assert!(add(&approvals, 1).is_ok());
        approvals.deny(1).unwrap();
        assert!(approvals.deny(1).is_err());
        assert!(matches!(add(&approvals, 1), Err(Refusal::RecentlyDenied)));
        assert!(add(&approvals, 2).is_ok());
        approvals.make_older(DENIAL_LASTS);
        assert!(add(&approvals, 1).is_ok());
    }

    #[test]
    fn cancelling_ends_only_what_is_waiting() {
        let approvals = Approvals::default();
        let _ = (add(&approvals, 1), add(&approvals, 2));
        approvals.deny(1).unwrap();
        assert!(approvals.cancel_all());
        assert_eq!((approvals.status(1), approvals.status(2)), (Some(Status::Denied), Some(Status::Cancelled)));
        assert!(!approvals.cancel_all());
    }

    #[test]
    fn old_decisions_are_dropped_and_waiting_ones_kept() {
        let approvals = Approvals::default();
        assert!(add(&approvals, 1).is_ok());
        for id in 2..60 {
            assert!(add(&approvals, id).is_ok());
            approvals.deny(id).unwrap();
        }
        assert_eq!(approvals.status(1), Some(Status::Waiting));
        assert_eq!(approvals.status(2), None);
    }

    #[test]
    fn displayed_text_cannot_hide_or_reorder_anything() {
        assert_eq!(display("a\u{202e}b\nc\u{200b}\u{e0041}", 50), "a\\u{202e}b\\u{a}c\\u{200b}\\u{e0041}");
        assert_eq!(display("naïve 名前", 50), "naïve 名前");
        assert_eq!(display(&"x".repeat(10), 4), "xxxx… (cut, 10 characters in all)");
    }
}
