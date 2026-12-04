// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! What AI tools called recently, for the user. In memory only, and no tool reads or clears it.
//! Turning the server off, switching the mode or replacing the key keeps the list, because that
//! is when the user wants to see what happened.
//!
//! A call is recorded with nothing but ids and fixed words, without the database. Names are
//! looked up when the window loads the list, and each entry keeps what the first look
//! found, because an id can be used for another row later.

use serde::Serialize;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use super::approvals::{display, Status};
use super::changes::Target;
use super::runs::RunState;
use super::views::{self, Viewer};
use super::{ControlMcpNotice, Shared};
use crate::actions::AppContext;

const MAX_ENTRIES: usize = 50;
const MAX_NAME_SHOWN: usize = 80;
/// Calls within this time are reported to the window together.
const NOTICE_DELAY: Duration = Duration::from_millis(500);
pub const UNKNOWN_TOOL: &str = "unknown tool";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum ActivityOutcome {
    Ok,
    /// Refused by the app, or it did not work.
    Failed,
    Running,
    WaitingForApproval,
    Denied,
    Expired,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum SubjectKind {
    Server,
    ClientConfig,
}

#[derive(Clone, Debug, PartialEq, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ActivitySubject {
    pub kind: SubjectKind,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ActivityEntry {
    pub id: i64,
    /// Milliseconds since 1970. For repeated status questions, the newest one.
    pub at: i64,
    pub tool: String,
    pub outcome: ActivityOutcome,
    /// The user approved it in the app.
    pub approved: bool,
    pub subject: Option<ActivitySubject>,
    /// More than 1 only for repeated status questions.
    pub count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Link {
    Approval(i64),
    Run(i64),
}

pub type SubjectId = (SubjectKind, i64);

/// One finished call.
#[derive(Clone)]
pub struct Call {
    pub tool: &'static str,
    pub outcome: ActivityOutcome,
    pub subject: Option<SubjectId>,
    /// What decides how it ends.
    pub link: Option<Link>,
    /// What a status question was about. Repeated ones share an entry.
    pub polled: Option<Link>,
    pub is_poll: bool,
}

struct Entry {
    id: i64,
    at: i64,
    call: Call,
    approved: bool,
    /// Redacted when it was read.
    name: Option<String>,
    /// The name was looked up, whether or not there was one.
    looked_up: bool,
    count: u32,
}

/// Where a linked call has got to.
struct Progress {
    outcome: ActivityOutcome,
    approved: bool,
    subject: Option<SubjectId>,
    link: Option<Link>,
}

#[derive(Default)]
struct Entries {
    last_id: i64,
    /// Newest first.
    list: VecDeque<Entry>,
}

#[derive(Default)]
pub struct Activity {
    entries: Mutex<Entries>,
    notice_due: AtomicBool,
}

impl Activity {
    fn lock(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn record(&self, call: Call) {
        let at = chrono::Utc::now().timestamp_millis();
        let mut entries = self.lock();
        let same = |entry: &Entry| entry.call.is_poll && entry.call.tool == call.tool && entry.call.polled == call.polled;
        let repeated = if call.is_poll { entries.list.iter().position(same) } else { None };
        let entry = match repeated.and_then(|at| entries.list.remove(at)) {
            Some(entry) => Entry { at, call, count: entry.count.saturating_add(1), ..entry },
            None => {
                entries.last_id += 1;
                Entry { id: entries.last_id, at, call, approved: false, name: None, looked_up: false, count: 1 }
            }
        };
        entries.list.push_front(entry);
        entries.list.truncate(MAX_ENTRIES);
    }

    pub fn clear(&self) {
        self.lock().list.clear();
    }

    /// Follows approvals and runs. Their states are read without this lock held.
    pub fn follow(&self, shared: &Shared, ctx: &AppContext) {
        let links: Vec<(i64, Link)> = self.lock().list.iter().filter_map(|entry| Some((entry.id, entry.call.link?))).collect();
        for (id, link) in links {
            let Some(progress) = progress(shared, ctx, link) else { continue };
            if let Some(entry) = self.lock().list.iter_mut().find(|entry| entry.id == id) {
                entry.call.outcome = progress.outcome;
                entry.call.link = progress.link;
                entry.approved |= progress.approved;
                entry.call.subject = entry.call.subject.or(progress.subject);
            }
        }
    }

    /// Newest first. `name` finds the name of something that still exists.
    pub fn list(&self, viewer: &Viewer, name: impl Fn(SubjectId) -> Option<String>) -> Vec<ActivityEntry> {
        let mut entries = self.lock();
        let shown = entries.list.iter_mut().map(|entry| {
            if !entry.looked_up && entry.call.subject.is_some() {
                entry.looked_up = true;
                entry.name = entry.call.subject.and_then(&name).map(|name| viewer.text(&name));
            }
            let subject = entry.call.subject.zip(entry.name.as_ref()).map(|((kind, _), name)| ActivitySubject {
                kind,
                name: display(&viewer.text(name), MAX_NAME_SHOWN),
            });
            ActivityEntry {
                id: entry.id,
                at: entry.at,
                tool: entry.call.tool.to_string(),
                outcome: entry.call.outcome,
                approved: entry.approved,
                subject,
                count: entry.count,
            }
        });
        shown.collect()
    }
}

/// None when what it links to has been forgotten.
fn progress(shared: &Shared, ctx: &AppContext, link: Link) -> Option<Progress> {
    let mut link = link;
    let mut approved = false;
    let mut subject = None;
    // An approval leads to a run, which can stop and ask again.
    for _ in 0..8 {
        let (outcome, next) = match link {
            Link::Approval(id) => match shared.approvals.status(id)? {
                Status::Waiting => (ActivityOutcome::WaitingForApproval, Some(link)),
                Status::Applying => {
                    approved = true;
                    (ActivityOutcome::Running, Some(link))
                }
                Status::Approved(target) => {
                    approved = true;
                    if let Target::Run(run) = target {
                        link = Link::Run(run);
                        continue;
                    }
                    subject = subject_of(target);
                    (ActivityOutcome::Ok, None)
                }
                Status::Failed(_) => {
                    approved = true;
                    (ActivityOutcome::Failed, None)
                }
                Status::Stale => (ActivityOutcome::Failed, None),
                Status::Denied => (ActivityOutcome::Denied, None),
                Status::Expired => (ActivityOutcome::Expired, None),
                Status::Cancelled => (ActivityOutcome::Cancelled, None),
            },
            Link::Run(id) => match shared.runs.state(id)? {
                RunState::Running | RunState::WaitingForUser | RunState::Exchanging => (ActivityOutcome::Running, Some(link)),
                RunState::Done(result) => {
                    let stored = result.and_then(|id| ctx.results.get(id));
                    let worked = stored.is_none_or(|stored| views::verdict(&stored.outcome).0);
                    (if worked { ActivityOutcome::Ok } else { ActivityOutcome::Failed }, None)
                }
                RunState::Failed(_) => (ActivityOutcome::Failed, None),
                RunState::Cancelled => (ActivityOutcome::Cancelled, None),
                RunState::Expired(_) => (ActivityOutcome::Expired, None),
                RunState::NeedsApproval { approval_id, .. } => {
                    // An earlier approval does not cover the new place.
                    approved = false;
                    link = Link::Approval(approval_id);
                    continue;
                }
            },
        };
        return Some(Progress { outcome, approved, subject, link: next });
    }
    None
}

fn subject_of(target: Target) -> Option<SubjectId> {
    match target {
        Target::Server(id) | Target::ServerClient { server_id: id, .. } => Some((SubjectKind::Server, id)),
        Target::Config { id, .. } => Some((SubjectKind::ClientConfig, id)),
        Target::Run(_) => None,
    }
}

/// Tells the window soon, together with whatever else happens until then. Outside a runtime it
/// does nothing.
pub fn announce(shared: &Arc<Shared>) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
    if shared.activity.notice_due.swap(true, Ordering::SeqCst) {
        return;
    }
    let shared = shared.clone();
    runtime.spawn(async move {
        tokio::time::sleep(NOTICE_DELAY).await;
        shared.activity.notice_due.store(false, Ordering::SeqCst);
        shared.listener.notify(ControlMcpNotice::Activity);
    });
}

/// Announces on drop, however a run ends.
pub struct AnnounceOnDrop(pub Arc<Shared>);

impl Drop for AnnounceOnDrop {
    fn drop(&mut self) {
        announce(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(tool: &'static str) -> Call {
        Call { tool, outcome: ActivityOutcome::Ok, subject: None, link: None, polled: None, is_poll: false }
    }

    fn poll(id: i64) -> Call {
        Call { polled: Some(Link::Approval(id)), is_poll: true, ..call("get_approval") }
    }

    fn list(activity: &Activity) -> Vec<(i64, String, u32)> {
        let entries = activity.list(&Viewer::new(&[]), |_| None);
        entries.into_iter().map(|entry| (entry.id, entry.tool, entry.count)).collect()
    }

    #[test]
    fn only_the_newest_entries_are_kept_newest_first() {
        let activity = Activity::default();
        for _ in 0..MAX_ENTRIES + 20 {
            activity.record(call("list_servers"));
        }
        let ids: Vec<i64> = list(&activity).into_iter().map(|(id, ..)| id).collect();
        let newest = (MAX_ENTRIES + 20) as i64;
        assert_eq!(ids, (21..=newest).rev().collect::<Vec<_>>());
        activity.clear();
        assert!(list(&activity).is_empty());
        activity.record(call("list_servers"));
        assert_eq!(list(&activity)[0].0, newest + 1, "an id is not used again");
    }

    #[test]
    fn repeated_status_questions_share_an_entry_and_other_calls_do_not() {
        let activity = Activity::default();
        activity.record(call("start_login"));
        for _ in 0..200 {
            activity.record(poll(1));
            activity.record(poll(2));
        }
        activity.record(call("start_login"));
        let shown: Vec<_> = list(&activity).into_iter().map(|(_, tool, count)| (tool, count)).collect();
        let expected = [("start_login", 1), ("get_approval", 200), ("get_approval", 200), ("start_login", 1)];
        assert_eq!(shown, expected.map(|(tool, count)| (tool.to_string(), count)));
    }

    #[test]
    fn names_are_redacted_cut_and_made_harmless_and_stay_the_first_ones() {
        let activity = Activity::default();
        let subject = Some((SubjectKind::Server, 1));
        activity.record(Call { subject, ..call("start_server") });
        let secret = "PLANTEDsecret01".to_string();
        let name = format!("{secret} a\u{202e}b\n{}", "x".repeat(5000));
        let first = activity.list(&Viewer::new(std::slice::from_ref(&secret)), |_| Some(name.clone()));
        let shown = first[0].subject.clone().unwrap().name;
        assert!(!shown.contains("PLANTED") && shown.contains("\\u{202e}") && shown.contains("\\u{a}"), "{shown}");
        assert!(shown.chars().count() < 2 * MAX_NAME_SHOWN, "{shown}");
        let again = activity.list(&Viewer::new(&[]), |_| Some("another".to_string()));
        assert_eq!(again[0].subject.clone().unwrap().name, shown);

        // A value that became a secret after the name was read is hidden too.
        activity.record(Call { subject, ..call("start_server") });
        activity.list(&Viewer::new(&[]), |_| Some("holds LATERsecret01".to_string()));
        let later = activity.list(&Viewer::new(&["LATERsecret01".to_string()]), |_| None);
        assert!(!later[0].subject.clone().unwrap().name.contains("LATER"));
    }
}
