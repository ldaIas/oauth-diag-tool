// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! Logins and tests that AI tools started. They run in tasks of the app's runtime, so nothing
//! about the AI tool's connection ends them. In memory only, and of the finished ones only the
//! newest are kept.

use serde::Serialize;
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

use super::settings::KeyHash;

const MAX_ACTIVE: usize = 4;
const MAX_FINISHED: usize = 20;
/// The rest of the tool slots stay free for other calls.
const MAX_WAITERS: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum RunKind {
    Login,
    Refresh,
    CallResource,
    ProbeMcp,
    VerifyDocument,
    VerifyToken,
    Introspect,
    Discover,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RunState {
    Running,
    WaitingForUser,
    Exchanging,
    /// The other side answered, whatever it said.
    Done(Option<u64>),
    Failed(Option<u64>),
    Cancelled,
    /// The user did not finish a login in time.
    Expired(Option<u64>),
    /// It ended at a place that nobody approved yet; the user is asked about it.
    NeedsApproval { approval_id: i64, result_id: Option<u64> },
}

impl RunState {
    pub fn is_active(self) -> bool {
        matches!(self, RunState::Running | RunState::WaitingForUser | RunState::Exchanging)
    }

    pub fn result_id(self) -> Option<u64> {
        match self {
            RunState::Done(id) | RunState::Failed(id) | RunState::Expired(id) | RunState::NeedsApproval { result_id: id, .. } => id,
            RunState::Running | RunState::WaitingForUser | RunState::Exchanging | RunState::Cancelled => None,
        }
    }
}

struct Run {
    id: i64,
    kind: RunKind,
    config_id: Option<i64>,
    key: KeyHash,
    started: Instant,
    ended: Option<Instant>,
    state: RunState,
    cancel: Arc<Notify>,
}

#[derive(Clone, Copy)]
pub struct RunView {
    pub kind: RunKind,
    pub config_id: Option<i64>,
    pub state: RunState,
    pub elapsed: Duration,
}

#[derive(Default)]
struct Entries {
    last_id: i64,
    list: VecDeque<Run>,
    waiters: usize,
}

#[derive(Default)]
pub struct Runs {
    entries: Mutex<Entries>,
    changed: Condvar,
}

/// A run's task holds this. However the task ends, the run does not stay active.
pub struct ActiveRun {
    pub id: i64,
    pub cancel: Arc<Notify>,
    runs: Arc<Runs>,
}

impl ActiveRun {
    pub fn set(&self, state: RunState) {
        self.runs.set(self.id, state);
    }
}

impl Drop for ActiveRun {
    fn drop(&mut self) {
        self.runs.set(self.id, RunState::Failed(None));
    }
}

impl Runs {
    /// Ids continue after `last_id`, so that an id from before a restart does not name another run.
    pub fn starting_after(last_id: i64) -> Self {
        Self { entries: Mutex::new(Entries { last_id, ..Entries::default() }), changed: Condvar::new() }
    }

    fn lock(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// None when too many are active.
    pub fn begin(self: &Arc<Self>, kind: RunKind, config_id: Option<i64>, key: KeyHash) -> Option<ActiveRun> {
        let mut entries = self.lock();
        if entries.list.iter().filter(|run| run.state.is_active()).count() >= MAX_ACTIVE {
            return None;
        }
        entries.last_id += 1;
        let id = entries.last_id;
        let cancel = Arc::new(Notify::new());
        entries.list.push_back(Run {
            id,
            kind,
            config_id,
            key,
            started: Instant::now(),
            ended: None,
            state: RunState::Running,
            cancel: cancel.clone(),
        });
        while entries.list.iter().filter(|run| !run.state.is_active()).count() > MAX_FINISHED {
            let Some(oldest) = entries.list.iter().position(|run| !run.state.is_active()) else {
                break;
            };
            entries.list.remove(oldest);
        }
        Some(ActiveRun { id, cancel, runs: self.clone() })
    }

    /// A run that has ended keeps the state it ended with.
    fn set(&self, id: i64, state: RunState) {
        let mut entries = self.lock();
        if let Some(run) = entries.list.iter_mut().find(|run| run.id == id && run.state.is_active()) {
            run.state = state;
            if !state.is_active() {
                run.ended = Some(Instant::now());
            }
        }
        self.changed.notify_all();
    }

    /// Only for the key that started it.
    pub fn get(&self, id: i64, key: &KeyHash) -> Option<RunView> {
        let entries = self.lock();
        let run = entries.list.iter().find(|run| run.id == id && run.key == *key)?;
        Some(RunView {
            kind: run.kind,
            config_id: run.config_id,
            state: run.state,
            elapsed: run.ended.unwrap_or_else(Instant::now).duration_since(run.started),
        })
    }

    /// For the app, whoever started it.
    pub fn state(&self, id: i64) -> Option<RunState> {
        self.lock().list.iter().find(|run| run.id == id).map(|run| run.state)
    }

    /// Blocks until the run ends or, with `any_change`, gets further.
    pub fn wait(&self, id: i64, any_change: bool, limit: Duration) {
        let mut entries = self.lock();
        if entries.waiters >= MAX_WAITERS {
            return;
        }
        entries.waiters += 1;
        let state = |entries: &Entries| entries.list.iter().find(|run| run.id == id).map(|run| run.state);
        let first = state(&entries);
        let waited = self.changed.wait_timeout_while(entries, limit, |entries| {
            let now = state(entries);
            now.is_some_and(RunState::is_active) && !(any_change && now != first)
        });
        waited.unwrap_or_else(|poisoned| poisoned.into_inner()).0.waiters -= 1;
    }

    /// Ends the run as soon as its task notices. False if it has ended already.
    pub fn cancel(&self, id: i64) -> bool {
        let entries = self.lock();
        let run = entries.list.iter().find(|run| run.id == id && run.state.is_active());
        run.map(|run| run.cancel.notify_one()).is_some()
    }

    pub fn cancel_all(&self) {
        for run in self.lock().list.iter().filter(|run| run.state.is_active()) {
            run.cancel.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: KeyHash = [1; 32];

    #[test]
    fn active_runs_are_limited_and_old_ones_forgotten() {
        let runs = Arc::new(Runs::default());
        let active: Vec<_> = (0..MAX_ACTIVE).map(|_| runs.begin(RunKind::Login, Some(1), KEY).unwrap()).collect();
        assert!(runs.begin(RunKind::Login, Some(1), KEY).is_none());
        active[0].set(RunState::Done(Some(5)));
        for _ in 0..60 {
            drop(runs.begin(RunKind::Discover, None, KEY).unwrap());
        }
        assert!(runs.get(active[0].id, &KEY).is_none());
        assert!(runs.get(active[1].id, &KEY).is_some(), "active ones stay");
        assert!(runs.lock().list.len() <= MAX_ACTIVE + MAX_FINISHED);
        assert!(runs.get(active[1].id, &[2; 32]).is_none(), "another key sees nothing");
    }

    #[test]
    fn a_run_ends_once_and_never_stays_active() {
        let runs = Arc::new(Runs::default());
        let run = runs.begin(RunKind::Login, Some(1), KEY).unwrap();
        let id = run.id;
        run.set(RunState::WaitingForUser);
        run.set(RunState::Done(Some(7)));
        run.set(RunState::Running);
        drop(run);
        assert_eq!(runs.get(id, &KEY).unwrap().state, RunState::Done(Some(7)));
        assert!(!runs.cancel(id));
        let dropped = runs.begin(RunKind::Refresh, Some(1), KEY).unwrap().id;
        assert_eq!(runs.get(dropped, &KEY).unwrap().state, RunState::Failed(None));
    }

    #[test]
    fn waiting_ends_with_the_run_or_the_limit() {
        let runs = Arc::new(Runs::default());
        let run = runs.begin(RunKind::Login, Some(1), KEY).unwrap();
        let id = run.id;
        let at = Instant::now();
        runs.wait(id, false, Duration::from_millis(50));
        assert!(at.elapsed() >= Duration::from_millis(50));
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                run.set(RunState::WaitingForUser);
            });
            runs.wait(id, true, Duration::from_secs(20));
            assert_eq!(runs.get(id, &KEY).unwrap().state, RunState::WaitingForUser);
        });
        drop(run);
        runs.wait(id, false, Duration::from_secs(20));
        assert!(at.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn only_a_few_calls_wait_at_once() {
        let runs = Arc::new(Runs::default());
        let run = runs.begin(RunKind::Login, Some(1), KEY).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..MAX_WAITERS {
                scope.spawn(|| runs.wait(run.id, false, Duration::from_secs(1)));
            }
            while runs.lock().waiters < MAX_WAITERS {
                std::thread::yield_now();
            }
            let at = Instant::now();
            runs.wait(run.id, false, Duration::from_secs(5));
            assert!(at.elapsed() < Duration::from_millis(900));
        });
        assert_eq!(runs.lock().waiters, 0);
    }
}
