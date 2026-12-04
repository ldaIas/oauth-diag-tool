// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The control MCP server: lets AI tools on this machine read what the app knows and, in full
//! control, change configurations and servers and run logins and tests. It listens on 127.0.0.1 only, is off and read-only
//! by default, and has nothing to do with the `/mcp` test endpoint of the OAuth servers. This
//! module owns its lifecycle and the user's decisions about waiting changes.
//!
//! Lock order: `inner` before the database, and the approvals, runs, grants and activity last. Nothing here needs an async
//! context. Listeners are notified without locks held.

mod activity;
mod approvals;
mod arguments;
mod changes;
mod claims;
mod http;
mod operations;
mod runs;
mod settings;
#[cfg(test)]
mod tests;
mod tools;
mod views;

use rusqlite::Connection;
use serde::Serialize;
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::task::JoinHandle;

use crate::actions::AppContext;
use crate::auth_client::{self, AuthResponse};
use crate::auth_server;
use crate::client_registration::CheckResult;
use crate::mcp_probe::ProbeReport;
use activity::{Activity, SubjectKind};
use approvals::{Approvals, Status};
use changes::{Change, Target};
use http::Access;
use operations::{Grants, Operation};
use runs::{RunKind, Runs};
use settings::{KeyHash, Settings};
use tools::ToolError;
use views::Viewer;

pub use activity::ActivityEntry;
pub use approvals::WaitingApproval;
pub use settings::{check_not_control_port, AccessMode};

const STOP_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, PartialEq, Serialize, specta::Type)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum ControlMcpRun {
    Stopped,
    Running,
    /// Turned on, but not listening.
    Failed { error: String },
}

#[derive(Clone, Debug, PartialEq, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ControlMcpStatus {
    pub enabled: bool,
    pub port: u16,
    pub has_key: bool,
    pub access_mode: AccessMode,
    pub run: ControlMcpRun,
}

/// A key is present only in the answer to the request that made it. No `Debug`, so it cannot
/// be printed by accident.
#[derive(Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ControlMcpChange {
    pub status: ControlMcpStatus,
    pub new_key: Option<String>,
}

/// How a run ended, as the window shows it. Raw, because the window is the user's.
#[derive(Clone, Debug, PartialEq, Serialize, specta::Type)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ToolRunOutcome {
    Response { response: AuthResponse },
    Probe { report: ProbeReport },
    Checks { checks: Vec<CheckResult> },
    Failed { error: String },
    Cancelled,
}

/// What changed through the control MCP server, for the UI.
#[derive(Clone, Debug, PartialEq, Serialize, specta::Type, tauri_specta::Event)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
#[tauri_specta(event_name = "control-mcp-notice")]
pub enum ControlMcpNotice {
    Server { server_id: i64 },
    ClientConfig { config_id: i64, tokens_cleared: bool },
    Approvals,
    /// AI tools called something, or something they started has ended. Sent at most twice a second.
    Activity,
    /// Only for runs of a configuration.
    RunStarted { run_id: i64, config_id: i64, run_kind: RunKind, opens_browser: bool },
    RunFinished { run_id: i64, config_id: i64, run_kind: RunKind, outcome: ToolRunOutcome },
}

/// The app around the control MCP server.
pub trait Listener: Send + Sync {
    fn notify(&self, notice: ControlMcpNotice);
    /// For the servers it starts.
    fn app_handle(&self) -> Option<tauri::AppHandle>;
}

/// What the lifecycle and the running server share.
pub struct Shared {
    access: Access,
    approvals: Approvals,
    runs: Arc<Runs>,
    grants: Grants,
    activity: Activity,
    listener: Arc<dyn Listener>,
}

impl Shared {
    /// Whether a change asked for with this key may be made. Switching the mode, replacing the
    /// key and turning the server off save under the database lock that callers hold here, so
    /// no change can follow them.
    fn check_access(&self, conn: &Connection, key: &KeyHash) -> Result<(), ToolError> {
        let settings = settings::load(conn).map_err(ToolError::Internal)?;
        let same_key = settings.key_hash.is_some_and(|hash| settings::same_hash(&hash, key));
        if !settings.enabled || !same_key || !self.access.still_allows(key) {
            return Err(ToolError::Arguments("The access key is not valid any more.".to_string()));
        }
        match settings.access_mode {
            AccessMode::FullControl => Ok(()),
            AccessMode::ReadOnly => Err(ToolError::Arguments(tools::READ_ONLY_REFUSAL.to_string())),
        }
    }

    /// A failed restart has changed something too.
    fn notify_change(&self, change: &Change, target: Option<&Target>) {
        let notice = match (target, change) {
            (Some(Target::Server(id) | Target::ServerClient { server_id: id, .. }), _) => ControlMcpNotice::Server { server_id: *id },
            (Some(Target::Config { id, tokens_cleared }), _) => {
                ControlMcpNotice::ClientConfig { config_id: *id, tokens_cleared: *tokens_cleared }
            }
            (Some(Target::Run(_)), _) => return,
            (None, Change::RestartServer { id } | Change::RotateServerKeys { id }) => ControlMcpNotice::Server { server_id: *id },
            (None, _) => return,
        };
        self.listener.notify(notice);
    }

    /// For the end of full control or of a key. Callers have saved it before, under the database
    /// lock, so nothing new can start.
    fn end_tool_access(&self) {
        self.runs.cancel_all();
        self.grants.clear();
        if self.approvals.cancel_all() {
            self.listener.notify(ControlMcpNotice::Approvals);
        }
    }
}

struct Running {
    port: u16,
    task: JoinHandle<()>,
    stopped: mpsc::Receiver<()>,
}

#[derive(Default)]
struct Inner {
    running: Option<Running>,
    /// Why the last start failed.
    error: Option<String>,
}

pub struct ControlMcp {
    ctx: Arc<AppContext>,
    runtime: tokio::runtime::Handle,
    shared: Arc<Shared>,
    inner: Mutex<Inner>,
}

/// Reports that the future owning it was dropped.
struct DropSignal(mpsc::Sender<()>);

impl Drop for DropSignal {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

fn bind(port: u16) -> Result<std::net::TcpListener, String> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).map_err(|e| match e.kind() {
        std::io::ErrorKind::AddrInUse => format!("Port {} is already in use", port),
        _ => format!("Could not listen on 127.0.0.1:{}: {}", port, e),
    })?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    Ok(listener)
}

impl ControlMcp {
    pub fn new(ctx: Arc<AppContext>, listener: Arc<dyn Listener>) -> Result<Self, String> {
        let runtime = ctx.running.lock().map_err(|e| e.to_string())?.handle();
        let approvals = Approvals::starting_after(chrono::Utc::now().timestamp());
        let shared = Arc::new(Shared {
            access: Access::default(),
            approvals,
            runs: Arc::new(Runs::starting_after(chrono::Utc::now().timestamp())),
            grants: Grants::default(),
            activity: Activity::default(),
            listener,
        });
        Ok(Self { ctx, runtime, shared, inner: Mutex::default() })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Inner>, String> {
        self.inner.lock().map_err(|e| e.to_string())
    }

    fn load(&self) -> Result<Settings, String> {
        self.ctx.with_db(settings::load)
    }

    fn save(&self, settings: &Settings) -> Result<(), String> {
        self.ctx.with_db(|conn| settings::save(conn, settings))
    }

    fn describe(inner: &Inner, settings: &Settings) -> ControlMcpStatus {
        let run = match (&inner.running, &inner.error) {
            (Some(_), _) => ControlMcpRun::Running,
            (None, Some(error)) if settings.enabled => ControlMcpRun::Failed { error: error.clone() },
            _ => ControlMcpRun::Stopped,
        };
        ControlMcpStatus {
            enabled: settings.enabled,
            port: settings.port,
            has_key: settings.key_hash.is_some(),
            access_mode: settings.access_mode,
            run,
        }
    }

    pub fn status(&self) -> Result<ControlMcpStatus, String> {
        let inner = self.lock()?;
        Ok(Self::describe(&inner, &self.load()?))
    }

    /// Runs the server on an already bound port, replacing the one running.
    fn run_on(&self, inner: &mut Inner, listener: std::net::TcpListener, port: u16) -> Result<(), String> {
        let listener = {
            let _runtime = self.runtime.enter();
            tokio::net::TcpListener::from_std(listener).map_err(|e| e.to_string())?
        };
        Self::end(inner);
        let (sender, stopped) = mpsc::channel();
        let server = http::serve(listener, port, self.shared.clone(), Arc::downgrade(&self.ctx));
        // In this order the listener is dropped before the signal is sent, also when the task is
        // aborted before its first poll.
        let job = (Box::pin(server), DropSignal(sender));
        let task = self.runtime.spawn(async move {
            let (server, _signal) = job;
            server.await
        });
        inner.running = Some(Running { port, task, stopped });
        inner.error = None;
        log::info!("control MCP server listening on 127.0.0.1:{}", port);
        Ok(())
    }

    /// A failure is kept for the status instead of being returned.
    fn start(&self, inner: &mut Inner, settings: &Settings) {
        let Some(hash) = settings.key_hash else {
            inner.error = Some("There is no access key. Replace the key to make one.".to_string());
            return;
        };
        self.shared.access.set(Some(hash));
        let started = bind(settings.port).and_then(|listener| self.run_on(inner, listener, settings.port));
        if let Err(error) = started {
            log::warn!("control MCP server did not start: {}", error);
            self.shared.access.set(None);
            inner.error = Some(error);
        }
    }

    fn end(inner: &mut Inner) {
        if let Some(running) = inner.running.take() {
            running.task.abort();
            let _ = running.stopped.recv_timeout(STOP_TIMEOUT);
            log::info!("control MCP server on port {} stopped", running.port);
        }
    }

    pub fn start_if_enabled(&self) {
        let Ok(mut inner) = self.lock() else {
            return;
        };
        match self.load() {
            Ok(settings) if settings.enabled => self.start(&mut inner, &settings),
            Ok(_) => {}
            Err(error) => log::error!("could not read the control MCP settings: {}", error),
        }
    }

    /// Returns once the port is free. The saved setting stays as it is.
    pub fn stop(&self) {
        self.shared.access.set(None);
        if let Ok(mut inner) = self.lock() {
            Self::end(&mut inner);
        }
        self.shared.end_tool_access();
    }

    /// Applies to a running server at once.
    pub fn set_access_mode(&self, access_mode: AccessMode) -> Result<ControlMcpStatus, String> {
        let inner = self.lock()?;
        let mut settings = self.load()?;
        settings.access_mode = access_mode;
        let saved = self.save(&settings);
        if access_mode == AccessMode::ReadOnly {
            self.shared.end_tool_access();
        }
        saved?;
        Ok(Self::describe(&inner, &settings))
    }

    pub fn waiting_approvals(&self) -> Vec<WaitingApproval> {
        self.shared.approvals.waiting()
    }

    /// What AI tools called, newest first.
    pub fn activity(&self) -> Result<Vec<ActivityEntry>, String> {
        self.shared.activity.follow(&self.shared, &self.ctx);
        let (secrets, servers, configs) = self.ctx.with_db(|conn| {
            let running = self.ctx.running.lock().map_err(|e| e.to_string())?;
            Ok((self.ctx.known_secrets(conn)?, auth_server::get_all(conn, &running)?, auth_client::get_all(conn)?))
        })?;
        Ok(self.shared.activity.list(&Viewer::new(&secrets), |(kind, id)| match kind {
            SubjectKind::Server => servers.iter().find(|server| server.id == id).map(|server| server.config_name.clone()),
            SubjectKind::ClientConfig => configs.iter().find(|config| config.id == id).map(|config| config.name.clone()),
        }))
    }

    /// Forgets the list and nothing else: approvals and runs stay as they are.
    pub fn clear_activity(&self) {
        self.shared.activity.clear();
    }

    pub fn deny(&self, id: i64) -> Result<(), String> {
        let denied = self.shared.approvals.deny(id);
        self.shared.listener.notify(ControlMcpNotice::Approvals);
        denied
    }

    /// Carries out a waiting change if everything it was planned from is still the same. Blocks
    /// while a server stops, so it is not for async code.
    pub fn approve(&self, id: i64) -> Result<(), String> {
        let result = self.carry_out(id);
        self.shared.listener.notify(ControlMcpNotice::Approvals);
        result
    }

    fn carry_out(&self, id: i64) -> Result<(), String> {
        let approvals = &self.shared.approvals;
        let app = self.shared.listener.app_handle();
        let fail = |status: Status, message: String| {
            approvals.set(id, status);
            Err(message)
        };
        let readable = |error: ToolError| match error {
            ToolError::Arguments(message) => message,
            ToolError::Internal(error) => {
                log::error!("an approved change failed: {}", error);
                "The app could not read or save its data.".to_string()
            }
        };
        let (change, progress) = {
            let conn = self.ctx.db.lock().map_err(|e| e.to_string())?;
            let requested = approvals.requested(id).ok_or_else(approvals::not_waiting)?;
            if let Err(error) = self.shared.check_access(&conn, &requested.key) {
                return fail(Status::Cancelled, readable(error));
            }
            if changes::busy(&self.ctx, &requested.change) {
                return Err(match &requested.change {
                    Change::Run(Operation::Login { .. }) => "Another login or token request is running. Approve again when it is done.",
                    _ => "A login or token request is running for this configuration. Approve again when it is done.",
                }
                .to_string());
            }
            let plan = match changes::plan(&self.ctx, &self.shared, &requested.key, &conn, &requested.change) {
                Ok(plan) if plan.fingerprint == requested.fingerprint => plan,
                _ => return fail(Status::Stale, "Something this change depends on is different now, so nothing was done.".to_string()),
            };
            approvals.set(id, Status::Applying);
            let grants = plan.grants.clone();
            match changes::apply(&self.ctx, &self.shared, requested.key, &conn, plan, app.clone()) {
                Ok(progress) => {
                    self.shared.grants.add(requested.key, &grants);
                    (requested.change, progress)
                }
                Err(error) => {
                    let message = readable(error);
                    return fail(Status::Failed(message.clone()), message);
                }
            }
        };
        let finished = changes::finish(&self.ctx, progress, app);
        self.shared.notify_change(&change, finished.as_ref().ok());
        match finished {
            Ok(target) => {
                approvals.set(id, Status::Approved(target));
                Ok(())
            }
            Err(error) => {
                let message = readable(error);
                fail(Status::Failed(message.clone()), message)
            }
        }
    }

    /// Turning it on makes a key if there is none, and starts it again if it had failed.
    pub fn set_enabled(&self, enabled: bool) -> Result<ControlMcpChange, String> {
        let mut inner = self.lock()?;
        let mut settings = self.load()?;
        settings.enabled = enabled;
        let mut new_key = None;
        if enabled {
            if settings.key_hash.is_none() {
                let key = settings::generate_key();
                settings.key_hash = Some(settings::hash_key(&key));
                new_key = Some(key);
            }
            self.save(&settings)?;
            if inner.running.is_none() {
                self.start(&mut inner, &settings);
            }
        } else {
            // Stopped first, so that a failing save cannot leave it reachable.
            self.shared.access.set(None);
            Self::end(&mut inner);
            inner.error = None;
            let saved = self.save(&settings);
            self.shared.end_tool_access();
            saved?;
        }
        Ok(ControlMcpChange { status: Self::describe(&inner, &settings), new_key })
    }

    /// Moves a running server. If the new port cannot be used, nothing changes: the server
    /// stays on the old port and the old port stays saved.
    pub fn set_port(&self, port: u16) -> Result<ControlMcpStatus, String> {
        let mut inner = self.lock()?;
        let mut settings = self.load()?;
        if inner.running.as_ref().is_some_and(|running| running.port == port) {
            return Ok(Self::describe(&inner, &settings));
        }
        self.ctx.with_db(|conn| settings::check_port(conn, port))?;
        settings.port = port;
        if !settings.enabled {
            self.save(&settings)?;
        } else {
            let listener = bind(port)?;
            self.save(&settings)?;
            match settings.key_hash {
                Some(hash) => {
                    self.shared.access.set(Some(hash));
                    if let Err(error) = self.run_on(&mut inner, listener, port) {
                        // Off the old port too, which is not the saved one any more.
                        self.shared.access.set(None);
                        Self::end(&mut inner);
                        inner.error = Some(error);
                    }
                }
                None => self.start(&mut inner, &settings),
            }
        }
        Ok(Self::describe(&inner, &settings))
    }

    /// The old key stops working at once, for a running server too.
    pub fn replace_key(&self) -> Result<ControlMcpChange, String> {
        let mut inner = self.lock()?;
        let mut settings = self.load()?;
        let key = settings::generate_key();
        let hash = settings::hash_key(&key);
        settings.key_hash = Some(hash);
        self.save(&settings)?;
        self.shared.end_tool_access();
        if inner.running.is_some() {
            self.shared.access.set(Some(hash));
        } else if settings.enabled {
            self.start(&mut inner, &settings);
        }
        Ok(ControlMcpChange { status: Self::describe(&inner, &settings), new_key: Some(key) })
    }
}

impl Drop for ControlMcp {
    fn drop(&mut self) {
        self.shared.access.set(None);
        self.shared.runs.cancel_all();
        if let Ok(inner) = self.inner.get_mut() {
            if let Some(running) = inner.running.take() {
                running.task.abort();
            }
        }
    }
}
