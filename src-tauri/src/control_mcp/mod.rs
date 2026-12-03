// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The control MCP server: lets AI tools on this machine read what the app knows. It listens on
//! 127.0.0.1 only, is off by default, and has nothing to do with the `/mcp` test endpoint of the
//! OAuth servers. This module owns its lifecycle.
//!
//! Lock order: `inner` before the database. Nothing here needs an async context.

mod http;
mod settings;
#[cfg(test)]
mod tests;
mod tools;
mod views;

use serde::Serialize;
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::task::JoinHandle;

use crate::actions::AppContext;
use http::Access;
use settings::Settings;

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
    access: Arc<Access>,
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
    pub fn new(ctx: Arc<AppContext>) -> Result<Self, String> {
        let runtime = ctx.running.lock().map_err(|e| e.to_string())?.handle();
        Ok(Self { ctx, runtime, access: Arc::default(), inner: Mutex::default() })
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
        ControlMcpStatus { enabled: settings.enabled, port: settings.port, has_key: settings.key_hash.is_some(), run }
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
        let server = http::serve(listener, port, self.access.clone(), Arc::downgrade(&self.ctx));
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
        self.access.set(Some(hash));
        let started = bind(settings.port).and_then(|listener| self.run_on(inner, listener, settings.port));
        if let Err(error) = started {
            log::warn!("control MCP server did not start: {}", error);
            self.access.set(None);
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
        self.access.set(None);
        if let Ok(mut inner) = self.lock() {
            Self::end(&mut inner);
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
            self.access.set(None);
            Self::end(&mut inner);
            inner.error = None;
            self.save(&settings)?;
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
                    self.access.set(Some(hash));
                    if let Err(error) = self.run_on(&mut inner, listener, port) {
                        // Off the old port too, which is not the saved one any more.
                        self.access.set(None);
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
        if inner.running.is_some() {
            self.access.set(Some(hash));
        } else if settings.enabled {
            self.start(&mut inner, &settings);
        }
        Ok(ControlMcpChange { status: Self::describe(&inner, &settings), new_key: Some(key) })
    }
}

impl Drop for ControlMcp {
    fn drop(&mut self) {
        self.access.set(None);
        if let Ok(inner) = self.inner.get_mut() {
            if let Some(running) = inner.running.take() {
                running.task.abort();
            }
        }
    }
}
