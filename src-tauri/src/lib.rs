// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! Tauri command definitions and app setup. Commands are thin wrappers around the shared
//! `AppContext` and the control MCP server: client operations and server starts and stops
//! delegate to `actions`, and the rest lock what they need and call `auth_server` or
//! `auth_client`. New commands must also be listed in `permissions/default.toml`.

mod access_tokens;
mod actions;
mod auth_client;
mod auth_server;
mod cimd;
mod client_assertion;
mod client_registration;
mod control_mcp;
mod db;
mod dcr;
mod discovery;
mod jwks_verify;
mod jws;
mod limits;
mod mcp;
mod mcp_probe;
mod net;
mod oauth_server;
mod redact;
mod request_log;
mod results;
mod secrets;

use std::sync::Arc;
use tauri::Manager;

use actions::AppContext;
use auth_server::RunningServers;
use control_mcp::{AccessMode, ActivityEntry, ControlMcp, ControlMcpChange, ControlMcpStatus, Listener, ControlMcpNotice, WaitingApproval};
use request_log::{LogEntryDetails, RequestLogView, RequestLogged};
use tauri_specta::Event;

#[tauri::command]
#[specta::specta]
fn create_server_config(
    ctx: tauri::State<'_, Arc<AppContext>>,
    config_name: String,
    auth_server_url: String,
    token_url: String,
) -> Result<(), String> {
    let conn = ctx.db.lock().map_err(|e| e.to_string())?;
    if let Ok(port) = auth_server::extract_port(&auth_server_url) {
        control_mcp::check_not_control_port(&conn, port)?;
    }
    auth_server::create(&conn, &config_name, &auth_server_url, &token_url).map(|_| ())
}

#[tauri::command]
#[specta::specta]
fn get_server_configs(
    ctx: tauri::State<'_, Arc<AppContext>>,
) -> Result<Vec<auth_server::ServerConfig>, String> {
    let conn = ctx.db.lock().map_err(|e| e.to_string())?;
    ctx.remember_secrets(&conn);
    let running = ctx.running.lock().map_err(|e| e.to_string())?;
    auth_server::get_all(&conn, &running)
}

#[tauri::command]
#[specta::specta]
fn delete_server_config(
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
) -> Result<(), String> {
    let conn = ctx.db.lock().map_err(|e| e.to_string())?;
    let mut running = ctx.running.lock().map_err(|e| e.to_string())?;
    auth_server::delete(&conn, &mut running, id)
}

#[tauri::command]
#[specta::specta]
fn add_client_to_server(
    ctx: tauri::State<'_, Arc<AppContext>>,
    auth_server_id: i64,
) -> Result<(), String> {
    let conn = ctx.db.lock().map_err(|e| e.to_string())?;
    auth_server::add_client(&conn, auth_server_id).map(|_| ())
}

#[tauri::command]
#[specta::specta]
fn set_server_client_signing_alg(ctx: tauri::State<'_, Arc<AppContext>>, id: i64, alg: String) -> Result<(), String> {
    let conn = ctx.db.lock().map_err(|e| e.to_string())?;
    auth_server::set_client_signing_alg(&conn, id, &alg)
}

/// Sets the public keys a server's client signs its assertions with: a JWKS, or a JWKS URL.
#[tauri::command]
#[specta::specta]
fn set_server_client_keys(ctx: tauri::State<'_, Arc<AppContext>>, id: i64, jwks: String, jwks_uri: String) -> Result<(), String> {
    let conn = ctx.db.lock().map_err(|e| e.to_string())?;
    auth_server::set_client_keys(&conn, id, &jwks, &jwks_uri)
}

#[tauri::command]
#[specta::specta]
async fn rotate_server_keys(ctx: tauri::State<'_, Arc<AppContext>>, id: i64) -> Result<(), String> {
    let ctx = Arc::clone(&ctx);
    // Generating an RSA key takes a moment; it runs off the async runtime.
    tauri::async_runtime::spawn_blocking(move || actions::rotate_server_keys(&ctx, id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
#[specta::specta]
fn delete_client(
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
) -> Result<(), String> {
    let conn = ctx.db.lock().map_err(|e| e.to_string())?;
    auth_server::delete_client(&conn, id)
}

#[tauri::command]
#[specta::specta]
fn get_client_configs(
    ctx: tauri::State<'_, Arc<AppContext>>,
) -> Result<Vec<auth_client::ClientConfig>, String> {
    let conn = ctx.db.lock().map_err(|e| e.to_string())?;
    ctx.remember_secrets(&conn);
    auth_client::get_all(&conn)
}

#[tauri::command]
#[specta::specta]
fn create_client_config(
    ctx: tauri::State<'_, Arc<AppContext>>,
    config: auth_client::ClientConfigInput,
) -> Result<(), String> {
    let conn = ctx.db.lock().map_err(|e| e.to_string())?;
    auth_client::create(&conn, &config).map(|_| ())
}

#[tauri::command]
#[specta::specta]
fn update_client_config(
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
    config: auth_client::ClientConfigInput,
) -> Result<(), String> {
    actions::update_client_config(&ctx, id, &config)
}

#[tauri::command]
#[specta::specta]
fn delete_client_config(
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
) -> Result<(), String> {
    actions::delete_client_config(&ctx, id)
}

#[tauri::command]
#[specta::specta]
fn update_server_settings(
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
    settings: auth_server::ServerSettingsInput,
) -> Result<(), String> {
    let conn = ctx.db.lock().map_err(|e| e.to_string())?;
    auth_server::update_settings(&conn, id, &settings)
}

#[tauri::command]
#[specta::specta]
fn add_user_to_server(
    ctx: tauri::State<'_, Arc<AppContext>>,
    server_id: i64,
    username: String,
    password: String,
    user_data: Option<String>,
) -> Result<(), String> {
    let conn = ctx.db.lock().map_err(|e| e.to_string())?;
    auth_server::add_user(&conn, server_id, &username, &password, user_data.as_deref()).map(|_| ())
}

#[tauri::command]
#[specta::specta]
fn update_user(
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
    password: String,
    user_data: String,
) -> Result<(), String> {
    let conn = ctx.db.lock().map_err(|e| e.to_string())?;
    auth_server::update_user(&conn, id, &password, &user_data)
}

#[tauri::command]
#[specta::specta]
fn delete_user(
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
) -> Result<(), String> {
    let conn = ctx.db.lock().map_err(|e| e.to_string())?;
    auth_server::delete_user(&conn, id)
}

#[tauri::command]
#[specta::specta]
fn start_server(
    app_handle: tauri::AppHandle,
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
) -> Result<(), String> {
    actions::start_server(&ctx, id, Some(app_handle))
}

#[tauri::command]
#[specta::specta]
fn stop_server(
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
) -> Result<(), String> {
    actions::stop_server(&ctx, id)
}

#[tauri::command]
#[specta::specta]
fn restart_server(
    app_handle: tauri::AppHandle,
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
) -> Result<(), String> {
    actions::restart_server(&ctx, id, Some(app_handle))
}

#[tauri::command]
#[specta::specta]
fn get_callback_url() -> String {
    auth_client::callback_url()
}

#[tauri::command]
#[specta::specta]
async fn authorize_client(ctx: tauri::State<'_, Arc<AppContext>>, id: i64) -> Result<auth_client::AuthResponse, String> {
    actions::authorize(&ctx, id).await
}

#[tauri::command]
#[specta::specta]
async fn refresh_token(ctx: tauri::State<'_, Arc<AppContext>>, id: i64) -> Result<auth_client::AuthResponse, String> {
    actions::refresh(&ctx, id).await
}

#[tauri::command]
#[specta::specta]
fn cancel_authorization(ctx: tauri::State<'_, Arc<AppContext>>, id: i64) -> Result<(), String> {
    ctx.pending.cancel(id);
    Ok(())
}

#[tauri::command]
#[specta::specta]
async fn fetch_server_metadata(
    ctx: tauri::State<'_, Arc<AppContext>>,
    issuer_url: String,
    resource_url: String,
    resource_kind: discovery::ResourceKind,
) -> Result<discovery::ServerMetadataResponse, discovery::DiscoveryFailure> {
    actions::discover(&ctx, &resource_url, resource_kind, &issuer_url).await
}

#[tauri::command]
#[specta::specta]
async fn call_resource(
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
    access_token: String,
) -> Result<auth_client::AuthResponse, String> {
    actions::call_resource(&ctx, id, &access_token).await
}

#[tauri::command]
#[specta::specta]
async fn probe_mcp(
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
    access_token: String,
) -> Result<mcp_probe::ProbeReport, String> {
    actions::probe_mcp(&ctx, id, &access_token).await
}

#[tauri::command]
#[specta::specta]
async fn register_client(
    ctx: tauri::State<'_, Arc<AppContext>>,
    registration_endpoint: String,
    client_name: String,
    scopes: String,
    token_auth_method: client_registration::TokenAuthMethod,
    signing_alg: String,
    jwks: String,
) -> Result<auth_client::AuthResponse, String> {
    actions::register_client(&ctx, &registration_endpoint, &client_name, &scopes, token_auth_method, &signing_alg, &jwks).await
}

/// Generates a new key for a config's `private_key_jwt`: `algorithm` is RS256 or ML-DSA-65.
#[tauri::command]
#[specta::specta]
async fn generate_client_key(ctx: tauri::State<'_, Arc<AppContext>>, id: i64, algorithm: String) -> Result<(), String> {
    let ctx = Arc::clone(&ctx);
    // Generating an RSA key takes a moment; it runs off the async runtime.
    tauri::async_runtime::spawn_blocking(move || actions::set_client_key(&ctx, id, actions::ClientKeySource::Generate(&algorithm)))
        .await
        .map_err(|e| e.to_string())?
}

/// Saves a PEM private key (RSA or ML-DSA-65) for a config's `private_key_jwt`.
#[tauri::command]
#[specta::specta]
fn import_client_key(ctx: tauri::State<'_, Arc<AppContext>>, id: i64, pem: String) -> Result<(), String> {
    actions::set_client_key(&ctx, id, actions::ClientKeySource::Import(&pem))
}

#[tauri::command]
#[specta::specta]
fn remove_client_key(ctx: tauri::State<'_, Arc<AppContext>>, id: i64) -> Result<(), String> {
    actions::set_client_key(&ctx, id, actions::ClientKeySource::Remove)
}

#[tauri::command]
#[specta::specta]
async fn verify_client_document(
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
) -> Result<Vec<client_registration::CheckResult>, String> {
    actions::verify_client_document(&ctx, id).await
}

#[tauri::command]
#[specta::specta]
async fn verify_token(
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
    token: String,
) -> Result<Vec<client_registration::CheckResult>, String> {
    actions::verify_token(&ctx, id, &token).await
}

#[tauri::command]
#[specta::specta]
async fn introspect_token(
    ctx: tauri::State<'_, Arc<AppContext>>,
    id: i64,
    access_token: String,
) -> Result<auth_client::AuthResponse, String> {
    actions::introspect_token(&ctx, id, &access_token).await
}

#[tauri::command]
#[specta::specta]
fn get_control_mcp_status(control: tauri::State<'_, ControlMcp>) -> Result<ControlMcpStatus, String> {
    control.status()
}

#[tauri::command]
#[specta::specta]
fn set_control_mcp_enabled(control: tauri::State<'_, ControlMcp>, enabled: bool) -> Result<ControlMcpChange, String> {
    control.set_enabled(enabled)
}

#[tauri::command]
#[specta::specta]
fn set_control_mcp_port(control: tauri::State<'_, ControlMcp>, port: u16) -> Result<ControlMcpStatus, String> {
    control.set_port(port)
}

#[tauri::command]
#[specta::specta]
fn replace_control_mcp_key(control: tauri::State<'_, ControlMcp>) -> Result<ControlMcpChange, String> {
    control.replace_key()
}

#[tauri::command]
#[specta::specta]
fn set_control_mcp_access_mode(control: tauri::State<'_, ControlMcp>, access_mode: AccessMode) -> Result<ControlMcpStatus, String> {
    control.set_access_mode(access_mode)
}

#[tauri::command]
#[specta::specta]
fn get_waiting_approvals(control: tauri::State<'_, ControlMcp>) -> Result<Vec<WaitingApproval>, String> {
    Ok(control.waiting_approvals())
}

#[tauri::command]
#[specta::specta]
fn approve_change(control: tauri::State<'_, ControlMcp>, id: i64) -> Result<(), String> {
    control.approve(id)
}

#[tauri::command]
#[specta::specta]
fn deny_change(control: tauri::State<'_, ControlMcp>, id: i64) -> Result<(), String> {
    control.deny(id)
}

#[tauri::command]
#[specta::specta]
fn get_control_mcp_activity(control: tauri::State<'_, ControlMcp>) -> Result<Vec<ActivityEntry>, String> {
    control.activity()
}

#[tauri::command]
#[specta::specta]
fn clear_control_mcp_activity(control: tauri::State<'_, ControlMcp>) -> Result<(), String> {
    control.clear_activity();
    Ok(())
}

/// The secrets to hide, or None when the window asks for the real values.
fn secrets_to_hide(ctx: &AppContext, reveal: bool) -> Result<Option<Vec<String>>, String> {
    if reveal {
        return Ok(None);
    }
    ctx.with_db(|conn| ctx.known_secrets(conn)).map(Some)
}

// Async so that redaction does not run on the main thread.
#[tauri::command]
#[specta::specta]
async fn get_request_log(ctx: tauri::State<'_, Arc<AppContext>>, reveal: bool) -> Result<RequestLogView, String> {
    Ok(ctx.request_log.view(secrets_to_hide(&ctx, reveal)?))
}

#[tauri::command]
#[specta::specta]
async fn get_request_log_details(
    ctx: tauri::State<'_, Arc<AppContext>>,
    ids: Vec<i64>,
    reveal: bool,
) -> Result<Vec<LogEntryDetails>, String> {
    Ok(ctx.request_log.details(&ids, secrets_to_hide(&ctx, reveal)?))
}

#[tauri::command]
#[specta::specta]
fn clear_request_log(ctx: tauri::State<'_, Arc<AppContext>>) -> Result<(), String> {
    ctx.request_log.clear();
    Ok(())
}

/// Passes the control MCP server's notices to the windows.
struct AppListener(tauri::AppHandle);

impl Listener for AppListener {
    fn notify(&self, notice: ControlMcpNotice) {
        if notice == ControlMcpNotice::Approvals {
            if let Some(window) = self.0.get_webview_window("main") {
                let waiting = self.0.try_state::<ControlMcp>().is_some_and(|control| !control.waiting_approvals().is_empty());
                let attention = waiting.then_some(tauri::UserAttentionType::Informational);
                let _ = window.request_user_attention(attention);
            }
        }
        if let Err(e) = notice.emit(&self.0) {
            log::warn!("could not notify the UI: {}", e);
        }
    }

    fn app_handle(&self) -> Option<tauri::AppHandle> {
        Some(self.0.clone())
    }
}

/// Single source for the command list and event types, shared by the invoke
/// handler and the TypeScript bindings export.
fn specta_builder() -> tauri_specta::Builder<tauri::Wry> {
    tauri_specta::Builder::<tauri::Wry>::new()
        .commands(tauri_specta::collect_commands![
            create_server_config,
            get_server_configs,
            delete_server_config,
            add_client_to_server,
            delete_client,
            set_server_client_signing_alg,
            set_server_client_keys,
            generate_client_key,
            import_client_key,
            remove_client_key,
            rotate_server_keys,
            get_client_configs,
            create_client_config,
            update_client_config,
            delete_client_config,
            update_server_settings,
            add_user_to_server,
            update_user,
            delete_user,
            start_server,
            stop_server,
            restart_server,
            get_callback_url,
            authorize_client,
            refresh_token,
            cancel_authorization,
            fetch_server_metadata,
            call_resource,
            probe_mcp,
            register_client,
            verify_client_document,
            verify_token,
            introspect_token,
            get_control_mcp_status,
            set_control_mcp_enabled,
            set_control_mcp_port,
            replace_control_mcp_key,
            set_control_mcp_access_mode,
            get_waiting_approvals,
            approve_change,
            deny_change,
            get_control_mcp_activity,
            clear_control_mcp_activity,
            get_request_log,
            get_request_log_details,
            clear_request_log,
        ])
        .events(tauri_specta::collect_events![
            oauth_server::ResourceAccessInfo,
            oauth_server::ServerUsersChanged,
            oauth_server::ServerClientsChanged,
            oauth_server::ClientMetadataFetched,
            ControlMcpNotice,
            RequestLogged
        ])
        // The only i64s crossing the bridge are SQLite row IDs, token expiries
        // in seconds and times in milliseconds, far below 2^53.
        .dangerously_cast_bigints_to_number()
}

#[cfg(any(debug_assertions, test))]
const BINDINGS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../ui/src/bindings.ts");

#[cfg(any(debug_assertions, test))]
fn export_bindings(builder: &tauri_specta::Builder<tauri::Wry>, path: &std::path::Path) {
    builder
        .export(specta_typescript::Typescript::default(), path)
        .expect("failed to export TypeScript bindings");
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
  let builder = specta_builder();

  #[cfg(debug_assertions)]
  export_bindings(&builder, std::path::Path::new(BINDINGS_PATH));

  tauri::Builder::default()
    .plugin(tauri_plugin_updater::Builder::new().build())
    .plugin(tauri_plugin_process::init())
    .plugin(tauri_plugin_dialog::init())
    .invoke_handler(builder.invoke_handler())
    .setup(move |app| {
      builder.mount_events(app);

      if cfg!(debug_assertions) {
        app.handle().plugin(
          tauri_plugin_log::Builder::default()
            .level(log::LevelFilter::Info)
            .build(),
        )?;
      }

      let app_data_dir = app.path().app_data_dir()
        .expect("failed to resolve app data directory");
      let conn = db::init(app_data_dir)
        .expect("failed to initialize database");
      let runtime = tokio::runtime::Runtime::new()
          .expect("failed to create tokio runtime");
      let ctx = Arc::new(AppContext::new(conn, RunningServers::new(runtime)));
      let handle = app.handle().clone();
      ctx.request_log.set_listener(move |event| {
        if let Err(e) = event.emit(&handle) {
          log::warn!("could not notify the UI: {}", e);
        }
      });
      let control = ControlMcp::new(ctx.clone(), Arc::new(AppListener(app.handle().clone())))?;
      control.start_if_enabled();
      app.manage(ctx);
      app.manage(control);

      Ok(())
    })
    .build(tauri::generate_context!())
    .expect("error while running tauri application")
    .run(|app, event| {
      if let tauri::RunEvent::Exit = event {
        if let Some(control) = app.try_state::<ControlMcp>() {
          control.stop();
        }
      }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fails when a command or DTO signature changes without regenerating
    /// `ui/src/bindings.ts`. `UPDATE_BINDINGS=1` rewrites the file instead.
    #[test]
    fn bindings_are_current() {
        let builder = specta_builder();
        let committed_path = std::path::Path::new(BINDINGS_PATH);

        if std::env::var_os("UPDATE_BINDINGS").is_some_and(|v| !v.is_empty()) {
            export_bindings(&builder, committed_path);
            return;
        }

        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let generated_path = dir.path().join("bindings.ts");
        export_bindings(&builder, &generated_path);

        let generated = std::fs::read_to_string(&generated_path).expect("failed to read generated bindings");
        let committed = std::fs::read_to_string(committed_path).unwrap_or_default();
        assert!(
            generated == committed,
            "ui/src/bindings.ts is out of date. Regenerate it with \
             `UPDATE_BINDINGS=1 cargo test bindings_are_current` (from src-tauri/) \
             or by running the app with `cargo tauri dev`."
        );
    }
}
