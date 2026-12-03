// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The list of what AI tools called, over real loopback HTTP.

use super::*;
use crate::control_mcp::activity::{ActivityEntry, ActivityOutcome};

pub fn shown(app: &App) -> String {
    serde_json::to_string(&app.control.activity().unwrap()).unwrap()
}

fn newest(app: &App) -> ActivityEntry {
    app.control.activity().unwrap().remove(0)
}

fn outcome(app: &App) -> (ActivityOutcome, bool) {
    let entry = newest(app);
    (entry.outcome, entry.approved)
}

fn eventually(what: &str, done: impl Fn() -> bool) {
    let started = std::time::Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(10), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn notices(app: &App) -> usize {
    app.notices.0.lock().unwrap().iter().filter(|notice| **notice == ControlMcpNotice::Activity).count()
}

#[test]
fn each_call_is_recorded_with_its_tool_outcome_and_subject() {
    let app = App::started();
    app.sql(&config_sql("mine"));
    app.ok("list_servers", json!({}));
    app.ok("get_client_config", json!({ "configId": 1 }));
    app.error("get_client_config", json!({ "configId": 77 }));
    app.error("start_server", json!({ "serverId": 1 }));
    app.add_result(Some(1), OperationKind::Refresh, |r| r.failed("no"));
    app.ok("get_result", json!({ "resultId": 1 }));
    let list = app.control.activity().unwrap();
    let seen: Vec<_> =
        list.iter().map(|entry| (entry.tool.as_str(), entry.outcome, entry.subject.as_ref().map(|subject| subject.name.as_str()))).collect();
    assert_eq!(
        seen,
        [
            ("get_result", ActivityOutcome::Ok, Some("mine")),
            ("start_server", ActivityOutcome::Failed, None),
            ("get_client_config", ActivityOutcome::Failed, None),
            ("get_client_config", ActivityOutcome::Ok, Some("mine")),
            ("list_servers", ActivityOutcome::Ok, None),
        ]
    );
    assert!(list.iter().all(|entry| entry.at > 1_700_000_000_000 && entry.count == 1 && !entry.approved));

    app.sql("INSERT INTO oauth_client_configs (id, name, issuer_url, authorization_url, token_url, client_id, client_secret) VALUES (77, 'later', '', '', '', '', '')");
    assert!(!shown(&app).contains("later"), "an id used later is not what the call was about");
    app.sql("DELETE FROM oauth_client_configs WHERE id = 1");
    assert_eq!(newest(&app).subject.unwrap().name, "mine", "kept after it was deleted");
}

#[test]
fn only_authenticated_tool_calls_are_recorded() {
    let app = App::started();
    let call = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "list_servers" } }).to_string();
    let with = |name: &'static str, value: &str| {
        let mut headers = app.headers();
        headers.retain(|(existing, _)| *existing != name);
        headers.push((name, value.to_string()));
        app.request("POST", "/mcp", &headers, &call).status
    };
    assert_eq!(with("Authorization", "Bearer wrong"), 401);
    assert_eq!(with("Authorization", ""), 401);
    assert_eq!(with("Origin", "http://localhost:1"), 403);
    assert_eq!(with("Host", "evil.example"), 403);
    app.rpc("initialize", json!({ "protocolVersion": "2025-06-18" }));
    app.rpc("tools/list", json!({}));
    assert!(app.control.activity().unwrap().is_empty());
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(notices(&app), 0);
}

#[test]
fn nothing_a_caller_sends_is_recorded() {
    let app = App::full();
    app.sql(&config_sql("mine"));
    let planted = "PLANTEDargument01";
    app.rpc("tools/call", json!({ "name": planted, "arguments": { "configId": 1, planted: planted } }));
    assert_eq!((newest(&app).tool.as_str(), newest(&app).subject), ("unknown tool", None));
    app.error("explain_field", json!({ "field": planted }));
    app.error("get_client_config", json!({ "configId": planted }));
    app.error("get_login_status", json!({ "runId": 1, "configId": 1, planted: planted }));
    app.error("start_server", json!({ planted: 1 }));
    app.ok("create_client_config", json!({ "name": "tool made", "grantType": "client_credentials", "tokenUrl": "https://t.test/", "clientId": planted, "scopes": planted }));
    app.ok("discover", json!({ "issuerUrl": format!("https://{planted}.test/{planted}") }));
    assert_eq!(app.control.activity().unwrap().len(), 7);
    assert!(!shown(&app).contains("PLANTED"), "{}", shown(&app));
    assert!(shown(&app).contains("tool made"), "{}", shown(&app));
}

#[test]
fn a_change_follows_the_users_decision() {
    let app = App::full();
    app.sql(&config_sql("mine"));
    let ask = |url: &str| {
        let answer = app.ok("update_client_config", json!({ "configId": 1, "tokenUrl": url }));
        assert_eq!(outcome(&app), (ActivityOutcome::WaitingForApproval, false));
        answer["approvalId"].as_i64().unwrap()
    };
    app.sql("UPDATE oauth_client_configs SET grant_type = 'authorization_code'");
    app.control.approve(ask("https://a.test/token")).unwrap();
    assert_eq!(outcome(&app), (ActivityOutcome::Ok, true));
    app.control.deny(ask("https://b.test/token")).unwrap();
    assert_eq!(outcome(&app), (ActivityOutcome::Denied, false));
    app.error("update_client_config", json!({ "configId": 1, "tokenUrl": "https://b.test/token" }));
    assert_eq!(outcome(&app), (ActivityOutcome::Failed, false), "refused, because it was just denied");
    ask("https://c.test/token");
    app.shared_approvals_older();
    assert_eq!(outcome(&app), (ActivityOutcome::Expired, false));
    let stale = ask("https://d.test/token");
    app.sql("UPDATE oauth_client_configs SET token_url = 'https://e.test/token'");
    assert!(app.control.approve(stale).is_err());
    assert_eq!(outcome(&app), (ActivityOutcome::Failed, false));
    ask("https://f.test/token");
    app.control.set_access_mode(AccessMode::ReadOnly).unwrap();
    assert_eq!(outcome(&app), (ActivityOutcome::Cancelled, false));
}

#[test]
fn a_run_follows_its_approval_and_its_result() {
    let app = App::full();
    let (id, _) = app.local_server();
    app.ok("add_server_client", json!({ "serverId": id }));
    crate::actions::start_server(&app.ctx, id, None).unwrap();
    let client = app.ok("list_servers", json!({}))["servers"][0]["clients"][0]["id"].clone();
    let config = app.ok("create_client_config", json!({ "name": "local", "grantType": "client_credentials", "useServerClientId": client }));
    let config = json!({ "configId": config["configId"] });
    app.ok("start_login", config.clone());
    eventually("the login ends", || outcome(&app) == (ActivityOutcome::Ok, false));

    // An error answer of the other side counts as failed.
    app.sql("UPDATE oauth_client_configs SET client_secret = 'a-wrong-secret'");
    app.ok("start_login", config);
    eventually("the login ends", || outcome(&app) == (ActivityOutcome::Failed, false));
    crate::actions::stop_server(&app.ctx, id).unwrap();

    let closed = free_port();
    app.sql(&config_sql("outside"));
    app.sql(&format!("UPDATE oauth_client_configs SET grant_type = 'client_credentials', token_url = 'http://127.0.0.1:{closed}/t' WHERE name = 'outside'"));
    let answer = app.ok("start_login", json!({ "configId": 2 }));
    assert_eq!(outcome(&app), (ActivityOutcome::WaitingForApproval, false));
    app.control.approve(answer["approvalId"].as_i64().unwrap()).unwrap();
    eventually("the approved login fails", || outcome(&app) == (ActivityOutcome::Failed, true));
}

#[test]
fn polling_does_not_flood_the_list() {
    let app = App::full();
    app.sql(&config_sql("mine"));
    let answer = app.ok("start_login", json!({ "configId": 1 }));
    for _ in 0..80 {
        app.ok("get_approval", json!({ "approvalId": answer["approvalId"] }));
        app.error("get_approval", json!({ "approvalId": 3 }));
    }
    let list = app.control.activity().unwrap();
    let seen: Vec<_> = list.iter().map(|entry| (entry.tool.as_str(), entry.outcome, entry.count)).collect();
    assert_eq!(
        seen,
        [
            ("get_approval", ActivityOutcome::Failed, 80),
            ("get_approval", ActivityOutcome::Ok, 80),
            ("start_login", ActivityOutcome::WaitingForApproval, 1),
        ]
    );
}

#[test]
fn ai_tools_cannot_read_or_clear_it_and_it_outlives_the_key_and_the_server() {
    let app = App::full();
    app.ok("list_servers", json!({}));
    let tools = app.rpc("tools/list", json!({})).to_string().to_lowercase();
    assert!(!tools.contains("activity"));
    app.control.set_access_mode(AccessMode::ReadOnly).unwrap();
    app.control.replace_key().unwrap();
    app.control.set_enabled(false).unwrap();
    assert_eq!(app.control.activity().unwrap().len(), 1);
    app.control.clear_activity();
    assert!(app.control.activity().unwrap().is_empty());
}

#[test]
fn clearing_leaves_approvals_waiting() {
    let app = App::full();
    app.sql(&config_sql("mine"));
    let answer = app.ok("start_login", json!({ "configId": 1 }));
    app.control.clear_activity();
    assert_eq!(app.control.waiting_approvals().len(), 1);
    app.control.deny(answer["approvalId"].as_i64().unwrap()).unwrap();
    assert!(app.control.activity().unwrap().is_empty());
}

#[test]
fn the_window_is_told_about_many_calls_at_once() {
    let app = App::started();
    for _ in 0..30 {
        app.ok("list_servers", json!({}));
    }
    eventually("a notice", || notices(&app) > 0);
    let sent = notices(&app);
    app.ok("list_servers", json!({}));
    eventually("another notice", || notices(&app) > sent);
    assert!(notices(&app) < 15, "{}", notices(&app));
}

#[test]
fn reading_the_list_while_tools_run_does_not_deadlock() {
    let app = App::full();
    app.local_server();
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| {
                for _ in 0..30 {
                    app.call("start_server", json!({ "serverId": 1 }));
                    app.call("stop_server", json!({ "serverId": 1 }));
                }
            });
        }
        for _ in 0..200 {
            app.control.activity().unwrap();
        }
    });
    let _ = crate::actions::stop_server(&app.ctx, 1);
}

impl App {
    fn shared_approvals_older(&self) {
        self.control.shared.approvals.make_older(crate::control_mcp::approvals::LIFETIME);
    }

    fn local_server(&self) -> (i64, u16) {
        let port = free_port();
        let url = format!("http://localhost:{port}");
        let id = self.ctx.with_db(|conn| auth_server::create(conn, "local", &format!("{url}/authorize"), &format!("{url}/token"))).unwrap();
        (id, port)
    }
}
