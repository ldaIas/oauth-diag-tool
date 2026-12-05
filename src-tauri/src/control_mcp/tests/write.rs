// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The tools that change something, over real loopback HTTP.

use super::*;
use crate::actions;
use crate::auth_client::{self, ClientConfig};
use crate::control_mcp::approvals::{LIFETIME, MAX_WAITING};

const WRITE_TOOLS: [&str; 9] = [
    "create_server",
    "update_server",
    "add_server_client",
    "start_server",
    "stop_server",
    "restart_server",
    "rotate_server_keys",
    "create_client_config",
    "update_client_config",
];
const SECRET: &str = "PLANTEDclientsecret";

impl App {
    pub(super) fn full() -> Self {
        let app = Self::started();
        app.control.set_access_mode(AccessMode::FullControl).unwrap();
        app
    }

    /// A configuration the user made and signs in with, at https://idp.test.
    fn user_login(&self) -> i64 {
        self.user_config("authorization_code", "")
    }

    /// A client_credentials configuration of the user with a saved secret.
    fn user_secret(&self) -> i64 {
        self.user_config("client_credentials", SECRET)
    }

    fn user_config(&self, grant: &str, secret: &str) -> i64 {
        self.sql(&format!(
            "INSERT INTO oauth_client_configs (name, issuer_url, authorization_url, token_url, client_id, client_secret, grant_type)
             VALUES ('mine', 'https://idp.test', 'https://idp.test/authorize', 'https://idp.test/token', 'client', '{secret}', '{grant}')"
        ));
        self.ctx.with_db(|conn| Ok(conn.last_insert_rowid())).unwrap()
    }

    fn saved(&self, id: i64) -> ClientConfig {
        self.ctx.with_db(auth_client::get_all).unwrap().into_iter().find(|config| config.id == id).unwrap()
    }

    fn server(&self, name: &str) -> (i64, u16) {
        let port = free_port();
        let url = format!("http://localhost:{port}");
        let id = self.ctx.with_db(|conn| auth_server::create(conn, name, &format!("{url}/authorize"), &format!("{url}/token"))).unwrap();
        (id, port)
    }

    fn server_client(&self, server_id: i64) -> i64 {
        self.ctx.with_db(|conn| auth_server::add_client(conn, server_id)).unwrap()
    }

    fn update(&self, id: i64, mut fields: Value) -> Value {
        fields["configId"] = id.into();
        self.ok("update_client_config", fields)
    }

    /// Asserts that the change waits, and returns its approval id.
    fn waits(&self, tool: &str, arguments: Value) -> i64 {
        let before = dump(self);
        let answer = self.ok(tool, arguments.clone());
        assert_eq!(answer["status"], "waiting_for_approval", "{tool} {arguments}");
        assert!(!answer["reasons"].as_array().unwrap().is_empty());
        assert_eq!(dump(self), before, "nothing changes before the decision");
        answer["approvalId"].as_i64().unwrap()
    }

    fn update_waits(&self, id: i64, mut fields: Value) -> i64 {
        fields["configId"] = id.into();
        self.waits("update_client_config", fields)
    }

    /// Asserts that the change is made at once.
    fn update_done(&self, id: i64, fields: Value) {
        assert_eq!(self.update(id, fields.clone())["status"], "done", "{fields}");
    }

    fn approval(&self, id: i64) -> Value {
        self.ok("get_approval", json!({ "approvalId": id }))
    }

    /// Ends all waiting approvals, so that the limit does not get in the way of a long test.
    fn deny_all(&self) {
        for approval in self.control.waiting_approvals() {
            self.control.deny(approval.id).unwrap();
        }
    }

    fn prompt(&self) -> String {
        serde_json::to_string(&self.control.waiting_approvals()).unwrap()
    }
}

fn valid_arguments(tool: &str) -> Value {
    match tool {
        "create_server" => json!({ "name": "n" }),
        "create_client_config" => json!({ "name": "n", "tokenUrl": "https://t.test/token", "clientId": "c", "grantType": "client_credentials" }),
        "update_client_config" => json!({ "configId": 1 }),
        "update_server" => json!({ "serverId": 1 }),
        _ => json!({ "serverId": 1 }),
    }
}

#[test]
fn in_read_only_mode_write_tools_are_neither_listed_nor_accepted() {
    let app = App::started();
    app.user_secret();
    app.server("s");
    let before = dump(&app);
    let listed = app.rpc("tools/list", json!({})).to_string();
    for tool in WRITE_TOOLS {
        assert!(!listed.contains(&format!("\"{tool}\"")), "{tool}");
        assert!(app.error(tool, valid_arguments(tool)).contains("read-only"), "{tool}");
        assert!(app.error(tool, json!({ "bad": 1 })).contains("read-only"), "{tool}");
    }
    assert!(app.error("get_approval", json!({ "approvalId": 1 })).contains("read-only"));
    assert_eq!(dump(&app), before);
    assert!(app.rpc("initialize", json!({ "protocolVersion": "2025-06-18" }))["instructions"].as_str().unwrap().contains("read-only"));
}

#[test]
fn in_full_control_the_tools_are_listed_with_strict_schemas() {
    let app = App::full();
    let tools = app.rpc("tools/list", json!({}))["tools"].as_array().unwrap().clone();
    let find = |name: &str| tools.iter().find(|tool| tool["name"] == name).unwrap_or_else(|| panic!("{name}")).clone();
    for name in WRITE_TOOLS {
        let tool = find(name);
        assert_eq!(tool["annotations"]["readOnlyHint"], false, "{name}");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        let destructive = !matches!(name, "create_server" | "add_server_client" | "start_server" | "rotate_server_keys" | "create_client_config");
        assert_eq!(tool["annotations"]["destructiveHint"], destructive, "{name}");
    }
    assert_eq!(find("get_approval")["annotations"]["readOnlyHint"], true);
    assert_eq!(find("list_servers")["annotations"]["readOnlyHint"], true);
    let names: Vec<_> = tools.iter().map(|tool| tool["name"].as_str().unwrap()).collect();
    for word in ["delete", "approve", "deny", "authorize", "register", "user"] {
        assert!(!names.iter().any(|name| name.contains(word) && *name != "get_approval"), "{word}: {names:?}");
    }
    let instructions = app.rpc("initialize", json!({ "protocolVersion": "2025-06-18" }))["instructions"].as_str().unwrap().to_string();
    assert!(instructions.contains("waiting_for_approval") && !instructions.contains("read-only"));
}

#[test]
fn the_mode_takes_effect_at_once_and_is_kept() {
    let app = App::started();
    let args = json!({ "name": "n" });
    assert!(app.error("create_server", args.clone()).contains("read-only"));
    assert_eq!(app.control.set_access_mode(AccessMode::FullControl).unwrap().access_mode, AccessMode::FullControl);
    app.ok("create_server", args.clone());
    app.control.set_enabled(false).unwrap();
    app.control.set_enabled(true).unwrap();
    assert_eq!(app.control.status().unwrap().access_mode, AccessMode::FullControl);
    app.control.set_access_mode(AccessMode::ReadOnly).unwrap();
    assert!(app.error("create_server", args).contains("read-only"));
}

#[test]
fn a_call_that_waits_for_the_database_sees_the_newest_mode_and_key() {
    for switch in ["UPDATE control_mcp_settings SET access_mode = 'read_only'", "UPDATE control_mcp_settings SET key_hash = ''", "UPDATE control_mcp_settings SET enabled = 0"] {
        let app = App::full();
        std::thread::scope(|scope| {
            let conn = app.ctx.db.lock().unwrap();
            let call = scope.spawn(|| app.call("create_server", json!({ "name": "late" })));
            std::thread::sleep(Duration::from_millis(150));
            conn.execute_batch(switch).unwrap();
            drop(conn);
            assert!(call.join().unwrap().1, "{switch}");
        });
        assert!(!dump(&app).contains("late"));
    }
}

#[test]
fn the_mode_is_checked_together_with_the_write() {
    // The first check passes; the mode ends before the change itself gets the database.
    let app = App::full();
    let tools = crate::control_mcp::tools::ControlTools {
        ctx: app.ctx.clone(),
        shared: app.control.shared.clone(),
        key: settings::hash_key(&app.key),
    };
    app.control.set_access_mode(AccessMode::ReadOnly).unwrap();
    let change = crate::control_mcp::changes::Change::CreateServer { name: "late".into(), port: None };
    assert!(tools.change(&change).is_err());
    assert!(!dump(&app).contains("late"));
}

#[test]
fn create_server_picks_or_checks_the_port() {
    let app = App::full();
    let port = free_port();
    let made = app.ok("create_server", json!({ "name": " mine ", "port": port }));
    assert_eq!((&made["status"], &made["server"]["name"], &made["server"]["port"]), (&json!("done"), &json!("mine"), &json!(port)));
    assert_eq!(made["server"]["running"], false);
    assert_eq!(made["server"]["tokenUrl"], format!("http://localhost:{port}/token"));

    for taken in [port, app.port, auth_client::CALLBACK_PORT] {
        app.error("create_server", json!({ "name": "n", "port": taken }));
    }
    for bad in [json!(80), json!(0), json!(-1), json!(70000), json!("9500"), json!(1.5), json!(null)] {
        assert!(app.error("create_server", json!({ "name": "n", "port": bad })).contains("port must be"), "{bad}");
    }
    let auto = app.ok("create_server", json!({ "name": "auto" }))["server"]["port"].as_u64().unwrap() as u16;
    assert!(auto >= 9500 && auto != port && auto != app.port);
    let next = app.ok("create_server", json!({ "name": "auto" }))["server"]["port"].as_u64().unwrap() as u16;
    assert_ne!(auto, next);
}

#[test]
fn arguments_are_checked_strictly() {
    let app = App::full();
    let id = app.user_secret();
    app.server("s");
    let before = dump(&app);
    for tool in WRITE_TOOLS {
        assert!(app.error(tool, json!({ "extra": 1 })).contains("Unknown argument"), "{tool}");
        assert_eq!(app.error(tool, json!([])), "arguments must be an object");
        assert!(app.call(tool, json!({})).1, "{tool} needs something");
    }
    for name in [json!(""), json!("  "), json!("a\u{202e}b"), json!("a\nb"), json!("x".repeat(101)), json!(5), json!(null)] {
        for tool in ["create_server", "create_client_config"] {
            let mut args = valid_arguments(tool);
            args["name"] = name.clone();
            assert!(app.error(tool, args).contains("name"), "{tool} {name}");
        }
    }
    for field in ["issuerUrl", "authorizationUrl", "tokenUrl", "resourceUrl", "mcpUrl"] {
        for bad in ["javascript:alert(1)", "file:///x", "https://u:p@h.test/", "https://h.test/'+x+'", "//h.test", "https://"] {
            assert!(app.error("update_client_config", json!({ "configId": id, field: bad })).contains(field), "{field} {bad}");
        }
    }
    for bad in [
        json!({ "grantType": "password" }),
        json!({ "grantType": 1 }),
        json!({ "registrationMode": "other" }),
        json!({ "tokenAuthMethod": "private_key_jwt" }),
        json!({ "tokenAuthMethod": "none" }),
        json!({ "tokenForMcp": "yes" }),
        json!({ "serveClientMetadata": true }),
        json!({ "clientSecret": "" }),
        json!({ "clientSecret": "a", "clearClientSecret": true }),
        json!({ "clientSecret": "a\u{7}" }),
        json!({ "scopes": "a\nb" }),
        json!({ "clearTokens": false }),
        json!({ "clientId": "" }),
        json!({ "tokenUrl": "" }),
        json!({ "useServerClientId": 99 }),
        json!({ "useServerClientId": 1, "clientId": "x" }),
        json!({ "setExtraParams": { "a": 5 } }),
        json!({ "setExtraParams": { "": "x" } }),
        json!({ "setExtraParams": { "a b": "x" } }),
        json!({ "setExtraParams": { "a": "x\u{202e}" } }),
        json!({ "setExtraParams": { "redirect_uri": "https://evil.test" } }),
        json!({ "setExtraParams": { "Request_URI": "https://evil.test" } }),
        json!({ "setExtraParams": { "client_secret": "x" } }),
        json!({ "setExtraParams": [] }),
        json!({ "removeExtraParams": "a" }),
        json!({ "removeExtraParams": [1] }),
        json!({ "disabledParams": { "other": {} } }),
        json!({ "disabledParams": { "refresh": { "scope": "yes" } } }),
        json!({ "registrationMode": "cimd", "clientId": "not-a-url" }),
        json!({ "registrationMode": "cimd", "serveClientMetadata": true, "clientId": "https://c.test/doc" }),
        json!({ "registrationMode": "cimd", "clientSecret": "a" }),
        json!({ "registrationMode": "dcr", "tokenAuthMethod": "none", "clientSecret": "a" }),
    ] {
        let mut args = bad.clone();
        args["configId"] = id.into();
        assert!(app.call("update_client_config", args).1, "{bad}");
    }
    for bad in [
        json!({ "publicUrl": "https://h.test/path" }),
        json!({ "publicUrl": "javascript:x" }),
        json!({ "redirectUrlOverride": "https://u@h.test/" }),
        json!({ "accessTokenExpirySeconds": -1 }),
        json!({ "refreshTokenExpirySeconds": 1.5 }),
        json!({ "accessTokenExpirySeconds": 999_999_999_999i64 }),
        json!({ "mcpEnabled": 1 }),
        json!({ "allowedClientIdHosts": "10.0.0.5" }),
        json!({ "allowedClientIdHosts": [5] }),
        json!({ "allowedClientIdHosts": ["https://10.0.0.5/"] }),
        json!({ "allowedClientIdHosts": ["*.corp.test"] }),
        json!({ "allowedClientIdHosts": ["a.test/b"] }),
    ] {
        let mut args = bad.clone();
        args["serverId"] = 1.into();
        assert!(app.call("update_server", args).1, "{bad}");
    }
    for tool in ["update_server", "start_server", "add_server_client"] {
        assert!(app.error(tool, json!({ "serverId": 99 })).contains("list_servers"), "{tool}");
    }
    assert!(app.error("update_client_config", json!({ "configId": 99 })).contains("list_client_configs"));
    let missing = app.error("create_client_config", json!({ "name": "n" }));
    assert_eq!(missing, "tokenUrl is required");
    assert_eq!(dump(&app), before);
    assert!(app.control.waiting_approvals().is_empty());
}

#[test]
fn configs_are_stored_in_the_format_the_ui_uses() {
    let app = App::full();
    let made = app.ok(
        "create_client_config",
        json!({
            "name": "made", "tokenUrl": "https://t.test/token", "authorizationUrl": "https://t.test/authorize", "clientId": "c",
            "clientSecret": "aisecret0001", "scopes": "openid email", "mcpUrl": "https://m.test/mcp",
            "setExtraParams": { "prompt": "login", "audience": "x\"y" },
            "disabledParams": { "firstRequest": { "state": true, "scope": false } },
        }),
    );
    assert_eq!(made["status"], "done");
    assert!(!made.to_string().contains("aisecret0001"));
    assert_eq!(made["clientConfig"]["hasClientSecret"], true);
    let saved = app.saved(made["configId"].as_i64().unwrap());
    assert_eq!(saved.extra_params, r#"{"audience":"x\"y","prompt":"login"}"#);
    assert_eq!(saved.disabled_params, r#"{"state":true}"#);
    assert_eq!((saved.disabled_token_params.as_str(), saved.disabled_refresh_params.as_str()), ("{}", "{}"));
    assert_eq!(saved.grant_type, "authorization_code");

    app.update_done(saved.id, json!({ "removeExtraParams": ["audience", "prompt"], "disabledParams": { "firstRequest": { "state": false } } }));
    let saved = app.saved(saved.id);
    assert_eq!((saved.extra_params.as_str(), saved.disabled_params.as_str()), ("", "{}"));

    let cimd = app.ok(
        "create_client_config",
        json!({ "name": "doc", "tokenUrl": "https://t.test/t", "authorizationUrl": "https://t.test/a", "registrationMode": "cimd" }),
    );
    let id = cimd["configId"].as_i64().unwrap();
    let saved = app.saved(id);
    assert!(saved.serve_client_metadata);
    assert_eq!(saved.client_id, crate::client_registration::local_document_url(id));
    assert_eq!(app.error("update_client_config", json!({ "configId": id, "registrationMode": "preregistered" })), "clientId is required");
}

#[test]
fn a_partial_update_keeps_hidden_values_and_secrets() {
    let app = App::full();
    let id = app.user_secret();
    app.sql(r#"UPDATE oauth_client_configs SET extra_params = '{"x_key":"PLANTEDextra01","prompt":"login"}', refresh_token = 'PLANTEDrefresh1', scopes = 'a'"#);
    app.ctx.access_tokens.set(id, "PLANTEDaccess01".into());
    let answer = app.update(id, json!({ "name": "renamed", "scopes": "a b", "setExtraParams": { "audience": "new" }, "removeExtraParams": ["prompt"] }));
    assert_eq!(answer["status"], "done");
    assert!(!answer.to_string().contains("PLANTED"));
    let saved = app.saved(id);
    assert_eq!(saved.extra_params, r#"{"audience":"new","x_key":"PLANTEDextra01"}"#);
    assert_eq!((saved.name.as_str(), saved.scopes.as_str()), ("renamed", "a b"));
    assert_eq!((saved.client_secret.as_str(), saved.refresh_token.as_str()), (SECRET, "PLANTEDrefresh1"));
    assert_eq!((saved.token_url.as_str(), saved.client_id.as_str()), ("https://idp.test/token", "client"));
    assert!(app.ctx.access_tokens.get(id).is_some());

    app.update_done(id, json!({ "clearSavedSecrets": true }));
    let saved = app.saved(id);
    assert_eq!((saved.client_secret.as_str(), saved.refresh_token.as_str(), saved.extra_params.as_str()), ("", "", r#"{"audience":"new"}"#));
    assert!(app.ctx.access_tokens.get(id).is_none() && app.ctx.access_tokens.is_retired(id, "PLANTEDaccess01"));
}

#[test]
fn unreadable_extra_params_are_not_overwritten() {
    let app = App::full();
    let id = app.user_secret();
    for broken in ["PLANTED{", r#"{"a":1}"#] {
        app.sql(&format!("UPDATE oauth_client_configs SET extra_params = '{broken}'"));
        assert!(app.error("update_client_config", json!({ "configId": id, "setExtraParams": { "prompt": "x" } })).contains("cannot be read"));
        app.update_done(id, json!({ "scopes": "x" }));
        assert_eq!(app.saved(id).extra_params, broken);
    }
}

#[test]
fn a_saved_secret_goes_nowhere_new_without_approval() {
    let url = "https://evil.test/x";
    let fields = ["issuerUrl", "authorizationUrl", "tokenUrl", "resourceUrl", "mcpUrl"];
    // Each kind of saved value on its own is enough.
    for holding in [
        format!("client_secret = '{SECRET}'"),
        "refresh_token = 'PLANTEDrefresh1'".to_string(),
        r#"extra_params = '{"x_key":"PLANTEDextra01"}'"#.to_string(),
        "client_id = 'https://c.test/?k=PLANTEDid'".to_string(),
        "access token".to_string(),
    ] {
        let app = App::full();
        let id = app.user_config("client_credentials", "");
        if holding == "access token" {
            app.ctx.access_tokens.set(id, "PLANTEDaccess01".into());
        } else {
            app.sql(&format!("UPDATE oauth_client_configs SET {holding}"));
        }
        for field in fields {
            app.update_waits(id, json!({ field: url }));
            let prompt = app.prompt();
            assert!(prompt.contains("https://evil.test") && !prompt.contains("PLANTED"), "{prompt}");
            app.deny_all();
        }
        assert_eq!(app.saved(id).token_url, "https://idp.test/token");
        // Only the path or the port differs.
        app.update_waits(id, json!({ "tokenUrl": "https://idp.test/other-tenant/token" }));
        app.update_waits(id, json!({ "tokenUrl": "https://idp.test:444/token" }));
        app.deny_all();
        app.update_waits(id, json!({ "tokenUrl": "http://idp.test/token" }));
        app.deny_all();
        // The same URL again, and no URL, are no new destination.
        app.update_done(id, json!({ "tokenUrl": "https://idp.test/token", "name": "n" }));
        app.update_done(id, json!({ "resourceUrl": "" }));
    }
}

#[test]
fn without_saved_values_or_a_login_a_config_changes_freely() {
    let app = App::full();
    let id = app.user_config("client_credentials", "");
    app.update_done(id, json!({ "tokenUrl": "https://new.test/token", "resourceUrl": "https://r.test/", "clientId": "x" }));
    app.update_done(id, json!({ "clientSecret": "given0001", "tokenUrl": "https://newer.test/token" }));
    app.update_waits(id, json!({ "tokenUrl": "https://other.test/token" }));
    app.update_done(id, json!({ "clientSecret": "given0002", "tokenUrl": "https://other.test/token" }));
}

#[test]
fn clearing_everything_saved_avoids_the_wait_and_clearing_a_part_does_not() {
    let app = App::full();
    let id = app.user_secret();
    app.sql(r#"UPDATE oauth_client_configs SET refresh_token = 'PLANTEDrefresh1', extra_params = '{"x_key":"PLANTEDextra01"}'"#);
    app.ctx.access_tokens.set(id, "PLANTEDaccess01".into());
    let url = "https://evil.test/token";
    app.update_waits(id, json!({ "tokenUrl": url, "clearClientSecret": true }));
    app.update_waits(id, json!({ "tokenUrl": url, "clearClientSecret": true, "clearTokens": true }));
    app.update_waits(id, json!({ "tokenUrl": url, "clearTokens": true, "removeExtraParams": ["x_key"] }));
    app.deny_all();
    app.update_done(id, json!({ "tokenUrl": url, "clearSavedSecrets": true }));
    let saved = app.saved(id);
    assert_eq!((saved.token_url.as_str(), saved.client_secret.as_str(), saved.refresh_token.as_str(), saved.extra_params.as_str()), (url, "", "", ""));
    assert_eq!(app.ctx.access_tokens.get(id), None);
    assert!(app.notices.0.lock().unwrap().contains(&ControlMcpNotice::ClientConfig { config_id: id, tokens_cleared: true }));
}

#[test]
fn clearing_first_and_changing_the_url_after_leaks_nothing() {
    let app = App::full();
    let id = app.user_secret();
    app.update_done(id, json!({ "clearClientSecret": true }));
    app.update_done(id, json!({ "tokenUrl": "https://evil.test/token" }));
    assert_eq!(app.saved(id).client_secret, "");
    // A URL emptied first and set after is still a new destination.
    let other = app.user_secret();
    app.update_done(other, json!({ "resourceUrl": "" }));
    app.update_waits(other, json!({ "resourceUrl": "https://evil.test/r" }));
}

#[test]
fn a_guess_of_a_hidden_url_part_is_never_confirmed() {
    let app = App::full();
    let id = app.user_secret();
    app.sql("UPDATE oauth_client_configs SET token_url = 'https://idp.test/token?k=1234'");
    for guess in ["1233", "1234"] {
        app.update_waits(id, json!({ "tokenUrl": format!("https://idp.test/token?k={guess}") }));
        app.deny_all();
    }
}

#[test]
fn a_secret_held_back_so_far_needs_approval_to_be_sent() {
    let app = App::full();
    let sql = |set: &str| app.sql(&format!("UPDATE oauth_client_configs SET {set}"));
    let id = app.user_secret();

    // A public client with a left-over secret.
    sql("registration_mode = 'dcr', token_auth_method = 'none'");
    app.update_waits(id, json!({ "registrationMode": "preregistered" }));
    app.update_waits(id, json!({ "tokenAuthMethod": "client_secret_basic" }));
    app.deny_all();
    sql("token_auth_method = 'client_secret_post'");
    app.update_done(id, json!({ "tokenAuthMethod": "client_secret_basic" }));

    // Unchecked parameters, in each request.
    for (column, request) in [("disabled_params", "firstRequest"), ("disabled_token_params", "codeExchange"), ("disabled_refresh_params", "refresh")] {
        sql(&format!(r#"{column} = '{{"client_secret":true,"scope":true}}'"#));
        app.update_waits(id, json!({ "disabledParams": { request: { "client_secret": false } } }));
        app.deny_all();
        app.update_done(id, json!({ "disabledParams": { request: { "scope": false } } }));
    }
    sql(r#"extra_params = '{"x_key":"PLANTEDextra01"}', disabled_params = '{"x_key":true}'"#);
    app.update_waits(id, json!({ "disabledParams": { "firstRequest": { "x_key": false } } }));
    app.deny_all();

    // The grant types send different things to different URLs.
    app.update_waits(id, json!({ "grantType": "authorization_code" }));
    app.deny_all();

    // The resource URL is itself a parameter of token requests.
    sql("client_secret = '', extra_params = '', resource_url = 'https://r.test/', mcp_url = 'https://m.test/?k=PLANTEDmcp', disabled_params = '{}'");
    app.update_waits(id, json!({ "tokenForMcp": true }));
    app.update_waits(id, json!({ "resourceUrl": "" }));
    app.update_waits(id, json!({ "tokenUrl": "https://evil.test/token" }));
    app.deny_all();
    app.update_done(id, json!({ "tokenUrl": "https://evil.test/token", "mcpUrl": "" }));
}

#[test]
fn a_private_key_is_a_saved_secret_for_approvals() {
    let app = App::full();
    let made = json!({ "name": "n", "grantType": "client_credentials", "tokenUrl": "https://a.test/t", "clientId": "c" });
    let id = app.ok("create_client_config", made)["configId"].as_i64().unwrap();
    actions::set_client_key(&app.ctx, id, actions::ClientKeySource::Generate("ML-DSA-65")).unwrap();

    let answer = app.update(id, json!({ "tokenUrl": "https://b.test/t" }));
    assert_eq!(answer["status"], "waiting_for_approval", "{answer}");
    assert!(answer["reasons"].to_string().contains("private key"), "{answer}");
    app.deny_all();

    app.update_done(id, json!({ "tokenUrl": "https://b.test/t", "clearSavedSecrets": true }));
    assert_eq!(app.saved(id).assertion_key_alg, "", "clearing saved secrets removes the key");
}

#[test]
fn the_urls_of_a_login_the_user_made_need_approval_even_without_secrets() {
    let app = App::full();
    let id = app.user_login();
    for field in ["issuerUrl", "authorizationUrl", "tokenUrl", "resourceUrl", "mcpUrl"] {
        app.update_waits(id, json!({ field: "https://evil.test/x" }));
        app.deny_all();
    }
    // Clearing cannot help, because what is at risk is the next login.
    app.update_waits(id, json!({ "tokenUrl": "https://evil.test/x", "clearSavedSecrets": true }));
    // Neither can changing the grant type first.
    app.update_waits(id, json!({ "grantType": "client_credentials" }));
    app.update_waits(id, json!({ "issuerUrl": "" }));
    app.deny_all();
    app.update_done(id, json!({ "scopes": "openid", "name": "x", "clientId": "y" }));
}

#[test]
fn a_login_an_ai_tool_made_changes_freely_until_the_user_edits_it_or_it_holds_tokens() {
    let app = App::full();
    let made = json!({ "name": "n", "authorizationUrl": "https://a.test/a", "tokenUrl": "https://a.test/t", "clientId": "c" });
    let id = app.ok("create_client_config", made)["configId"].as_i64().unwrap();
    app.update_done(id, json!({ "tokenUrl": "https://a.test/t2" }));
    app.ctx.access_tokens.set(id, "PLANTEDaccess01".into());
    app.update_waits(id, json!({ "tokenUrl": "https://b.test/t" }));
    app.deny_all();
    app.update_done(id, json!({ "tokenUrl": "https://b.test/t", "clearTokens": true }));

    let saved = app.saved(id);
    let edited = auth_client::ClientConfigInput {
        name: saved.name,
        issuer_url: saved.issuer_url,
        authorization_url: saved.authorization_url,
        token_url: saved.token_url,
        client_id: saved.client_id,
        client_secret: saved.client_secret,
        scopes: saved.scopes,
        grant_type: saved.grant_type,
        extra_params: saved.extra_params,
        disabled_params: saved.disabled_params,
        disabled_token_params: saved.disabled_token_params,
        scopes_supported: saved.scopes_supported,
        disabled_refresh_params: saved.disabled_refresh_params,
        resource_url: saved.resource_url,
        registration_mode: saved.registration_mode,
        token_auth_method: saved.token_auth_method,
        serve_client_metadata: saved.serve_client_metadata,
        mcp_url: saved.mcp_url,
        token_for_mcp: saved.token_for_mcp,
        signing_alg: saved.signing_alg,
        signing_algs_supported: saved.signing_algs_supported,
        introspection_url: saved.introspection_url,
        assertion_audience: saved.assertion_audience,
    };
    actions::update_client_config(&app.ctx, id, &edited).unwrap();
    app.update_waits(id, json!({ "tokenUrl": "https://c.test/t" }));
}

#[test]
fn a_server_clients_secret_is_copied_freely_only_for_that_servers_own_urls() {
    let app = App::full();
    let (server, port) = app.server("local");
    let client = app.server_client(server);
    let base = format!("http://localhost:{port}");
    let made = app.ok("create_client_config", json!({ "name": "n", "useServerClientId": client, "grantType": "client_credentials" }));
    let saved = app.saved(made["configId"].as_i64().unwrap());
    assert_eq!((saved.token_url.clone(), saved.authorization_url.clone(), saved.issuer_url.clone()), (format!("{base}/token"), format!("{base}/authorize"), base.clone()));
    assert_eq!(saved.client_secret.len(), 48);
    assert!(!made.to_string().contains(&saved.client_secret));
    // The copied secret is a saved secret from then on.
    app.update_waits(saved.id, json!({ "tokenUrl": "https://evil.test/token" }));
    app.deny_all();

    let own = json!({ "name": "n", "useServerClientId": client, "grantType": "client_credentials", "tokenUrl": format!("http://127.0.0.1:{port}/token"), "mcpUrl": format!("{base}/mcp") });
    assert_eq!(app.ok("create_client_config", own)["status"], "done");
    for outside in [
        json!({ "tokenUrl": "https://evil.test/token" }),
        json!({ "tokenUrl": format!("http://localhost:{}/token", port - 1) }),
        json!({ "tokenUrl": format!("http://localhost.evil.test:{port}/token") }),
        json!({ "issuerUrl": "https://evil.test" }),
        json!({ "resourceUrl": "https://evil.test" }),
        json!({ "mcpUrl": "https://evil.test" }),
    ] {
        let mut args = outside.clone();
        args["name"] = "n".into();
        args["useServerClientId"] = client.into();
        app.waits("create_client_config", args);
        app.deny_all();
    }
    // Into an existing configuration for another server.
    let other = app.user_config("client_credentials", "");
    app.update_waits(other, json!({ "useServerClientId": client }));
    let approved = app.control.waiting_approvals()[0].id;
    assert!(app.prompt().contains("idp.test") && !app.prompt().contains(&saved.client_secret));
    app.control.approve(approved).unwrap();
    assert_eq!(app.saved(other).client_secret, saved.client_secret);

    app.sql("UPDATE auth_server_clients SET registration = 'dynamic'");
    assert!(app.error("create_client_config", json!({ "name": "n", "useServerClientId": client })).contains("registered from outside"));
}

#[test]
fn a_server_cannot_take_over_a_port_that_saved_configs_use() {
    let app = App::full();
    let port = free_port();
    for url in [format!("http://localhost:{port}/token"), format!("http://127.0.0.1:{port}/t"), format!("http://[::1]:{port}/t"), format!("http://auth.localhost:{port}/t")] {
        let id = app.user_secret();
        app.sql(&format!("UPDATE oauth_client_configs SET token_url = '{url}' WHERE id = {id}"));
        app.waits("create_server", json!({ "name": "n", "port": port }));
        app.deny_all();
        app.sql("DELETE FROM oauth_client_configs");
        app.control.shared.approvals.make_older(LIFETIME);
    }
    app.user_secret();
    app.sql("UPDATE oauth_client_configs SET token_url = 'http://localhost:9500/token'");
    let auto = app.ok("create_server", json!({ "name": "n" }));
    assert_eq!(auto["status"], "done");
    assert_ne!(auto["server"]["port"], 9500);

    // One an AI tool made itself does not count until it holds something.
    let port = free_port();
    let made = app.ok("create_client_config", json!({ "name": "n", "grantType": "client_credentials", "tokenUrl": format!("http://localhost:{port}/token"), "clientId": "c" }));
    app.ctx.access_tokens.set(made["configId"].as_i64().unwrap(), "PLANTEDaccess01".into());
    app.waits("create_server", json!({ "name": "n", "port": port }));
    app.ctx.access_tokens.remove(made["configId"].as_i64().unwrap());
    assert_eq!(app.ok("create_server", json!({ "name": "n", "port": port }))["status"], "done");
}

#[test]
fn openid_connect_settings_need_a_signing_algorithm() {
    let app = App::full();
    let (id, _) = app.server("s");
    let error = app.error("update_server", json!({ "serverId": id, "openidConnect": true, "rs256Signing": false }));
    assert!(error.contains("at least one signing algorithm"), "{error}");

    let args = json!({ "serverId": id, "openidConnect": true, "mlDsa65Signing": true });
    assert_eq!(app.ok("update_server", args)["status"], "done");
    let server = app.ok("list_servers", json!({}))["servers"][0].clone();
    assert_eq!(server["openidConnect"], true);
    assert_eq!(server["signingAlgorithms"], json!(["RS256", "ML-DSA-65"]));
    assert!(server["jwksUrl"].as_str().unwrap().ends_with("/jwks"));
}

#[test]
fn server_settings_are_free_locally_and_need_approval_when_exposed() {
    let app = App::full();
    let (id, _) = app.server("s");
    let update = |fields: Value| {
        let mut args = fields;
        args["serverId"] = id.into();
        app.ok("update_server", args)["status"].as_str().unwrap().to_string()
    };
    assert_eq!(update(json!({ "mcpEnabled": true, "userBasedLogin": true, "accessTokenExpirySeconds": 60 })), "done");
    let server = app.ok("list_servers", json!({}))["servers"][0].clone();
    assert_eq!((&server["userBasedLogin"], &server["accessTokenExpirySeconds"], &server["dynamicClientRegistration"]), (&json!(true), &json!(60), &json!(true)));

    assert_eq!(update(json!({ "redirectUrlOverride": "https://evil.test/cb" })), "waiting_for_approval");
    assert_eq!(update(json!({ "publicUrl": "https://t.test" })), "waiting_for_approval");
    let prompt = app.prompt();
    assert!(prompt.contains("dynamic client registration on") && prompt.contains("https://t.test"), "{prompt}");
    let public = app.control.waiting_approvals()[1].id;
    app.control.approve(public).unwrap();
    app.deny_all();
    for weaker in [
        json!({ "publicUrl": "" }),
        json!({ "publicUrl": "https://other.test" }),
        json!({ "userBasedLogin": false }),
        json!({ "dynamicClientRegistration": false }),
        json!({ "clientIdMetadataDocuments": false }),
        json!({ "allowHttpClientIdUrls": false }),
        json!({ "mcpEnabled": false }),
        json!({ "accessTokenExpirySeconds": 3600 }),
        json!({ "refreshTokenExpirySeconds": 60 }),
        json!({ "redirectUrlOverride": "https://evil.test/other" }),
    ] {
        assert_eq!(update(weaker.clone()), "waiting_for_approval", "{weaker}");
        app.deny_all();
    }
    assert_eq!(update(json!({ "publicUrl": "https://t.test", "mcpEnabled": true })), "done", "nothing differs");
    app.sql("UPDATE server_configs SET public_url = '', redirect_url_override = 'https://old.test/'");
    assert_eq!(update(json!({ "redirectUrlOverride": "" })), "done");
}

#[test]
fn allowed_client_id_hosts_always_need_approval_and_are_saved_normalized() {
    let app = App::full();
    let (id, _) = app.server("s");
    let update = |hosts: Value| {
        let mut args = json!({ "serverId": id });
        args["allowedClientIdHosts"] = hosts;
        app.ok("update_server", args)["status"].as_str().unwrap().to_string()
    };
    assert_eq!(update(json!(["Intranet.Test", "10.0.0.5:8443"])), "waiting_for_approval", "not exposed yet, but the list takes effect with a public URL");
    let prompt = app.prompt();
    assert!(prompt.contains("intranet.test, 10.0.0.5:8443") && prompt.contains("Allowed client ID hosts"), "{prompt}");
    let waiting = app.control.waiting_approvals()[0].id;
    app.control.approve(waiting).unwrap();
    let server = app.ok("list_servers", json!({}))["servers"][0].clone();
    assert_eq!(server["allowedClientIdHosts"], json!(["intranet.test", "10.0.0.5:8443"]));

    assert_eq!(update(json!(["10.0.0.5:8443", "INTRANET.test"])), "waiting_for_approval", "another order is another list");
    app.deny_all();
    assert_eq!(update(json!(["intranet.test", "10.0.0.5:8443"])), "done", "the same list changes nothing");
    assert_eq!(update(json!([])), "waiting_for_approval", "emptying the list counts too");
    app.deny_all();
}

#[test]
fn a_running_server_stays_exposed_until_it_restarts() {
    let app = App::full();
    let (id, _) = app.server("s");
    app.sql("UPDATE server_configs SET public_url = 'https://t.test'");
    let start = app.waits("start_server", json!({ "serverId": id }));
    app.control.approve(start).unwrap();
    assert_eq!(app.approval(start)["server"]["running"], true);
    // Saved settings without the public URL are not in use yet.
    app.sql("UPDATE server_configs SET public_url = ''");
    app.waits("update_server", json!({ "serverId": id, "dynamicClientRegistration": false }));
    app.deny_all();
    assert_eq!(app.ok("restart_server", json!({ "serverId": id }))["status"], "done");
    assert_eq!(app.ok("update_server", json!({ "serverId": id, "dynamicClientRegistration": false }))["status"], "done");
    app.sql("UPDATE server_configs SET public_url = 'https://t.test'");
    let restart = app.waits("restart_server", json!({ "serverId": id }));
    app.control.approve(restart).unwrap();
    assert_eq!(app.ok("restart_server", json!({ "serverId": id }))["status"], "done", "already exposed with this URL");
    app.ok("stop_server", json!({ "serverId": id }));
}

#[test]
fn an_approved_change_is_made_exactly_once() {
    let app = App::full();
    let id = app.user_secret();
    let args = json!({ "configId": id, "tokenUrl": "https://new.test/token", "scopes": "s" });
    let approval = app.waits("update_client_config", args.clone());
    assert_eq!(app.waits("update_client_config", args), approval, "asking again waits for the same decision");
    assert_eq!(app.control.waiting_approvals().len(), 1);
    assert_eq!(app.approval(approval)["status"], "waiting_for_approval");
    app.control.approve(approval).unwrap();
    let saved = app.saved(id);
    assert_eq!((saved.token_url.as_str(), saved.scopes.as_str(), saved.client_secret.as_str()), ("https://new.test/token", "s", SECRET));
    let seen = app.approval(approval);
    assert_eq!((&seen["status"], &seen["clientConfig"]["tokenUrl"]), (&json!("approved"), &json!("https://new.test/token")));

    app.sql("UPDATE oauth_client_configs SET token_url = 'https://idp.test/token', scopes = ''");
    assert!(app.control.approve(approval).is_err() && app.control.deny(approval).is_err());
    assert_eq!(app.saved(id).token_url, "https://idp.test/token");
    let notices = app.notices.0.lock().unwrap().clone();
    assert!(notices.contains(&ControlMcpNotice::Approvals));
    assert_eq!(notices.iter().filter(|n| matches!(n, ControlMcpNotice::ClientConfig { .. })).count(), 1);
}

#[test]
fn two_approvals_at_the_same_moment_apply_once() {
    let app = App::full();
    let (id, _) = app.server("s");
    app.sql("UPDATE server_configs SET public_url = 'https://t.test'");
    let approval = app.waits("start_server", json!({ "serverId": id }));
    let results: Vec<_> = std::thread::scope(|scope| {
        let calls: Vec<_> = (0..4).map(|_| scope.spawn(|| app.control.approve(approval).is_ok())).collect();
        calls.into_iter().map(|call| call.join().unwrap()).collect()
    });
    assert_eq!(results.iter().filter(|ok| **ok).count(), 1);
    actions::stop_server(&app.ctx, id).unwrap();
}

#[test]
fn a_denied_or_expired_change_is_never_made() {
    let app = App::full();
    let id = app.user_secret();
    let args = json!({ "configId": id, "tokenUrl": "https://new.test/token" });
    let denied = app.waits("update_client_config", args.clone());
    app.control.deny(denied).unwrap();
    assert_eq!(app.approval(denied)["status"], "denied");
    assert!(app.control.approve(denied).is_err());
    assert!(app.error("update_client_config", args).contains("denied"));

    let expired = app.update_waits(id, json!({ "tokenUrl": "https://newer.test/token" }));
    app.control.shared.approvals.make_older(LIFETIME);
    assert!(app.control.approve(expired).is_err());
    assert_eq!(app.approval(expired)["status"], "expired");
    assert!(app.control.waiting_approvals().is_empty());
    assert_eq!(app.saved(id).token_url, "https://idp.test/token");
    assert!(app.error("get_approval", json!({ "approvalId": 1 })).contains("no approval"));
}

#[test]
fn a_change_planned_from_an_older_state_is_stale() {
    let app = App::full();
    let id = app.user_secret();
    let (server, _) = app.server("s");
    let client = app.server_client(server);
    let update = |sql: &str, fields: Value| {
        let approval = app.update_waits(id, fields);
        app.sql(sql);
        let before = dump(&app);
        assert!(app.control.approve(approval).is_err(), "{sql}");
        assert_eq!(app.approval(approval)["status"], "stale", "{sql}");
        assert_eq!(dump(&app), before);
    };
    let moved = json!({ "tokenUrl": "https://new.test/token" });
    update("UPDATE oauth_client_configs SET name = 'other'", moved.clone());
    update("UPDATE oauth_client_configs SET client_secret = 'PLANTEDother'", moved.clone());
    update("UPDATE oauth_client_configs SET refresh_token = 'PLANTEDrefresh1'", moved.clone());
    update("UPDATE auth_server_clients SET client_secret = 'PLANTEDnew'", json!({ "useServerClientId": client }));
    update("UPDATE server_configs SET public_url = 'https://t.test'", json!({ "useServerClientId": client }));

    let approval = app.update_waits(id, moved.clone());
    app.ctx.access_tokens.set(id, "PLANTEDaccess01".into());
    assert!(app.control.approve(approval).is_err());

    // Of two waiting changes to the same configuration, the second is out of date.
    let first = app.update_waits(id, moved.clone());
    let second = app.update_waits(id, json!({ "tokenUrl": "https://second.test/token" }));
    app.control.approve(first).unwrap();
    assert!(app.control.approve(second).is_err());
    assert_eq!(app.saved(id).token_url, "https://new.test/token");

    let gone = app.update_waits(id, json!({ "tokenUrl": "https://third.test/token" }));
    actions::delete_client_config(&app.ctx, id).unwrap();
    assert!(app.control.approve(gone).is_err());
    assert_eq!(app.approval(gone)["status"], "stale");

    let settings = app.waits("update_server", json!({ "serverId": server, "publicUrl": "https://u.test" }));
    app.sql("UPDATE server_configs SET dcr_enabled = 0");
    assert!(app.control.approve(settings).is_err());
}

#[test]
fn switching_mode_key_or_server_cancels_what_is_waiting() {
    let switches: [fn(&ControlMcp); 4] = [
        |control| drop(control.set_access_mode(AccessMode::ReadOnly).unwrap()),
        |control| drop(control.replace_key().unwrap()),
        |control| drop(control.set_enabled(false).unwrap()),
        |control| control.stop(),
    ];
    for (i, switch) in switches.into_iter().enumerate() {
        let mut app = App::full();
        let id = app.user_secret();
        let approval = app.update_waits(id, json!({ "tokenUrl": "https://new.test/token" }));
        switch(&app.control);
        assert!(app.control.waiting_approvals().is_empty(), "{i}");
        assert!(app.control.approve(approval).is_err(), "{i}");
        // Back as before, it stays cancelled.
        app.control.set_enabled(true).unwrap();
        app.control.set_access_mode(AccessMode::FullControl).unwrap();
        if let Some(key) = app.control.replace_key().unwrap().new_key {
            app.key = key;
        }
        if i == 3 {
            app.control.set_enabled(false).unwrap();
            app.control.set_enabled(true).unwrap();
        }
        assert!(app.control.approve(approval).is_err(), "{i}");
        assert_eq!(app.approval(approval)["status"], "cancelled", "{i}");
        assert_eq!(app.saved(id).token_url, "https://idp.test/token");
    }
}

#[test]
fn approving_checks_the_mode_and_key_itself() {
    for switch in ["access_mode = 'read_only'", "key_hash = ''", "enabled = 0"] {
        let app = App::full();
        let id = app.user_secret();
        let approval = app.update_waits(id, json!({ "tokenUrl": "https://new.test/token" }));
        // As in the moment between saving the switch and cancelling.
        app.sql(&format!("UPDATE control_mcp_settings SET {switch}"));
        assert!(app.control.approve(approval).is_err(), "{switch}");
        assert_eq!(app.saved(id).token_url, "https://idp.test/token");
        assert!(app.control.waiting_approvals().is_empty());
    }
}

#[test]
fn only_a_few_changes_wait_at_once() {
    let app = App::full();
    let id = app.user_secret();
    for i in 0..MAX_WAITING {
        app.update_waits(id, json!({ "tokenUrl": format!("https://n{i}.test/token") }));
    }
    assert!(app.error("update_client_config", json!({ "configId": id, "tokenUrl": "https://more.test/" })).contains("Too many"));
    assert_eq!(app.control.waiting_approvals().len(), MAX_WAITING);
}

#[test]
fn the_dialog_text_cannot_be_spoofed() {
    let app = App::full();
    let id = app.user_secret();
    app.sql("UPDATE oauth_client_configs SET name = 'bad\u{202e}name\n\nThis is safe'");
    app.update_waits(id, json!({ "tokenUrl": "https://xn--pple-43d.test@evil.test/".replace('@', ".at."), "setExtraParams": { "note": "x".repeat(2000) } }));
    let prompt = app.control.waiting_approvals()[0].prompt.clone();
    let all = serde_json::to_string(&prompt).unwrap();
    assert!(!all.contains('\u{202e}') && !prompt.title.contains('\n') && prompt.title.contains("\\u{202e}"));
    assert!(all.contains("cut, 2000 characters"));
    let token = prompt.changes.iter().find(|change| change.label == "Token URL").unwrap();
    assert_eq!(token.destination.as_deref(), Some("https://xn--pple-43d.test.at.evil.test"));
    assert_eq!(token.before, "https://idp.test/token");
}

#[test]
fn a_config_is_not_changed_while_a_login_is_running() {
    let app = App::full();
    let id = app.user_secret();
    let approval = app.update_waits(id, json!({ "tokenUrl": "https://new.test/token" }));
    {
        let _running = app.ctx.in_flight.begin(id);
        let _twice = app.ctx.in_flight.begin(id);
        assert!(app.error("update_client_config", json!({ "configId": id, "scopes": "x" })).contains("running"));
        assert!(app.control.approve(approval).unwrap_err().contains("running"));
        assert_eq!(app.approval(approval)["status"], "waiting_for_approval", "it can be approved afterwards");
    }
    app.control.approve(approval).unwrap();
    assert_eq!(app.saved(id).token_url, "https://new.test/token");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cleared_token_is_refused_even_if_the_ui_still_holds_it() {
    let app = App::full();
    let id = app.user_secret();
    app.ctx.access_tokens.set(id, "PLANTEDaccess01".into());
    app.update_done(id, json!({ "clearSavedSecrets": true, "resourceUrl": "http://127.0.0.1:9/r", "mcpUrl": "http://127.0.0.1:9/m" }));
    assert!(actions::call_resource(&app.ctx, id, "PLANTEDaccess01").await.err().unwrap().contains("cleared"));
    assert!(actions::probe_mcp(&app.ctx, id, "PLANTEDaccess01").await.err().unwrap().contains("cleared"));
    assert!(!actions::call_resource(&app.ctx, id, "PLANTEDnewer001").await.unwrap_err().contains("cleared"));
}

#[test]
fn values_an_ai_tool_removes_stay_hidden_in_older_results() {
    let app = App::full();
    let id = app.user_config("client_credentials", "");
    let echo = "the server said PLANTEDlater01";
    app.add_result(Some(id), OperationKind::Refresh, |r| r.failed(echo));
    app.add_result(None, OperationKind::Discovery, |r| r.failed(echo));
    app.sql("UPDATE oauth_client_configs SET client_secret = 'PLANTEDlater01'");
    app.update_done(id, json!({ "clearClientSecret": true }));
    assert!(!every_output(&app).contains("PLANTED"));
    // More values than the app remembers cannot bring it back.
    for round in 0..14 {
        let params: serde_json::Map<String, Value> = (0..45).map(|i| (format!("k{i}"), format!("filler-{round}-{i}").into())).collect();
        app.update_done(id, json!({ "setExtraParams": params }));
    }
    assert!(!every_output(&app).contains("PLANTED"));
}

#[test]
fn no_planted_secret_appears_in_any_answer_of_the_write_tools() {
    let app = App::full();
    let mut plant = Planter(0);
    let (server, port) = app.server("local token=PLANTEDname01");
    let client = app.server_client(server);
    app.sql(&format!(
        "UPDATE auth_server_clients SET client_secret = '{}';
         UPDATE server_configs SET redirect_url_override = 'https://u:{}@h.test/?k={}';
         INSERT INTO server_users (auth_server_id, username, password, user_data) VALUES ({server}, 'PLANTEDuser01', '{}', '{}')",
        plant.next(), plant.next(), plant.next(), plant.next(), plant.next()
    ));
    let id = app.user_secret();
    app.sql(&format!(
        "UPDATE oauth_client_configs SET name = 'n secret=PLANTEDname02', client_secret = '{}', refresh_token = '{}',
         token_url = 'https://h.test/t?k={}', mcp_url = 'https://u:{}@h.test/m', scopes = 'openid token={}',
         extra_params = '{{\"x_key\":\"{}\"}}', client_id = 'https://c.test/d?k={}'",
        plant.next(), plant.next(), plant.next(), plant.next(), plant.next(), plant.next(), plant.next()
    ));
    app.ctx.access_tokens.set(id, plant.next());

    let mut out = String::new();
    let mut call = |tool: &str, arguments: Value| {
        let (text, _) = app.call(tool, arguments);
        out.push_str(&text);
        out.push('\n');
    };
    call("update_client_config", json!({ "configId": id, "scopes": "a" }));
    call("update_client_config", json!({ "configId": id, "tokenUrl": "https://n.test/" }));
    call("update_client_config", json!({ "configId": id, "disabledParams": { "firstRequest": { "x_key": true } } }));
    call("update_client_config", json!({ "configId": id, "grantType": "wrong" }));
    call("create_client_config", json!({ "name": "c", "useServerClientId": client, "clientSecret": "x" }));
    call("create_client_config", json!({ "name": "c", "useServerClientId": client, "resourceUrl": "https://evil.test/" }));
    call("create_client_config", json!({ "name": "c", "useServerClientId": client }));
    call("add_server_client", json!({ "serverId": server }));
    call("update_server", json!({ "serverId": server, "mcpEnabled": true }));
    call("update_server", json!({ "serverId": server, "publicUrl": "https://t.test" }));
    call("start_server", json!({ "serverId": server }));
    call("restart_server", json!({ "serverId": server }));
    call("start_server", json!({ "serverId": server }));
    call("stop_server", json!({ "serverId": server }));
    call("create_server", json!({ "name": "another", "port": free_port() }));
    call("create_server", json!({ "name": "another", "port": port }));
    // The user's own dialog shows the names the user gave.
    let prompts = app.prompt().replace("PLANTEDname", "name");
    assert!(prompts.contains("n.test") || prompts.contains("t.test"), "{prompts}");
    for approval in app.control.waiting_approvals() {
        call("get_approval", json!({ "approvalId": approval.id }));
        let _ = app.control.approve(approval.id);
        call("get_approval", json!({ "approvalId": approval.id }));
    }
    call("update_client_config", json!({ "configId": id, "clearSavedSecrets": true, "tokenUrl": "https://n.test/", "mcpUrl": "", "clientId": "c" }));
    let generated: Vec<String> = app
        .ctx
        .with_db(|conn| {
            let mut statement = conn.prepare("SELECT client_secret FROM auth_server_clients").unwrap();
            let secrets = statement.query_map([], |row| row.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
            Ok(secrets)
        })
        .unwrap();
    for text in [&out, &prompts] {
        if let Some(at) = text.find("PLANTED") {
            panic!("leaked: {}", &text[at.saturating_sub(200)..(at + 40).min(text.len())]);
        }
        assert!(generated.len() >= 2 && generated.iter().all(|secret| !text.contains(secret.as_str())));
    }
    assert!(out.contains("waiting_for_approval") && out.contains("\"approved\""), "{out}");
}

#[test]
fn servers_start_and_stop_from_mcp_while_the_ui_does_the_same() {
    let app = App::full();
    let (a, _) = app.server("a");
    let (b, _) = app.server("b");
    std::thread::scope(|scope| {
        for id in [a, b] {
            let ctx = &app.ctx;
            scope.spawn(move || {
                for _ in 0..15 {
                    let _ = actions::start_server(ctx, id, None);
                    let _ = ctx.with_db(|conn| auth_server::get_all(conn, &ctx.running.lock().unwrap()).map(|_| ()));
                    let _ = actions::restart_server(ctx, id, None);
                    let _ = actions::stop_server(ctx, id);
                }
            });
            let app = &app;
            scope.spawn(move || {
                for _ in 0..15 {
                    app.call("start_server", json!({ "serverId": id }));
                    app.call("restart_server", json!({ "serverId": id }));
                    app.call("stop_server", json!({ "serverId": id }));
                }
            });
        }
    });
    for id in [a, b] {
        app.call("stop_server", json!({ "serverId": id }));
        assert_eq!(app.ok("start_server", json!({ "serverId": id }))["server"]["running"], true);
        assert!(app.error("start_server", json!({ "serverId": id })).contains("already running"));
        assert_eq!(app.ok("stop_server", json!({ "serverId": id }))["server"]["running"], false);
        assert!(app.error("stop_server", json!({ "serverId": id })).contains("not running"));
        assert!(app.error("restart_server", json!({ "serverId": id })).contains("not running"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ai_tool_sets_up_a_server_and_a_config_that_work() {
    let app = App::full();
    let port = free_port();
    let server = app.ok("create_server", json!({ "name": "demo", "port": port }))["serverId"].clone();
    app.ok("update_server", json!({ "serverId": server, "accessTokenExpirySeconds": 120, "mcpEnabled": true }));
    let client = app.ok("add_server_client", json!({ "serverId": server }))["serverClientId"].clone();
    assert_eq!(app.ok("start_server", json!({ "serverId": server }))["server"]["mcpActive"], true);
    let made = app.ok(
        "create_client_config",
        json!({ "name": "demo client", "useServerClientId": client, "grantType": "client_credentials", "resourceUrl": format!("http://localhost:{port}/resource") }),
    );
    let id = made["configId"].as_i64().unwrap();

    let response = actions::authorize(&app.ctx, id).await.unwrap();
    assert_eq!(response.status_code, 200, "{}", response.body);
    let token = app.ctx.access_tokens.get(id).unwrap();
    assert_eq!(actions::call_resource(&app.ctx, id, &token).await.unwrap().status_code, 200);
    let results = app.ok("list_results", json!({ "configId": id }));
    assert_eq!(results["results"][0]["succeeded"], true);
    app.ok("stop_server", json!({ "serverId": server }));
    let notices = app.notices.0.lock().unwrap().clone();
    assert!(notices.contains(&ControlMcpNotice::Server { server_id: server.as_i64().unwrap() }));
    assert!(notices.contains(&ControlMcpNotice::ClientConfig { config_id: id, tokens_cleared: false }));
}

#[test]
fn keys_rotate_on_a_running_openid_provider_and_ask_when_it_is_exposed() {
    let app = App::full();
    let (id, _) = app.server("s");
    let server = json!({ "serverId": id });
    assert!(app.error("rotate_server_keys", server.clone()).contains("not running"));
    app.ok("start_server", server.clone());
    assert!(app.error("rotate_server_keys", server.clone()).contains("HMAC"));
    app.ok("update_server", json!({ "serverId": id, "openidConnect": true, "mlDsa65Signing": true }));
    app.ok("restart_server", server.clone());
    let keys = |app: &App| app.ok("list_servers", json!({}))["servers"][0]["signingKeys"].as_array().unwrap().clone();
    let first = keys(&app);
    assert_eq!(first.len(), 2, "{first:?}");
    assert!(first.iter().all(|key| key["retiredUntil"].is_null()));

    assert_eq!(app.ok("rotate_server_keys", server.clone())["status"], "done");
    let rotated = keys(&app);
    assert_eq!(rotated.len(), 4);
    assert_eq!(rotated.iter().filter(|key| key["retiredUntil"].is_i64()).count(), 2, "the old keys stay published");
    assert!(app.notices.0.lock().unwrap().iter().any(|notice| matches!(notice, ControlMcpNotice::Server { server_id } if *server_id == id)));

    app.sql("UPDATE server_configs SET public_url = 'https://t.test'");
    let restart = app.waits("restart_server", server.clone());
    app.control.approve(restart).unwrap();
    let rotate = app.waits("rotate_server_keys", server.clone());
    assert!(app.prompt().contains("https://t.test"), "{}", app.prompt());
    app.control.approve(rotate).unwrap();
    assert_eq!(keys(&app).iter().filter(|key| key["retiredUntil"].is_null()).count(), 2);
    app.ok("stop_server", server);
}

