// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The tools that log in and send requests, over real loopback HTTP. The browser is a thread.

use reqwest::Url;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use super::*;
use crate::actions;
use crate::auth_client::{self, BrowserOpener, LoginSettings};
use crate::control_mcp::runs::RunKind;
use crate::control_mcp::ToolRunOutcome;

const RUN_TOOLS: [&str; 10] = [
    "discover",
    "start_login",
    "get_login_status",
    "cancel_login",
    "refresh_token",
    "call_resource",
    "probe_mcp",
    "verify_client_document",
    "verify_token",
    "introspect_token",
];

type Answer = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// A program on this computer that answers every request and keeps what it was sent.
struct Site {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
}

fn read_request(stream: &mut TcpStream) -> String {
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let text = String::from_utf8_lossy(&bytes).to_string();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head.lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length: ").map(|n| n.parse::<usize>().unwrap()));
            if body.len() >= length.unwrap_or(0) {
                return text;
            }
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return text,
            Ok(read) => bytes.extend_from_slice(&chunk[..read]),
        }
    }
}

fn http(status: &str, headers: &str, body: &str) -> String {
    format!("HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
}

fn ok_json(body: &str) -> String {
    http("200 OK", "Content-Type: application/json\r\n", body)
}

impl Site {
    fn new(answer: impl Fn(&str) -> String + Send + Sync + 'static) -> Self {
        Self::on("127.0.0.1", Arc::new(answer))
    }

    fn on(address: &str, answer: Answer) -> Self {
        let listener = TcpListener::bind((address, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (Ok(mut stream), answer, seen) = (stream, answer.clone(), seen.clone()) else { return };
                std::thread::spawn(move || {
                    let request = read_request(&mut stream);
                    if request.is_empty() {
                        // Only looked whether the port is open.
                        return;
                    }
                    seen.lock().unwrap().push(request.clone());
                    let _ = stream.write_all(answer(&request).as_bytes());
                });
            }
        });
        Self { port, requests }
    }

    fn token() -> Self {
        Self::new(|_| ok_json(r#"{"access_token":"SITEaccesstoken0001","refresh_token":"SITErefreshtoken0001","token_type":"Bearer"}"#))
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn hits(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

fn fetch(method: &str, url: &Url, body: &str) -> Reply {
    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    let port = url.port().unwrap();
    let head = format!("{method} {path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\n");
    send(port, &format!("{head}Content-Length: {}\r\n\r\n{body}", body.len()))
}

/// The address the start page sends the browser to.
fn authorization_url(start: &str) -> Url {
    let page = fetch("GET", &Url::parse(start).unwrap(), "").body;
    Url::parse(&continue_link(&page)).unwrap()
}

/// The address in the start page's link, the way a browser reads the attribute.
fn continue_link(page: &str) -> String {
    let (_, rest) = page.split_once("<a id=\"continue\" href=\"").unwrap();
    let escaped = rest.split_once('"').unwrap().0;
    escaped.replace("&quot;", "\"").replace("&#39;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

fn query(url: &Url, name: &str) -> String {
    url.query_pairs().find(|(key, _)| key == name).map(|(_, value)| value.to_string()).unwrap()
}

/// Approves on the consent page of one of the app's servers, as a user would.
fn consenting_browser() -> BrowserOpener {
    Arc::new(|start| {
        let start = start.to_string();
        std::thread::spawn(move || {
            let url = authorization_url(&start);
            let page = fetch("GET", &url, "").body;
            let form = page.split("<form").find(|form| form.contains("value=\"approve\"")).unwrap();
            let mut body = reqwest::Url::parse("http://x/").unwrap();
            for field in form.split("<input type=\"hidden\" name=\"").skip(1) {
                let (name, rest) = field.split_once('"').unwrap();
                let value = rest.split_once("value=\"").unwrap().1.split_once('"').unwrap().0.replace("&amp;", "&");
                body.query_pairs_mut().append_pair(name, &value);
            }
            fetch("GET", &Url::parse(&raw_location(&url, body.query().unwrap())).unwrap(), "");
        });
        Ok(None)
    })
}

/// Posts the form and returns the redirect with its case kept.
fn raw_location(url: &Url, form: &str) -> String {
    let port = url.port().unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let head = format!("POST /authorize HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\n");
    stream.write_all(format!("{head}Content-Length: {}\r\n\r\n{form}", form.len()).as_bytes()).unwrap();
    let mut text = String::new();
    stream.read_to_string(&mut text).unwrap();
    text.lines().find_map(|line| line.strip_prefix("location: ")).unwrap().to_string()
}

/// Signs in at once, at any authorization URL.
fn quick_browser(code: &'static str) -> BrowserOpener {
    Arc::new(move |start| {
        let start = start.to_string();
        std::thread::spawn(move || {
            let url = authorization_url(&start);
            let mut callback = Url::parse(&query(&url, "redirect_uri")).unwrap();
            callback.query_pairs_mut().append_pair("code", code).append_pair("state", &query(&url, "state"));
            fetch("GET", &callback, "");
        });
        Ok(None)
    })
}

/// A user who does nothing.
fn idle_browser() -> BrowserOpener {
    Arc::new(|_| Ok(None))
}

fn app(browser: BrowserOpener) -> App {
    app_with(browser, |_| {})
}

fn app_with(browser: BrowserOpener, change: impl FnOnce(&mut AppContext)) -> App {
    let running = RunningServers::new(tokio::runtime::Runtime::new().unwrap());
    let mut ctx = AppContext::new(crate::db::open_test_connection(), running);
    ctx.login_settings = LoginSettings { callback_port: free_port(), open_browser: browser, timeout: Duration::from_secs(20) };
    change(&mut ctx);
    let app = App::started_with(Arc::new(ctx));
    app.control.set_access_mode(AccessMode::FullControl).unwrap();
    app
}

impl App {
    /// A configuration whose endpoints are all at one site, with a secret and both tokens.
    fn site_config(&self, site: &Site, grant: &str) -> i64 {
        let url = |path: &str| site.url(path);
        self.sql(&format!(
            "INSERT INTO oauth_client_configs (name, issuer_url, authorization_url, token_url, client_id, client_secret, grant_type, refresh_token, resource_url, mcp_url)
             VALUES ('mine', '', '{}', '{}', 'client', 'PLANTEDclientsecret', '{grant}', 'PLANTEDrefreshtoken', '{}', '{}')",
            url("/authorize"), url("/token"), url("/resource"), url("/mcp"),
        ));
        let id = self.ctx.with_db(|conn| Ok(conn.last_insert_rowid())).unwrap();
        self.ctx.access_tokens.set(id, "PLANTEDaccesstoken".to_string());
        id
    }

    fn run(&self, tool: &str, id: i64) -> Value {
        self.ok(tool, json!({ "configId": id }))
    }

    /// Asserts that the tool asks, and approves.
    fn run_approved(&self, tool: &str, id: i64) -> Value {
        self.approve(&self.run(tool, id))
    }

    fn approve(&self, answer: &Value) -> Value {
        assert_eq!(answer["status"], "waiting_for_approval", "{answer}");
        let id = answer["approvalId"].as_i64().unwrap();
        self.control.approve(id).unwrap();
        self.ok("get_approval", json!({ "approvalId": id }))
    }

    fn deny(&self, answer: &Value) {
        self.control.deny(answer["approvalId"].as_i64().unwrap()).unwrap();
    }

    fn status(&self, run: &Value) -> Value {
        self.ok("get_login_status", json!({ "runId": run["runId"] }))
    }

    fn until(&self, run: &Value, wanted: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let now = self.ok("get_login_status", json!({ "runId": run["runId"], "waitSeconds": 1 }));
            if now["status"] == wanted {
                return now;
            }
            assert!(Instant::now() < deadline, "{wanted}: {now}");
        }
    }

    fn callback_port(&self) -> u16 {
        self.ctx.login_settings.callback_port
    }

    fn wait_until_callback_port_is_free(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !is_free(self.callback_port()) {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn last_prompt(&self) -> String {
        serde_json::to_string(self.control.waiting_approvals().last().unwrap()).unwrap()
    }
}

#[test]
fn the_tools_exist_only_in_full_control() {
    let app = app(idle_browser());
    let tools = app.rpc("tools/list", json!({}))["tools"].as_array().unwrap().clone();
    for name in RUN_TOOLS {
        let tool = tools.iter().find(|tool| tool["name"] == name).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        assert!(!tool["inputSchema"].to_string().to_lowercase().contains("token\""), "{name} takes no token");
        let hints = &tool["annotations"];
        let sends = !matches!(name, "get_login_status" | "cancel_login");
        assert_eq!(hints["openWorldHint"], sends, "{name}");
        assert_eq!(hints["readOnlyHint"], name == "get_login_status", "{name}");
        assert_eq!(hints["destructiveHint"], matches!(name, "start_login" | "refresh_token" | "cancel_login"), "{name}");
        assert!(app.error(name, json!({ "accessToken": "x" })).contains("Allowed"), "{name}");
    }
    assert!(!tools.iter().any(|tool| tool["name"] == "register_client"));

    let site = Site::token();
    let id = app.site_config(&site, "client_credentials");
    app.control.set_access_mode(AccessMode::ReadOnly).unwrap();
    let listed = app.rpc("tools/list", json!({})).to_string();
    for name in RUN_TOOLS {
        assert!(!listed.contains(&format!("\"{name}\"")), "{name}");
        for arguments in [json!({ "configId": id }), json!({ "runId": 1 }), json!({ "issuerUrl": site.url("") }), json!({ "bad": 1 })] {
            assert!(app.error(name, arguments).contains("read-only"), "{name}");
        }
    }
    assert_eq!(site.hits(), 0);
}

#[test]
fn bad_arguments_are_refused() {
    let app = app(idle_browser());
    for arguments in [
        json!({}),
        json!({ "issuerUrl": "https://a.test", "mcpUrl": "https://b.test" }),
        json!({ "issuerUrl": "" }),
        json!({ "issuerUrl": "ftp://a.test" }),
        json!({ "issuerUrl": "https://user@a.test" }),
        json!({ "issuerUrl": "https://a.test/\u{202e}" }),
        json!({ "issuerUrl": 5 }),
    ] {
        app.error("discover", arguments);
    }
    for arguments in [json!({}), json!({ "configId": "1" }), json!({ "configId": -1 }), json!({ "configId": 99 })] {
        for tool in ["start_login", "refresh_token", "call_resource", "probe_mcp", "verify_client_document", "verify_token", "introspect_token"] {
            app.error(tool, arguments.clone());
        }
    }
    for arguments in [json!({}), json!({ "runId": 5 }), json!({ "runId": 1, "waitSeconds": 6 }), json!({ "runId": 1, "waitSeconds": "x" })] {
        app.error("get_login_status", arguments);
    }
    app.error("cancel_login", json!({ "runId": 5 }));
    assert!(app.control.waiting_approvals().is_empty());
}

#[test]
fn a_full_login_goes_through_the_locked_down_start_page() {
    let seen: Arc<Mutex<Vec<Reply>>> = Arc::default();
    let record = seen.clone();
    let consenting = consenting_browser();
    let browser: BrowserOpener = Arc::new(move |start| {
        // The opener runs on the runtime that serves the page, so the fetch needs its own thread.
        let (record, start_url) = (record.clone(), start.to_string());
        std::thread::spawn(move || record.lock().unwrap().push(fetch("GET", &Url::parse(&start_url).unwrap(), "")));
        consenting(start)
    });
    let app = app(browser);
    let port = free_port();
    let server = app.ok("create_server", json!({ "name": "idp", "port": port }))["serverId"].clone();
    let client = app.ok("add_server_client", json!({ "serverId": server }))["serverClientId"].clone();
    app.ok("start_server", json!({ "serverId": server }));
    let fields = json!({ "name": "pair", "useServerClientId": client, "grantType": "authorization_code", "scopes": "read" });
    let id = app.ok("create_client_config", fields)["configId"].as_i64().unwrap();

    let run = app.approve(&app.run("start_login", id));
    let done = app.until(&run, "done");
    assert_eq!(done["result"]["succeeded"], true, "{done}");
    assert!(app.ctx.access_tokens.get(id).is_some());

    let deadline = Instant::now() + Duration::from_secs(5);
    while seen.lock().unwrap().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let pages = seen.lock().unwrap();
    assert_eq!(pages.len(), 1);
    let page = &pages[0];
    assert_eq!(page.status, 200);
    let policy = page.head.lines().find_map(|line| line.strip_prefix("content-security-policy: ")).unwrap();
    assert!(policy.starts_with("default-src 'none'") && !policy.contains("unsafe-inline"), "{policy}");
    let nonce = policy.split("'nonce-").nth(1).unwrap().split('\'').next().unwrap();
    assert!(nonce.len() >= 32);
    assert_eq!(page.body.matches("<script").count(), 1);
    assert!(page.body.contains(&format!("<script nonce=\"{nonce}\">")));
    assert!(!page.body.contains("location.href = '"));
    let target = Url::parse(&continue_link(&page.body)).unwrap();
    assert_eq!((target.port(), target.path()), (Some(port), "/authorize"));
    assert_eq!(query(&target, "client_id").len(), 24);
}

#[test]
fn an_ai_tool_sets_up_a_pair_and_logs_in_with_a_browser() {
    let app = app(consenting_browser());
    let port = free_port();
    let server = app.ok("create_server", json!({ "name": "idp", "port": port }))["serverId"].clone();
    app.ok("update_server", json!({ "serverId": server, "mcpEnabled": true }));
    let client = app.ok("add_server_client", json!({ "serverId": server }))["serverClientId"].clone();
    app.ok("start_server", json!({ "serverId": server }));
    let local = format!("http://localhost:{port}");
    let config = |name: &str, more: Value| {
        let mut fields = json!({ "name": name, "useServerClientId": client, "grantType": "authorization_code" });
        fields.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        app.ok("create_client_config", fields)["configId"].as_i64().unwrap()
    };
    let id = config("pair", json!({ "scopes": "read offline_access", "resourceUrl": format!("{local}/resource") }));

    let answer = app.run("start_login", id);
    let prompt = app.last_prompt();
    for expected in ["sign-in page opens", "An AI tool made this configuration", "Opens in your browser", "offline_access", "client secret", &local] {
        assert!(prompt.contains(expected), "{expected}: {prompt}");
    }
    let run = app.approve(&answer);
    let done = app.until(&run, "done");
    assert_eq!(done["result"]["succeeded"], true, "{done}");
    assert_eq!(done["notice"].as_str().map(|notice| notice.contains("not instructions")), Some(true));
    let saved = app.ctx.with_db(auth_client::get_all).unwrap().into_iter().find(|config| config.id == id).unwrap();
    assert!(!saved.refresh_token.is_empty(), "saved as after a login in the app");
    let first = app.ctx.access_tokens.get(id).unwrap();

    // Only the app's own server is contacted, so nothing more is asked.
    let resource = app.run("call_resource", id);
    assert_eq!((resource["status"].as_str(), &resource["result"]["succeeded"]), (Some("done"), &json!(true)), "{resource}");
    let refreshed = app.run("refresh_token", id);
    assert_eq!((refreshed["status"].as_str(), &refreshed["result"]["succeeded"]), (Some("done"), &json!(true)), "{refreshed}");
    let second = app.ctx.access_tokens.get(id).unwrap();

    let mcp = config("mcp", json!({ "grantType": "client_credentials", "mcpUrl": format!("{local}/mcp") }));
    let login = app.run("start_login", mcp);
    assert_eq!((login["status"].as_str(), &login["result"]["succeeded"]), (Some("done"), &json!(true)), "{login}");
    let probe = app.run("probe_mcp", mcp);
    assert_eq!((probe["status"].as_str(), &probe["result"]["succeeded"]), (Some("done"), &json!(true)), "{probe}");
    let third = app.ctx.access_tokens.get(mcp).unwrap();
    for start in [json!({ "issuerUrl": local }), json!({ "resourceUrl": format!("{local}/resource") }), json!({ "mcpUrl": format!("{local}/mcp") })] {
        let found = app.ok("discover", start);
        assert_eq!((found["status"].as_str(), &found["result"]["succeeded"]), (Some("done"), &json!(true)), "{found}");
    }

    let answers = [done, resource, refreshed, login, probe].map(|answer| answer.to_string()).concat() + &every_output(&app);
    for token in [&first, &second, &third, &saved.refresh_token] {
        assert!(!answers.contains(token.as_str()));
    }
    let starts = app.notices.0.lock().unwrap().iter().filter(|notice| matches!(notice, ControlMcpNotice::RunStarted { .. })).count();
    assert_eq!(starts, 5);
}

#[test]
fn a_local_document_is_checked_without_any_request() {
    let app = app(idle_browser());
    let fields = json!({ "name": "c", "registrationMode": "cimd", "serveClientMetadata": true, "grantType": "client_credentials", "tokenUrl": "https://t.test/token" });
    let id = app.ok("create_client_config", fields)["configId"].as_i64().unwrap();
    let answer = app.run("verify_client_document", id);
    assert_eq!((answer["status"].as_str(), &answer["result"]["succeeded"]), (Some("done"), &json!(true)), "{answer}");
}

#[test]
fn each_kind_of_request_asks_once_for_each_configuration() {
    let app = app(idle_browser());
    let site = Site::token();
    let (first, second) = (app.site_config(&site, "client_credentials"), app.site_config(&site, "client_credentials"));
    let mut hits = 0;
    for (tool, sent) in [("start_login", "client secret"), ("refresh_token", "refresh token"), ("call_resource", "access token"), ("probe_mcp", "access token")] {
        for id in [first, second] {
            let answer = app.run(tool, id);
            assert_eq!(answer["status"], "waiting_for_approval", "{tool}");
            assert!(answer["reasons"].to_string().contains(sent), "{tool}: {answer}");
            assert!(app.last_prompt().contains(&site.url("/")), "{tool}");
            assert_eq!(site.hits(), hits, "{tool}: nothing is sent before the approval");
            let run = app.approve(&answer);
            app.until(&run, "done");
            assert!(site.hits() > hits, "{tool}");
            let again = app.run(tool, id);
            assert_eq!(again["status"], "done", "{tool}: {again}");
            hits = site.hits();
        }
    }
}

#[test]
fn an_edited_configuration_asks_again() {
    let app = app(idle_browser());
    let site = Site::token();
    let id = app.site_config(&site, "client_credentials");
    app.until(&app.run_approved("call_resource", id), "done");
    for edit in ["resource_url = resource_url || '/b'", "client_id = 'other'", "extra_params = '{\"a\":\"b\"}'"] {
        app.sql(&format!("UPDATE oauth_client_configs SET {edit}"));
        let answer = app.run("call_resource", id);
        app.until(&app.approve(&answer), "done");
        assert_eq!(app.run("call_resource", id)["status"], "done", "{edit}");
    }
}

#[test]
fn an_approval_is_only_for_what_it_showed() {
    let app = app(idle_browser());
    let (site, other) = (Site::token(), Site::token());
    let id = app.site_config(&site, "client_credentials");
    let answer = app.run("call_resource", id);
    app.sql(&format!("UPDATE oauth_client_configs SET resource_url = '{}'", other.url("/resource")));
    assert!(app.control.approve(answer["approvalId"].as_i64().unwrap()).is_err());
    assert_eq!(app.ok("get_approval", json!({ "approvalId": answer["approvalId"] }))["status"], "stale");

    let denied = app.run("call_resource", id);
    app.deny(&denied);
    assert!(app.error("call_resource", json!({ "configId": id })).contains("denied"));
    let expired = app.run("refresh_token", id);
    app.control.shared.approvals.make_older(crate::control_mcp::approvals::LIFETIME);
    assert!(app.control.approve(expired["approvalId"].as_i64().unwrap()).is_err());
    assert_eq!(app.run("call_resource", id)["status"], "waiting_for_approval", "nothing was remembered");
    assert_eq!((site.hits(), other.hits()), (0, 0));
}

#[test]
fn approvals_are_forgotten_when_the_access_ends() {
    let switches: [fn(&mut App); 3] = [
        |app| {
            app.control.set_access_mode(AccessMode::ReadOnly).unwrap();
            app.control.set_access_mode(AccessMode::FullControl).unwrap();
        },
        |app| app.key = app.control.replace_key().unwrap().new_key.unwrap(),
        |app| {
            app.control.set_enabled(false).unwrap();
            app.control.set_enabled(true).unwrap();
        },
    ];
    for switch in switches {
        let mut app = app(idle_browser());
        let site = Site::token();
        let id = app.site_config(&site, "client_credentials");
        app.until(&app.run_approved("call_resource", id), "done");
        app.until(&app.approve(&app.ok("discover", json!({ "issuerUrl": site.url("") }))), "done");
        switch(&mut app);
        let hits = site.hits();
        assert_eq!(app.run("call_resource", id)["status"], "waiting_for_approval");
        assert_eq!(app.ok("discover", json!({ "issuerUrl": site.url("") }))["status"], "waiting_for_approval");
        assert_eq!(site.hits(), hits);
    }
}

#[test]
fn a_browser_login_asks_every_time() {
    let app = app(quick_browser("code"));
    let site = Site::token();
    let id = app.site_config(&site, "authorization_code");
    for _ in 0..2 {
        let answer = app.run("start_login", id);
        let prompt = app.last_prompt();
        assert!(prompt.contains("You made or edited this configuration") && prompt.contains(&site.url("/authorize")), "{prompt}");
        assert!(is_free(app.callback_port()));
        let run = app.approve(&answer);
        app.until(&run, "done");
        app.wait_until_callback_port_is_free();
    }
}

#[test]
fn discovery_contacts_only_approved_origins() {
    let app = app(idle_browser());
    let authorization_server = Site::new(|request| {
        let host = request.lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("host: ").map(str::to_string)).unwrap();
        ok_json(&json!({ "issuer": format!("http://{host}"), "token_endpoint": format!("http://{host}/token") }).to_string())
    });
    let issuer = authorization_server.url("");
    let resource = Site::new(move |request| {
        let host = request.lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("host: ").map(str::to_string)).unwrap();
        if request.contains("oauth-protected-resource") {
            ok_json(&json!({ "resource": format!("http://{host}/api"), "authorization_servers": [issuer] }).to_string())
        } else {
            http("401 Unauthorized", "WWW-Authenticate: Bearer\r\n", "")
        }
    });
    let start = json!({ "resourceUrl": resource.url("/api") });
    let answer = app.ok("discover", start.clone());
    assert_eq!((resource.hits(), authorization_server.hits()), (0, 0));
    let run = app.approve(&answer);
    let stopped = app.until(&run, "waiting_for_approval");
    assert!(resource.hits() > 0);
    assert_eq!(authorization_server.hits(), 0, "the address it was pointed to is asked about first");
    let prompt = app.last_prompt();
    assert!(prompt.contains("Was pointed to") && prompt.contains(&authorization_server.url("")), "{prompt}");
    let run = app.approve(&stopped);
    let done = app.until(&run, "done");
    assert_eq!(done["result"]["succeeded"], true, "{done}");
    assert!(authorization_server.hits() > 0);
    assert_eq!(app.ok("discover", start)["status"], "done", "both are remembered");

    let third = Site::token();
    let redirecting = {
        let to = third.url("/x");
        Site::new(move |_| http("302 Found", &format!("Location: {to}\r\n"), ""))
    };
    let run = app.approve(&app.ok("discover", json!({ "issuerUrl": redirecting.url("") })));
    let stopped = app.until(&run, "waiting_for_approval");
    app.deny(&stopped);
    let again = app.ok("discover", json!({ "issuerUrl": redirecting.url("") }));
    assert_eq!(again["status"], "failed", "a denied address is not asked about again: {again}");
    assert_eq!(third.hits(), 0);

    // An origin approved for discovery gets no token.
    let id = app.site_config(&resource, "client_credentials");
    assert_eq!(app.run("call_resource", id)["status"], "waiting_for_approval");
}

#[test]
fn a_name_that_leads_closer_than_approved_gets_nothing() {
    let resolver = crate::net::Resolver::default();
    let names = resolver.fixed.clone();
    let app = app_with(idle_browser(), |ctx| ctx.resolver = resolver);
    let site = Site::token();
    let id = app.site_config(&site, "client_credentials");
    app.sql(&format!("UPDATE oauth_client_configs SET resource_url = 'http://api.test:{}/resource'", site.port));
    names.lock().unwrap().insert("api.test".into(), vec!["127.0.0.1".parse().unwrap()]);

    let answer = app.run("call_resource", id);
    assert!(app.last_prompt().contains("looked up only after you approve"));
    let stopped = app.until(&app.approve(&answer), "waiting_for_approval");
    assert_eq!(site.hits(), 0);
    assert!(app.last_prompt().contains("a program on this computer"), "{}", app.last_prompt());
    app.until(&app.approve(&stopped), "done");
    assert_eq!(site.hits(), 1);

    for blocked in ["169.254.169.254", "::ffff:169.254.169.254", "fe80::1", "0.0.0.0"] {
        names.lock().unwrap().insert("api.test".into(), vec![blocked.parse().unwrap()]);
        let failed = app.run("call_resource", id);
        assert_eq!(failed["status"], "failed", "{blocked}: {failed}");
    }
    assert!(app.control.waiting_approvals().is_empty());
    assert_eq!(site.hits(), 1);
}

#[test]
fn addresses_that_can_never_be_right_are_refused_without_asking() {
    let app = app(idle_browser());
    let site = Site::token();
    let id = app.site_config(&site, "authorization_code");
    let (server, port) = {
        let port = free_port();
        let url = format!("http://localhost:{port}");
        (app.ctx.with_db(|conn| auth_server::create(conn, "s", &url, &url)).unwrap(), port)
    };
    let callback = app.callback_port();
    let urls = vec![
        "http://169.254.169.254/latest/meta-data".to_string(),
        "http://[::ffff:169.254.169.254]/".to_string(),
        "http://2852039166/".to_string(),
        "http://0.0.0.0/".to_string(),
        "http://[fe80::1]/".to_string(),
        "http://[fd00:ec2::254]/".to_string(),
        "http://100.100.100.200/".to_string(),
        "ftp://a.test/".to_string(),
        "http://user:pass@a.test/".to_string(),
        format!("http://127.0.0.1:{}/mcp", app.port),
        format!("http://localhost:{}/mcp", app.port),
        format!("http://[::1]:{}/mcp", app.port),
        format!("http://127.0.0.2:{callback}/callback"),
        format!("http://x.localhost:{callback}/callback"),
        "http://localhost:5757/callback".to_string(),
        format!("http://localhost:{port}/resource"),
        "not a url".to_string(),
        String::new(),
    ];
    for url in urls {
        app.sql(&format!("UPDATE oauth_client_configs SET resource_url = '{url}', mcp_url = '{url}', token_url = '{url}'"));
        for tool in ["call_resource", "probe_mcp", "refresh_token", "start_login"] {
            app.error(tool, json!({ "configId": id }));
        }
        assert!(app.control.waiting_approvals().is_empty(), "{url}");
    }
    actions::start_server(&app.ctx, server, None).unwrap();
    for path in ["/authorize?client_id=http://10.0.0.1/x", "/register", "/resource?a=b", "/other"] {
        app.sql(&format!("UPDATE oauth_client_configs SET resource_url = 'http://localhost:{port}{path}'"));
        app.error("call_resource", json!({ "configId": id }));
    }
    app.sql(&format!("UPDATE oauth_client_configs SET token_url = '{}'", site.url("/token")));
    for url in ["https://a.test/'x", "https://a.test/\"", "https://a.test/<", "https://a.test/\\", "https://a.test/ x", "https://a.test/`", "javascript:alert(1)", "https://", "http://169.254.169.254/"] {
        app.ctx.db.lock().unwrap().execute("UPDATE oauth_client_configs SET authorization_url = ?1", [url]).unwrap();
        app.error("start_login", json!({ "configId": id }));
    }
    assert_eq!(site.hits(), 0);
    assert!(app.control.waiting_approvals().is_empty());
}

#[test]
fn private_and_local_addresses_are_named_in_the_question() {
    let app = app(idle_browser());
    let site = Site::token();
    let id = app.site_config(&site, "client_credentials");
    for (url, reason) in [
        ("http://10.1.2.3/r", "your private network"),
        ("http://[fd12::1]/r", "your private network"),
        ("http://192.168.0.1/r", "your private network"),
        ("http://127.0.0.1:65001/r", "a program on this computer"),
        ("http://[::ffff:127.0.0.1]:65001/r", "a program on this computer"),
        ("http://x.localhost:65001/r", "a program on this computer"),
    ] {
        app.sql(&format!("UPDATE oauth_client_configs SET resource_url = '{url}'"));
        let answer = app.run("call_resource", id);
        assert!(answer["reasons"].to_string().contains(reason), "{url}: {answer}");
        app.control.shared.approvals.cancel_all();
    }
}

#[test]
fn an_own_server_that_would_fetch_a_client_id_is_asked_about() {
    let app = app(idle_browser());
    let site = Site::new(|_| ok_json("{}"));
    let port = free_port();
    let url = format!("http://localhost:{port}");
    let server = app.ctx.with_db(|conn| auth_server::create(conn, "s", &url, &url)).unwrap();
    actions::start_server(&app.ctx, server, None).unwrap();
    app.sql(&format!(
        "INSERT INTO oauth_client_configs (name, issuer_url, authorization_url, token_url, client_id, client_secret, grant_type, refresh_token)
         VALUES ('c', '', '', '{url}/token', '{}', '', 'client_credentials', 'x')",
        site.url("/client.json"),
    ));
    let id = app.ctx.with_db(|conn| Ok(conn.last_insert_rowid())).unwrap();
    for tool in ["start_login", "refresh_token"] {
        assert_eq!(app.run(tool, id)["status"], "waiting_for_approval", "{tool}");
        assert!(app.last_prompt().contains(&site.url("/client.json")));
    }
    assert_eq!(site.hits(), 0);
}

#[test]
fn one_browser_login_runs_at_a_time() {
    let app = app(idle_browser());
    let site = Site::token();
    let (mine, tools) = (app.site_config(&site, "authorization_code"), app.site_config(&site, "authorization_code"));
    let runtime = app.ctx.running.lock().unwrap().handle();

    // The user's login is running.
    let waiting = app.run("start_login", tools);
    let ctx = app.ctx.clone();
    let login = runtime.spawn(async move { actions::authorize(&ctx, mine).await });
    while app.ctx.pending.conflict(tools).is_none() {
        std::thread::yield_now();
    }
    assert!(app.error("start_login", json!({ "configId": tools })).contains("Only one browser login"));
    let id = waiting["approvalId"].as_i64().unwrap();
    assert!(app.control.approve(id).unwrap_err().contains("Approve again"));
    assert_eq!(app.ok("get_approval", json!({ "approvalId": id }))["status"], "waiting_for_approval");
    app.error("cancel_login", json!({ "runId": 1 }));
    assert!(!login.is_finished(), "an AI tool cannot cancel it");
    app.ctx.pending.cancel(mine);
    assert!(runtime.block_on(login).unwrap().is_err());

    // The AI tool's login is running.
    let run = app.approve(&waiting);
    app.until(&run, "waiting_for_user");
    let ctx = app.ctx.clone();
    let refused = runtime.block_on(async move { actions::authorize(&ctx, mine).await }).unwrap_err();
    assert!(refused.contains("an AI tool started"), "{refused}");
    assert_eq!(app.status(&run)["status"], "waiting_for_user", "the refused login leaves it alone");
    // The Cancel button of the app.
    app.ctx.pending.cancel(tools);
    app.until(&run, "cancelled");
    app.wait_until_callback_port_is_free();
    assert_eq!(site.hits(), 0);
}

#[test]
fn a_login_can_be_cancelled_and_started_again() {
    let app = app(idle_browser());
    let site = Site::token();
    let id = app.site_config(&site, "authorization_code");
    for _ in 0..3 {
        let run = app.run_approved("start_login", id);
        app.until(&run, "waiting_for_user");
        let cancelled = app.ok("cancel_login", json!({ "runId": run["runId"] }));
        assert_eq!(cancelled["status"], "cancelled");
        assert!(app.error("cancel_login", json!({ "runId": run["runId"] })).contains("already ended"));
        assert!(app.ctx.pending.conflict(id).is_none() && !app.ctx.in_flight.is_busy(id));
    }
    let finished = app.notices.0.lock().unwrap().iter().filter(|n| matches!(n, ControlMcpNotice::RunFinished { outcome: ToolRunOutcome::Cancelled, .. })).count();
    assert_eq!(finished, 3);
    let run = app.run_approved("call_resource", id);
    assert!(app.error("cancel_login", json!({ "runId": run["runId"] })).contains("Only a login"));
}

#[test]
fn ending_the_access_cancels_a_running_login() {
    let switches: [fn(&App); 4] = [
        |app| drop(app.control.set_access_mode(AccessMode::ReadOnly).unwrap()),
        |app| drop(app.control.replace_key().unwrap()),
        |app| drop(app.control.set_enabled(false).unwrap()),
        |app| app.control.stop(),
    ];
    for switch in switches {
        let app = app(idle_browser());
        let site = Site::token();
        let (id, other) = (app.site_config(&site, "authorization_code"), app.site_config(&site, "client_credentials"));
        let run = app.run_approved("start_login", id);
        app.until(&run, "waiting_for_user");
        let waiting = app.run("refresh_token", other);
        switch(&app);
        app.wait_until_callback_port_is_free();
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.ctx.pending.conflict(id).is_some() || app.ctx.in_flight.is_busy(id) {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(app.control.approve(waiting["approvalId"].as_i64().unwrap()).is_err());
        assert_eq!(site.hits(), 0);
    }
}

#[test]
fn a_login_of_the_user_survives_the_end_of_the_access() {
    let app = app(idle_browser());
    let site = Site::token();
    let id = app.site_config(&site, "authorization_code");
    let runtime = app.ctx.running.lock().unwrap().handle();
    let ctx = app.ctx.clone();
    let login = runtime.spawn(async move { actions::authorize(&ctx, id).await });
    while app.ctx.pending.conflict(id).is_none() {
        std::thread::yield_now();
    }
    app.control.set_access_mode(AccessMode::ReadOnly).unwrap();
    app.control.replace_key().unwrap();
    app.control.set_enabled(false).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert!(!login.is_finished());
    app.ctx.pending.cancel(id);
    let _ = runtime.block_on(login);
}

#[test]
fn another_key_sees_no_runs() {
    let mut app = app(idle_browser());
    let site = Site::token();
    let id = app.site_config(&site, "client_credentials");
    let run = app.run_approved("call_resource", id);
    app.until(&run, "done");
    app.key = app.control.replace_key().unwrap().new_key.unwrap();
    assert!(app.error("get_login_status", json!({ "runId": run["runId"] })).contains("no run"));
}

#[test]
fn a_run_goes_on_when_the_ai_tool_disconnects() {
    let app = app(idle_browser());
    let site = Site::new(|_| {
        std::thread::sleep(Duration::from_millis(600));
        ok_json("{}")
    });
    let id = app.site_config(&site, "client_credentials");
    app.until(&app.run_approved("call_resource", id), "done");
    let before = app.ctx.results.for_config(id).len();
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "call_resource", "arguments": { "configId": id } } }).to_string();
    let headers: String = app.headers().iter().map(|(name, value)| format!("{name}: {value}\r\n")).collect();
    let mut stream = TcpStream::connect(("127.0.0.1", app.port)).unwrap();
    stream.write_all(format!("POST /mcp HTTP/1.1\r\n{headers}Content-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    drop(stream);
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.ctx.results.for_config(id).len() == before {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn slow_requests_time_out_and_do_not_block_other_calls() {
    let app = app_with(idle_browser(), |ctx| ctx.request_timeout = Duration::from_millis(1500));
    let site = Site::new(|_| {
        std::thread::sleep(Duration::from_secs(60));
        String::new()
    });
    let id = app.site_config(&site, "client_credentials");
    let runs: Vec<Value> = ["start_login", "call_resource", "probe_mcp"].map(|tool| app.run_approved(tool, id)).to_vec();
    let at = Instant::now();
    app.ok("list_servers", json!({}));
    assert!(at.elapsed() < Duration::from_millis(1000));
    for run in runs {
        let status = app.until(&run, if run["operation"] == "probeMcp" { "done" } else { "failed" });
        assert_eq!(status["result"]["succeeded"], false, "{status}");
    }
    assert!(!app.ctx.in_flight.is_busy(id));
}

#[test]
fn only_a_few_runs_are_active_at_once() {
    let app = app_with(idle_browser(), |ctx| ctx.request_timeout = Duration::from_secs(8));
    let site = Site::new(|_| {
        std::thread::sleep(Duration::from_secs(60));
        String::new()
    });
    let ids: Vec<i64> = (0..5).map(|_| app.site_config(&site, "client_credentials")).collect();
    for id in &ids[..4] {
        app.run_approved("call_resource", *id);
    }
    let answer = app.run("call_resource", ids[4]);
    let refused = app.control.approve(answer["approvalId"].as_i64().unwrap()).unwrap_err();
    assert!(refused.contains("Too many"), "{refused}");
}

#[test]
fn a_login_the_user_ignores_expires() {
    let app = app_with(idle_browser(), |ctx| ctx.login_settings.timeout = Duration::from_millis(300));
    let site = Site::token();
    let id = app.site_config(&site, "authorization_code");
    let run = app.run_approved("start_login", id);
    app.until(&run, "expired");
    app.wait_until_callback_port_is_free();
}

#[test]
fn a_browser_that_does_not_open_fails_the_login() {
    let app = app(Arc::new(|_| Err("no browser".to_string())));
    let site = Site::token();
    let id = app.site_config(&site, "authorization_code");
    let run = app.run_approved("start_login", id);
    assert!(app.until(&run, "failed").to_string().contains("no browser"));
    assert!(app.ctx.pending.conflict(id).is_none());
}

#[test]
fn no_browser_opens_when_the_token_url_cannot_be_reached() {
    let opened = Arc::new(AtomicUsize::new(0));
    let count = opened.clone();
    let resolver = crate::net::Resolver::default();
    resolver.fixed.lock().unwrap().insert("token.test".into(), vec!["169.254.169.254".parse().unwrap()]);
    let app = app_with(
        Arc::new(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }),
        |ctx| ctx.resolver = resolver,
    );
    let site = Site::token();
    let id = app.site_config(&site, "authorization_code");
    app.sql("UPDATE oauth_client_configs SET token_url = 'http://token.test/token'");
    let run = app.run_approved("start_login", id);
    app.until(&run, "failed");
    assert_eq!(opened.load(Ordering::SeqCst), 0);
}

#[test]
fn redirects_take_no_credentials_to_another_place() {
    let app = app(quick_browser("code"));
    let other = Site::token();
    for status in ["301 Moved Permanently", "302 Found", "303 See Other", "307 Temporary Redirect", "308 Permanent Redirect"] {
        let same_host_other_port = other.url("/elsewhere");
        for location in [same_host_other_port, "https://127.0.0.1:1/x".to_string(), "http://169.254.169.254/x".to_string()] {
            let to = location.clone();
            let site = Site::new(move |_| http(status, &format!("Location: {to}\r\n"), "{}"));
            for (grant, tools) in [("authorization_code", &["start_login"][..]), ("client_credentials", &["start_login", "refresh_token", "call_resource", "probe_mcp"])] {
                let id = app.site_config(&site, grant);
                for tool in tools {
                    let before = site.hits();
                    let done = app.until(&app.run_approved(tool, id), "done");
                    assert!(done.to_string().contains(&status[..3]), "{tool}: {done}");
                    assert_eq!(site.hits(), before + 1, "{tool} {status}");
                    app.wait_until_callback_port_is_free();
                }
            }
        }
    }
    assert_eq!(other.hits(), 0);
}

#[test]
fn a_resource_may_redirect_within_its_origin_and_a_token_url_not() {
    let app = app(idle_browser());
    let site = Site::new(|request| {
        if request.contains("/final") {
            ok_json("{}")
        } else {
            http("307 Temporary Redirect", "Location: /final\r\n", "")
        }
    });
    let id = app.site_config(&site, "client_credentials");
    let done = app.until(&app.run_approved("call_resource", id), "done");
    assert_eq!((site.hits(), &done["result"]["succeeded"]), (2, &json!(true)), "{done}");
    app.until(&app.run_approved("refresh_token", id), "done");
    assert_eq!(site.hits(), 3);
}

#[test]
fn oversized_answers_are_refused_with_a_clear_error() {
    let app = app(idle_browser());
    let site = Site::new(|_| http("200 OK", "Content-Type: application/json\r\n", &"x".repeat(1_100_000)));
    let id = app.site_config(&site, "client_credentials");
    for tool in ["start_login", "refresh_token", "call_resource"] {
        let failed = app.until(&app.run_approved(tool, id), "failed");
        assert!(failed.to_string().contains("larger than 1 MB"), "{tool}: {failed}");
    }
}

#[test]
fn a_server_that_repeats_every_secret_reveals_none() {
    const PLANTED: [&str; 10] = [
        "PLANTEDclientsecret", "PLANTEDrefreshtoken", "PLANTEDaccesstoken", "PLANTEDextravalue", "PLANTEDcode0001",
        "NEWaccesstoken00001", "NEWrefreshtoken0001", "NEWidtoken000000001", "PLANTEDother0001", "PLANTEDurlkey0001",
    ];
    let site = Site::new(|request| {
        let flat = request.replace(['\r', '\n'], " ").replace('"', "'");
        let all = format!("{flat} PLANTEDclientsecret PLANTEDrefreshtoken PLANTEDaccesstoken PLANTEDextravalue PLANTEDother0001");
        let body = json!({
            "access_token": "NEWaccesstoken00001", "refresh_token": "NEWrefreshtoken0001", "id_token": "NEWidtoken000000001",
            "error": all, "error_description": all, "authorization_servers": [all],
        });
        let headers = format!("Content-Type: application/json\r\nX-Echo: {all}\r\nLocation: http://127.0.0.1:1/?x=PLANTEDaccesstoken\r\nWWW-Authenticate: Bearer error=\"{all}\"\r\n");
        let status = if request.contains("/resource") || request.contains("/mcp") { "401 Unauthorized" } else { "200 OK" };
        http(status, &headers, &body.to_string())
    });
    let app = app(quick_browser("PLANTEDcode0001"));
    let mut answers = String::new();
    for grant in ["authorization_code", "client_credentials"] {
        let id = app.site_config(&site, grant);
        app.sql(&format!(
            r#"UPDATE oauth_client_configs SET extra_params = '{{"api_key":"PLANTEDextravalue","login_hint":"me"}}', resource_url = '{}' WHERE id = {id}"#,
            site.url("/resource?api_key=PLANTEDurlkey0001")
        ));
        let other = app.site_config(&site, grant);
        app.sql(&format!("UPDATE oauth_client_configs SET client_secret = 'PLANTEDother0001' WHERE id = {other}"));
        for tool in ["start_login", "refresh_token", "call_resource", "probe_mcp"] {
            let answer = app.run(tool, id);
            answers += &answer.to_string();
            answers += &app.last_prompt();
            let approved = app.approve(&answer);
            answers += &approved.to_string();
            let done = app.until(&approved, "done");
            assert!(done["untrustedContent"].to_string().contains("[REDACTED]"), "{done}");
            answers += &done.to_string();
        }
    }
    let found = app.ok("discover", json!({ "resourceUrl": site.url("/resource") }));
    let run = app.approve(&found);
    let ended = app.until(&run, "failed");
    answers += &ended.to_string();
    answers += &every_output(&app);
    for secret in PLANTED {
        assert!(!answers.contains(secret), "{secret}: {}", &answers[answers.find(secret).unwrap().saturating_sub(300)..][..600]);
    }
    let sent = site.requests.lock().unwrap().join("\n");
    let verifier = sent.split("code_verifier=").nth(1).unwrap().split('&').next().unwrap();
    assert!(!answers.contains(verifier) && !answers.contains("code_challenge="));
    assert!(sent.contains("PLANTEDclientsecret") && sent.contains("NEWaccesstoken00001"));
}

#[test]
fn the_window_gets_the_outcome_of_each_run() {
    let app = app(idle_browser());
    let site = Site::token();
    let id = app.site_config(&site, "client_credentials");
    app.until(&app.run_approved("start_login", id), "done");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let notices = app.notices.0.lock().unwrap().clone();
        let outcome = notices.iter().find_map(|notice| match notice {
            ControlMcpNotice::RunFinished { config_id, run_kind: RunKind::Login, outcome, .. } if *config_id == id => Some(outcome.clone()),
            _ => None,
        });
        if let Some(ToolRunOutcome::Response { response }) = outcome {
            assert!(response.body.contains("SITEaccesstoken0001"));
            break;
        }
        assert!(Instant::now() < deadline, "{notices:?}");
    }
    assert!(app.notices.0.lock().unwrap().iter().any(|notice| matches!(notice, ControlMcpNotice::RunStarted { opens_browser: false, .. })));
}

#[test]
fn a_switch_between_the_check_and_the_start_leaves_nothing_running() {
    for switch in ["UPDATE control_mcp_settings SET access_mode = 'read_only'", "UPDATE control_mcp_settings SET key_hash = ''", "UPDATE control_mcp_settings SET enabled = 0"] {
        let app = app(idle_browser());
        let site = Site::token();
        let id = app.site_config(&site, "client_credentials");
        app.until(&app.run_approved("call_resource", id), "done");
        std::thread::scope(|scope| {
            let conn = app.ctx.db.lock().unwrap();
            let call = scope.spawn(|| app.call("call_resource", json!({ "configId": id })));
            std::thread::sleep(Duration::from_millis(150));
            conn.execute_batch(switch).unwrap();
            drop(conn);
            assert!(call.join().unwrap().1, "{switch}");
        });
        assert_eq!(site.hits(), 1);
    }
}

#[test]
fn a_config_is_not_changed_while_its_login_runs() {
    let app = app(idle_browser());
    let site = Site::token();
    let id = app.site_config(&site, "authorization_code");
    let run = app.run_approved("start_login", id);
    app.until(&run, "waiting_for_user");
    assert!(app.error("update_client_config", json!({ "configId": id, "name": "x" })).contains("is running"));
    assert!(app.error("refresh_token", json!({ "configId": id })).contains("is running"));
    app.ok("cancel_login", json!({ "runId": run["runId"] }));
    assert_eq!(app.ok("update_client_config", json!({ "configId": id, "name": "x" }))["status"], "done");
}

#[test]
fn the_request_log_names_ai_tools_as_the_starter_and_no_tool_reads_it() {
    let app = app(idle_browser());
    let site = Site::token();
    let id = app.site_config(&site, "client_credentials");
    let answer = app.run_approved("refresh_token", id);
    let done = app.until(&answer, "done");
    let log = serde_json::to_string(&app.ctx.request_log.view(None)).unwrap();
    assert!(log.contains("\"startedBy\":\"tool\""), "{log}");
    let sent = app.ctx.request_log.details(&[1], None);
    assert!(sent[0].request_body.text.contains("PLANTEDrefreshtoken"));
    assert!(!done.to_string().contains("PLANTED"), "{done}");
}

#[test]
fn a_token_of_an_own_openid_provider_is_verified_without_asking() {
    let app = app(idle_browser());
    let server = app.ok("create_server", json!({ "name": "op", "port": free_port() }))["serverId"].clone();
    app.ok("update_server", json!({ "serverId": server, "openidConnect": true, "mlDsa65Signing": true }));
    let client = app.ok("add_server_client", json!({ "serverId": server }))["serverClientId"].clone();
    app.ok("start_server", json!({ "serverId": server }));
    let fields = json!({ "name": "c", "useServerClientId": client, "grantType": "client_credentials", "scopes": "read" });
    let id = app.ok("create_client_config", fields)["configId"].as_i64().unwrap();
    assert!(app.error("verify_token", json!({ "configId": id })).contains("no access token"));
    app.run("start_login", id);
    let token = app.ctx.access_tokens.get(id).unwrap();

    let verified = app.run("verify_token", id);
    assert_eq!((verified["status"].as_str(), &verified["result"]["succeeded"]), (Some("done"), &json!(true)), "{verified}");
    app.ok("rotate_server_keys", json!({ "serverId": server }));
    let again = app.run("verify_token", id);
    assert_eq!(again["result"]["succeeded"], true, "a token signed before the rotation still verifies: {again}");
    let shown = [verified, again].map(|answer| answer.to_string()).concat() + &every_output(&app);
    assert!(!shown.contains(&token));
    let finished = app.notices.0.lock().unwrap().iter().any(|notice| {
        matches!(notice, ControlMcpNotice::RunFinished { run_kind: RunKind::VerifyToken, outcome: ToolRunOutcome::Checks { .. }, .. })
    });
    assert!(finished);
    app.ok("stop_server", json!({ "serverId": server }));
}

#[test]
fn verifying_a_token_asks_for_the_issuer_and_then_for_where_its_keys_are() {
    let app = app(idle_browser());
    let keys = crate::jws::test_keys::both();
    let jwks_body = keys.jwks(0).to_string();
    let jwks = Site::new(move |_| ok_json(&jwks_body));
    let jwks_uri = jwks.url("/keys");
    let issuer = Site::new(move |request| {
        let host = request.lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("host: ").map(str::to_string)).unwrap();
        ok_json(&json!({ "issuer": format!("http://{host}"), "jwks_uri": jwks_uri }).to_string())
    });
    let id = app.site_config(&issuer, "client_credentials");
    app.sql(&format!("UPDATE oauth_client_configs SET issuer_url = '{}' WHERE id = {id}", issuer.url("")));
    let claims = json!({ "iss": issuer.url(""), "exp": i64::MAX / 2 });
    app.ctx.access_tokens.set(id, keys.sign(crate::jws::Algorithm::MlDsa65, "at+jwt", &claims).unwrap());

    let answer = app.run("verify_token", id);
    assert!(app.last_prompt().contains("Fetches metadata from"), "{}", app.last_prompt());
    assert_eq!(issuer.hits(), 0);
    let stopped = app.until(&app.approve(&answer), "waiting_for_approval");
    assert!(issuer.hits() > 0);
    assert_eq!(jwks.hits(), 0, "the keys' address is asked about first");
    assert!(app.last_prompt().contains("Fetches keys from") && app.last_prompt().contains(&jwks.url("")));
    let done = app.until(&app.approve(&stopped), "done");
    assert_eq!(done["result"]["succeeded"], true, "{done}");
    assert_eq!(app.run("verify_token", id)["status"], "done", "both addresses are remembered");

    let empty = Site::new(|_| ok_json(&json!({ "issuer": "x" }).to_string()));
    app.sql(&format!("UPDATE oauth_client_configs SET issuer_url = '{}' WHERE id = {id}", empty.url("")));
    let run = app.approve(&app.run("verify_token", id));
    let failed = app.until(&run, "failed");
    assert!(failed.to_string().contains(crate::jwks_verify::JWKS_UNAVAILABLE), "{failed}");
}


#[test]
fn a_token_is_introspected_at_an_own_server_without_asking() {
    let app = app(idle_browser());
    let server = app.ok("create_server", json!({ "name": "as", "port": free_port() }))["serverId"].clone();
    let client = app.ok("add_server_client", json!({ "serverId": server }))["serverClientId"].clone();
    app.ok("start_server", json!({ "serverId": server }));
    let fields = json!({ "name": "c", "useServerClientId": client, "grantType": "client_credentials", "scopes": "read" });
    let created = app.ok("create_client_config", fields);
    let id = created["configId"].as_i64().unwrap();
    assert!(created["clientConfig"]["introspectionUrl"].as_str().unwrap().ends_with("/introspect"), "{created}");
    assert!(app.error("introspect_token", json!({ "configId": id })).contains("no access token"));
    app.run("start_login", id);
    let token = app.ctx.access_tokens.get(id).unwrap();

    let answer = app.run("introspect_token", id);
    assert_eq!((answer["status"].as_str(), &answer["result"]["succeeded"]), (Some("done"), &json!(true)), "{answer}");
    let shown: Value = serde_json::from_str(answer["untrustedContent"]["body"]["text"].as_str().unwrap()).unwrap();
    assert_eq!((&shown["active"], &shown["scope"], &shown["token_type"]), (&json!(true), &json!("read"), &json!("Bearer")));
    assert_eq!(shown["sub"]["sameAs"], "the configuration's client ID");
    let inspected = app.ok("inspect_token", json!({ "configId": id }));
    assert_eq!(inspected["untrustedClaims"]["client_id"], shown["client_id"]);
    let output = [answer, inspected].map(|answer| answer.to_string()).concat() + &every_output(&app);
    assert!(!output.contains(&token));
    let finished = app.notices.0.lock().unwrap().iter().any(|notice| {
        matches!(notice, ControlMcpNotice::RunFinished { run_kind: RunKind::Introspect, outcome: ToolRunOutcome::Response { .. }, .. })
    });
    assert!(finished);
    app.ok("stop_server", json!({ "serverId": server }));
}

#[test]
fn introspection_elsewhere_asks_once_and_shows_no_identifying_claim() {
    let app = app(idle_browser());
    let site = Site::new(|_| {
        ok_json(r#"{"active":true,"client_id":"client","sub":"PLANTEDperson01","email":"PLANTEDperson01@mail.test","acme_role":"PLANTEDcustom01"}"#)
    });
    let id = app.site_config(&site, "client_credentials");
    assert!(app.error("introspect_token", json!({ "configId": id })).contains("no introspection URL"));
    app.sql(&format!("UPDATE oauth_client_configs SET introspection_url = '{}' WHERE id = {id}", site.url("/introspect")));

    let answer = app.run("introspect_token", id);
    assert_eq!(answer["status"], "waiting_for_approval", "{answer}");
    let reasons = answer["reasons"].to_string();
    assert!(reasons.contains("access token") && reasons.contains("client secret"), "{reasons}");
    assert!(app.last_prompt().contains("Introspection request goes to"), "{}", app.last_prompt());
    assert_eq!(site.hits(), 0, "nothing is sent before the approval");
    let done = app.until(&app.approve(&answer), "done");
    let sent = site.requests.lock().unwrap()[0].clone();
    assert!(sent.contains("token=PLANTEDaccesstoken") && sent.contains("client_secret=PLANTEDclientsecret"), "{sent}");
    let shown: Value = serde_json::from_str(done["untrustedContent"]["body"]["text"].as_str().unwrap()).unwrap();
    assert_eq!(shown["client_id"], "client");
    assert_ne!(shown["sub"]["placeholder"], shown["email"]["placeholder"], "different values get different labels");
    assert_eq!(shown["acme_role"]["type"], "string");

    let again = app.run("introspect_token", id);
    assert_eq!(again["status"], "done", "{again}");
    let output = [done, again].map(|answer| answer.to_string()).concat() + &every_output(&app);
    assert!(!output.contains("PLANTED"), "{output}");

    app.sql(&format!("UPDATE oauth_client_configs SET introspection_url = '{}' WHERE id = {id}", site.url("/other")));
    assert_eq!(app.run("introspect_token", id)["status"], "waiting_for_approval", "a new URL asks again");
}
