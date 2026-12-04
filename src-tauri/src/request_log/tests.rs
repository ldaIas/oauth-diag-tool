// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::actions::{self, AppContext};
use crate::auth_client::{self, ClientConfigInput, LoginSettings};
use crate::auth_server::{self, RunningServers};
use crate::client_registration::{RegistrationMode, TokenAuthMethod};
use crate::discovery::ResourceKind;
use crate::net::{Net, Redirects, REQUEST_TIMEOUT};
use crate::oauth_server::tests::harness::{self as test_support, start, TestServer};
use axum::routing::{get, post};
use axum::{Json, Router};
use store::{MAX_APP_ENTRIES, MAX_INBOUND_ENTRIES};
use view::{LogEntry, LogFlow};

fn context() -> AppContext {
    AppContext::new(crate::db::open_test_connection(), RunningServers::new(tokio::runtime::Runtime::new().unwrap()))
}

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    base
}

/// A server sharing the context's database and log, with one registered client.
async fn own_server(ctx: &AppContext, change: impl FnOnce(&mut crate::oauth_server::ServerState)) -> (TestServer, i64) {
    let (server, client) = ctx
        .with_db(|conn| {
            let server = auth_server::create(conn, "srv", "http://localhost:1", "http://localhost:1/token")?;
            let client = auth_server::add_client(conn, server)?;
            Ok((server, client))
        })
        .unwrap();
    let ts = start(|state| {
        state.db = ctx.db.clone();
        state.server_id = server;
        state.request_log = ctx.request_log.clone();
        change(state);
    })
    .await;
    (ts, client)
}

fn config_for(ctx: &AppContext, base: &str, client: i64, grant: &str) -> i64 {
    let (client_id, client_secret) = ctx
        .with_db(|conn| {
            conn.query_row("SELECT client_id, client_secret FROM auth_server_clients WHERE id = ?1", [client], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| e.to_string())
        })
        .unwrap();
    let config = ClientConfigInput {
        name: "mine".into(),
        issuer_url: String::new(),
        authorization_url: format!("{base}/authorize"),
        token_url: format!("{base}/token"),
        client_id,
        client_secret,
        scopes: "openid offline_access".into(),
        grant_type: grant.into(),
        extra_params: "{}".into(),
        disabled_params: "{}".into(),
        disabled_token_params: "{}".into(),
        scopes_supported: String::new(),
        disabled_refresh_params: "{}".into(),
        resource_url: format!("{base}/resource"),
        registration_mode: RegistrationMode::Preregistered,
        token_auth_method: TokenAuthMethod::None,
        serve_client_metadata: false,
        mcp_url: String::new(),
        token_for_mcp: false,
    };
    ctx.with_db(|conn| auth_client::create(conn, &config)).unwrap()
}

fn raw(log: &RequestLog) -> RequestLogView {
    log.view(None)
}

fn redacted(ctx: &AppContext) -> String {
    let known = || Some(ctx.with_db(|conn| ctx.known_secrets(conn)).unwrap());
    let view = ctx.request_log.view(known());
    let ids: Vec<i64> = view.entries.iter().map(|entry| entry.id).collect();
    let details: Vec<LogEntryDetails> = ids.chunks(100).flat_map(|ids| ctx.request_log.details(ids, known())).collect();
    assert_eq!(details.len(), ids.len());
    serde_json::to_string(&(view, details)).unwrap()
}

fn revealed(log: &RequestLog) -> String {
    let view = raw(log);
    let ids: Vec<i64> = view.entries.iter().map(|entry| entry.id).collect();
    serde_json::to_string(&(view, log.details(&ids, None))).unwrap()
}

/// A server's entry is added once its response has been sent, so after the client has it.
async fn settled(log: &RequestLog, done: impl Fn(&RequestLogView) -> bool) -> RequestLogView {
    for _ in 0..200 {
        let view = raw(log);
        if done(&view) {
            return view;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let view = raw(log);
    panic!("{}", serde_json::to_string_pretty(&view).unwrap());
}

fn flows(view: &RequestLogView, kind: FlowKind) -> Vec<&LogFlow> {
    view.flows.iter().filter(|flow| flow.kind == kind).collect()
}

fn in_flow(view: &RequestLogView, flow: i64) -> Vec<&LogEntry> {
    view.entries.iter().filter(|entry| entry.flow_id == flow).collect()
}

fn count(view: &RequestLogView, kind: EntryKind) -> usize {
    view.entries.iter().filter(|entry| entry.kind == kind).count()
}

fn flow_start(kind: FlowKind) -> FlowStart {
    FlowStart {
        kind,
        started_by: Starter::User,
        config_id: None,
        config_name: String::new(),
        grant_type: String::new(),
        client_id: String::new(),
        secrets: Vec::new(),
    }
}

async fn fetch(net: &Net, url: &str) -> Result<String, String> {
    let client = net.client(url, Redirects::None, REQUEST_TIMEOUT).await?;
    crate::net::read_text(client.send(|c| c.get(url)).await.map_err(|e| e.to_string())?).await
}

fn header_map(pairs: &[(&'static str, &str)]) -> HeaderMap {
    pairs.iter().map(|(name, value)| (axum::http::HeaderName::from_static(name), value.parse().unwrap())).collect()
}

/// Records an exchange of an operation without a network.
fn exchange(flow: &FlowHandle, url: &str, status: u16, headers: &[(&'static str, &str)], body: &[u8]) {
    let mut recording = Recorder::Flow(flow.clone()).begin("POST", url, &HeaderMap::new(), None);
    recording.response(status, &header_map(headers), url);
    recording.body(body);
}

fn response_text(log: &RequestLog, known: &[&str]) -> Vec<(String, bool)> {
    let ids: Vec<i64> = raw(log).entries.iter().map(|entry| entry.id).collect();
    let known = known.iter().map(|secret| secret.to_string()).collect();
    log.details(&ids, Some(known)).into_iter().map(|details| (details.response_body.text, details.response_body.truncated)).collect()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A browser that signs the user in at the app's own server.
fn approving(ctx: &mut AppContext) {
    ctx.login_settings = LoginSettings {
        callback_port: free_port(),
        open_browser: Arc::new(|start| {
            let start = start.to_string();
            tokio::spawn(async move {
                let page = reqwest::get(start.replace("localhost", "127.0.0.1")).await.unwrap().text().await.unwrap();
                let url = page.split("window.location.href = '").nth(1).unwrap().split('\'').next().unwrap().to_string();
                reqwest::get(&url).await.unwrap();
                let mut form: Vec<(String, String)> = reqwest::Url::parse(&url).unwrap().query_pairs().into_owned().collect();
                form.push(("action".into(), "approve".into()));
                let post_url = url.split('?').next().unwrap().to_string();
                let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
                let answer = http.post(post_url).form(&form).send().await.unwrap();
                let back = answer.headers()["location"].to_str().unwrap().replace("localhost", "127.0.0.1");
                reqwest::get(back).await.unwrap();
            });
            Ok(None)
        }),
        timeout: Duration::from_secs(20),
    };
}

/// Runs async code that drops contexts, which own a runtime, outside of it.
fn run<F: std::future::Future<Output = ()>>(test: impl FnOnce(Arc<AppContext>) -> F, change: impl FnOnce(&mut AppContext)) {
    let mut ctx = context();
    change(&mut ctx);
    let ctx = Arc::new(ctx);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(test(ctx.clone()));
    drop(runtime);
}

#[test]
fn a_login_at_the_apps_own_server_is_one_flow_with_both_sides() {
    run(
        |ctx| async move {
            let (ts, client) = own_server(&ctx, |_| {}).await;
            let id = config_for(&ctx, &ts.base, client, "authorization_code");
            let response = actions::authorize(&ctx, id).await.unwrap();
            assert_eq!(response.status_code, 200);
            let view = settled(&ctx.request_log, |view| count(view, EntryKind::ServerRequest) == 3).await;

            assert_eq!(view.flows.len(), 1, "{view:?}");
            let flow = &view.flows[0];
            assert_eq!((flow.kind, flow.config_name.as_str(), flow.started_by), (FlowKind::Authorize, "mine", Some(Starter::User)));
            let kinds: Vec<EntryKind> = view.entries.iter().map(|entry| entry.kind).collect();
            assert_eq!(
                kinds,
                [EntryKind::Browser, EntryKind::ServerRequest, EntryKind::ServerRequest, EntryKind::Callback, EntryKind::ClientRequest, EntryKind::ServerRequest]
            );
            assert_eq!(view.entries[0].ending, Some(BrowserEnding::Callback));
            let (sent, received) = (&view.entries[4], &view.entries[5]);
            assert_eq!((sent.pair_id, received.pair_id), (Some(received.id), Some(sent.id)));
            assert!(view.entries.iter().all(|entry| !entry.pending && entry.error.is_none()));

            // Each of these is there for the window and nowhere else.
            let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
            let code = view.entries[3].url.split("code=").nth(1).unwrap().split('&').next().unwrap().to_string();
            let hidden = redacted(&ctx);
            for secret in [body["access_token"].as_str().unwrap(), body["refresh_token"].as_str().unwrap(), &code] {
                assert!(revealed(&ctx.request_log).contains(secret));
                assert!(!hidden.contains(secret), "{secret} in {hidden}");
            }
            assert!(hidden.contains("code_verifier=[REDACTED]") && hidden.contains("code_challenge_method=S256"), "{hidden}");

            // The resource call is a flow of its own although it uses the first flow's token.
            actions::call_resource(&ctx, id, body["access_token"].as_str().unwrap()).await.unwrap();
            let view = settled(&ctx.request_log, |view| count(view, EntryKind::ServerRequest) == 4).await;
            let call = flows(&view, FlowKind::Resource)[0];
            assert_eq!(in_flow(&view, call.id).len(), 2);
            actions::refresh(&ctx, id).await.unwrap();
            let view = settled(&ctx.request_log, |view| count(view, EntryKind::ServerRequest) == 5).await;
            assert_eq!(in_flow(&view, flows(&view, FlowKind::Refresh)[0].id).len(), 2);
            assert!(flows(&view, FlowKind::Inbound).is_empty());
        },
        approving,
    );
}

#[test]
fn discovery_and_registration_join_their_own_flows() {
    run(
        |ctx| async move {
            let (ts, _) = own_server(&ctx, |_| {}).await;
            actions::discover(&ctx, &format!("{}/resource", ts.base), ResourceKind::Resource, "").await.ok().unwrap();
            actions::register_client(&ctx, &format!("{}/register", ts.base), "Reg", "", TokenAuthMethod::ClientSecretBasic).await.unwrap();
            let view = settled(&ctx.request_log, |view| count(view, EntryKind::ServerRequest) == 4).await;
            assert_eq!(view.flows.len(), 2, "{view:?}");
            assert_eq!(in_flow(&view, flows(&view, FlowKind::Discovery)[0].id).len(), 6);
            assert_eq!(in_flow(&view, flows(&view, FlowKind::Registration)[0].id).len(), 2);
            assert!(view.entries.iter().all(|entry| entry.pair_id.is_some()));
        },
        |_| {},
    );
}

#[test]
fn concurrent_flows_are_not_mixed() {
    run(
        |ctx| async move {
            let (ts, first) = own_server(&ctx, |_| {}).await;
            let second = ctx.with_db(|conn| auth_server::add_client(conn, ts.state.server_id)).unwrap();
            let ids = [config_for(&ctx, &ts.base, first, "client_credentials"), config_for(&ctx, &ts.base, second, "client_credentials")];
            let (a, b) = tokio::join!(actions::authorize(&ctx, ids[0]), actions::authorize(&ctx, ids[1]));
            assert_eq!((a.unwrap().status_code, b.unwrap().status_code), (200, 200));
            let view = settled(&ctx.request_log, |view| count(view, EntryKind::ServerRequest) == 2).await;
            assert_eq!(view.flows.len(), 2);
            for flow in &view.flows {
                let entries = in_flow(&view, flow.id);
                assert_eq!(entries.len(), 2, "{view:?}");
                let ids: Vec<i64> = entries.iter().map(|entry| entry.id).collect();
                for details in ctx.request_log.details(&ids, None) {
                    assert!(details.request_body.text.contains(&flow.client_id));
                }
            }
        },
        |_| {},
    );
}

#[test]
fn callers_outside_the_app_are_grouped_by_what_identifies_them() {
    run(
        |ctx| async move {
            let (ts, client) = own_server(&ctx, |_| {}).await;
            let redirect = "http://localhost:9999/cb";
            let client_id: String = ctx
                .with_db(|conn| conn.query_row("SELECT client_id FROM auth_server_clients WHERE id = ?1", [client], |row| row.get(0)).map_err(|e| e.to_string()))
                .unwrap();
            // Two logins of one client, with different states, interleaved.
            let login = |state: &'static str| {
                let (ts, client_id) = (&ts, client_id.clone());
                async move {
                    let form = [("client_id", client_id.as_str()), ("redirect_uri", redirect), ("state", state), ("action", "approve")];
                    let answer = ts.http.post(format!("{}/authorize", ts.base)).form(&form).send().await.unwrap();
                    let location = answer.headers()["location"].to_str().unwrap().to_string();
                    location.split("code=").nth(1).unwrap().split('&').next().unwrap().to_string()
                }
            };
            let one = login("state-one").await;
            let two = login("state-two").await;
            for code in [&one, &two] {
                ts.token(&[("grant_type", "authorization_code"), ("code", code), ("client_id", &client_id)]).await;
            }
            let view = settled(&ctx.request_log, |view| view.entries.len() == 4).await;
            assert_eq!(view.flows.len(), 2, "{view:?}");
            for flow in &view.flows {
                assert_eq!((flow.kind, flow.client_id.as_str(), in_flow(&view, flow.id).len()), (FlowKind::Inbound, client_id.as_str(), 2));
            }
        },
        |_| {},
    );
}

#[test]
fn a_caller_that_says_nothing_about_itself_joins_the_only_one_it_can_be() {
    run(
        |ctx| async move {
            let (ts, _) = own_server(&ctx, |_| {}).await;
            let get = |path: &'static str, agent: &'static str| {
                let request = ts.http.get(format!("{}{path}", ts.base)).header("user-agent", agent);
                async move { request.send().await.unwrap().bytes().await.unwrap() }
            };
            get("/.well-known/oauth-authorization-server", "tool/1").await;
            get("/nowhere", "tool/1").await;
            get("/.well-known/oauth-authorization-server", "other/2").await;
            let view = settled(&ctx.request_log, |view| view.entries.len() == 3).await;
            assert_eq!(view.flows.len(), 2, "{view:?}");
            let missing = view.entries.iter().find(|entry| entry.url.ends_with("/nowhere")).unwrap();
            assert_eq!((missing.status, in_flow(&view, missing.flow_id).len()), (Some(404), 2));
        },
        |_| {},
    );
}

#[test]
fn document_fetches_and_cache_hits_belong_to_the_request_that_needed_them() {
    run(
        |ctx| async move {
            let (ts, _) = own_server(&ctx, |_| {}).await;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://127.0.0.1:{}/doc", listener.local_addr().unwrap().port());
            let doc = test_support::doc_for(&url);
            tokio::spawn(async move { axum::serve(listener, Router::new().route("/doc", get(move || async move { Json(doc) }))).await });
            for _ in 0..2 {
                ts.authorize(&url, test_support::REDIRECT, &test_support::challenge()).await;
            }
            let view = settled(&ctx.request_log, |view| view.entries.len() == 4).await;
            let kinds: Vec<EntryKind> = view.entries.iter().map(|entry| entry.kind).collect();
            assert_eq!(kinds, [EntryKind::ServerRequest, EntryKind::DocumentFetch, EntryKind::ServerRequest, EntryKind::DocumentCacheHit]);
            assert_eq!(view.flows.len(), 1);
            assert_eq!(view.entries[1].status, Some(200));
        },
        |_| {},
    );
}

#[test]
fn failures_are_entries() {
    run(
        |ctx| async move {
            // Refused.
            let refused = format!("http://127.0.0.1:{}", free_port());
            let (_, client) = own_server(&ctx, |_| {}).await;
            let id = config_for(&ctx, &refused, client, "client_credentials");
            let error = actions::authorize(&ctx, id).await.unwrap_err();
            let view = raw(&ctx.request_log);
            assert_eq!((view.entries[0].kind, view.entries[0].error.as_deref()), (EntryKind::Failure, Some(error.as_str())));

            // Connecting without the early check, a timeout, and a caller that stops waiting.
            ctx.request_log.clear();
            let silent = serve(Router::new().route("/", get(std::future::pending::<&'static str>))).await;
            let net = |timeout| Net::new(Duration::from_millis(timeout), None).in_flow(ctx.request_log.begin(flow_start(FlowKind::Discovery)));
            fetch(&net(5000), &refused).await.unwrap_err();
            fetch(&net(100), &silent).await.unwrap_err();
            let _ = tokio::time::timeout(Duration::from_millis(100), fetch(&net(5000), &silent)).await;
            let errors: Vec<String> = raw(&ctx.request_log).entries.iter().map(|entry| entry.error.clone().unwrap()).collect();
            assert!(errors[0].contains("refused") && errors[1].contains("timed out"), "{errors:?}");
            assert_eq!(errors[2], "The request was stopped before an answer arrived");

            // Refused for an AI tool.
            ctx.request_log.clear();
            let ports = crate::net::OwnPorts { is_server: Arc::new(|_| false), closed: Vec::new() };
            let guard = crate::net::Guard::new(Vec::new(), ports, Default::default());
            let net = Net::new(REQUEST_TIMEOUT, Some(Arc::new(guard))).in_flow(ctx.request_log.begin(flow_start(FlowKind::Discovery)));
            fetch(&net, &silent).await.unwrap_err();
            assert!(raw(&ctx.request_log).entries[0].error.as_ref().unwrap().contains("approval"));
        },
        |_| {},
    );
}

#[test]
fn the_wait_for_the_browser_says_how_it_ended() {
    let visit = |path: &'static str| -> auth_client::BrowserOpener {
        Arc::new(move |start| {
            let url = start.replace("localhost", "127.0.0.1").replace("/start", path);
            if !path.is_empty() {
                tokio::spawn(reqwest::get(url));
            }
            Ok(None)
        })
    };
    let cases: Vec<(auth_client::BrowserOpener, BrowserEnding, usize)> = vec![
        (visit("/callback?code=abcdefgh&state=wrong"), BrowserEnding::StateMismatch, 1),
        (visit("/callback?error=access_denied"), BrowserEnding::Callback, 1),
        (visit(""), BrowserEnding::TimedOut, 0),
        (Arc::new(|_| Err("no browser".to_string())), BrowserEnding::Failed, 0),
    ];
    for (open_browser, ending, callbacks) in cases {
        run(
            |ctx| async move {
                let (ts, client) = own_server(&ctx, |_| {}).await;
                let id = config_for(&ctx, &ts.base, client, "authorization_code");
                actions::authorize(&ctx, id).await.unwrap_err();
                let view = raw(&ctx.request_log);
                assert_eq!(view.entries[0].ending, Some(ending));
                assert!(view.entries[0].error.is_some() && view.entries[0].duration_ms.is_some());
                assert_eq!((count(&view, EntryKind::Callback), count(&view, EntryKind::Failure)), (callbacks, 0), "{view:?}");
                assert!(view.entries.iter().filter(|entry| entry.kind == EntryKind::Callback).all(|entry| entry.error.is_some()));
            },
            |ctx| ctx.login_settings = LoginSettings { callback_port: free_port(), open_browser, timeout: Duration::from_millis(400) },
        );
    }
}

#[test]
fn cancelling_shows_on_the_wait() {
    run(
        |ctx| async move {
            let (ts, client) = own_server(&ctx, |_| {}).await;
            let id = config_for(&ctx, &ts.base, client, "authorization_code");
            let cancel = async {
                settled(&ctx.request_log, |view| count(view, EntryKind::Browser) == 1).await;
                assert!(raw(&ctx.request_log).entries[0].pending);
                ctx.pending.cancel(id);
            };
            let (result, ()) = tokio::join!(actions::authorize(&ctx, id), cancel);
            result.unwrap_err();
            let view = raw(&ctx.request_log);
            assert_eq!((view.entries.len(), view.entries[0].ending, view.entries[0].pending), (1, Some(BrowserEnding::Cancelled), false));
        },
        |ctx| {
            ctx.login_settings = LoginSettings { callback_port: free_port(), open_browser: Arc::new(|_| Ok(None)), timeout: Duration::from_secs(20) };
        },
    );
}

#[tokio::test]
async fn recording_changes_no_response() {
    let big = "x".repeat(MAX_BODY_BYTES * 2);
    let echo = |body: String| async move { body };
    let router = || {
        let big = big.clone();
        Router::new()
            .route("/echo", post(echo))
            .route("/json", post(|Json(value): Json<serde_json::Value>| async move { Json(value) }))
            .route("/empty", get(|| async { axum::http::StatusCode::NO_CONTENT }))
            .route("/big", get(move || async move { big }))
    };
    let log = RequestLog::default();
    let plain = serve(router()).await;
    let recorded = serve(record_server(router(), log.clone(), ServerIdentity { id: 1, port: 1, issuer_url: String::new() })).await;
    let http = reqwest::Client::new();
    let over_the_extractor_limit = "y".repeat(3 * 1024 * 1024);
    for (method, path, body) in [
        ("POST", "/echo", "hello"),
        ("POST", "/echo", big.as_str()),
        ("POST", "/echo", over_the_extractor_limit.as_str()),
        ("POST", "/json", "{broken"),
        ("GET", "/empty", ""),
        ("GET", "/big", ""),
        ("HEAD", "/big", ""),
        ("GET", "/echo", ""),
        ("GET", "/missing", ""),
    ] {
        let mut answers = Vec::new();
        for base in [&plain, &recorded] {
            let sent = http
                .request(method.parse().unwrap(), format!("{base}{path}"))
                .header("content-type", "application/json")
                .body(body.to_string())
                .send()
                .await;
            let answer = match sent {
                Ok(response) => {
                    let mut headers = response.headers().clone();
                    headers.remove("date");
                    Some((response.status(), headers, response.text().await.unwrap()))
                }
                // A refused upload may reset the connection before the answer is read.
                Err(_) => None,
            };
            answers.push(answer);
        }
        if let [Some(plain), Some(recorded)] = answers.as_slice() {
            assert_eq!(plain, recorded, "{method} {path}");
        } else {
            assert_eq!(body.len(), over_the_extractor_limit.len(), "{method} {path}");
        }
    }
    let view = settled(&log, |view| view.entries.len() == 9).await;
    let details = log.details(&view.entries.iter().map(|entry| entry.id).collect::<Vec<_>>(), None);
    assert!(details.iter().all(|entry| entry.request_body.text.len() <= MAX_BODY_BYTES && entry.response_body.text.len() <= MAX_BODY_BYTES));
    assert_eq!(details.iter().filter(|entry| entry.response_body.truncated).count(), 2);
}

#[test]
fn an_operation_cannot_push_the_log_past_its_bounds() {
    let log = RequestLog::default();
    let flow = log.begin(flow_start(FlowKind::Discovery));
    for _ in 0..MAX_APP_ENTRIES + 50 {
        exchange(&flow, "http://a.test/", 200, &[], b"small");
    }
    assert_eq!(raw(&log).entries.len(), MAX_APP_ENTRIES);
    let body = vec![b'a'; MAX_BODY_BYTES + 1];
    for _ in 0..MAX_APP_ENTRIES {
        exchange(&flow, "http://a.test/", 200, &[], &body);
    }
    assert!(raw(&log).entries.len() * MAX_BODY_BYTES <= store::MAX_APP_BYTES);

    let long = format!("http://a.test/p?secret={}", "s".repeat(MAX_URL_BYTES));
    exchange(&flow, &long, 200, &[("x-long", &"h".repeat(MAX_HEADER_BYTES + 1))], b"");
    let newest = raw(&log).entries.pop().unwrap();
    assert!(newest.url.starts_with("http://a.test/p[query of") && !newest.url.contains("sss"));
    assert!(log.details(&[newest.id], None)[0].response_headers[0].value.contains("was not kept"));
}

#[test]
fn strangers_cannot_push_out_the_apps_entries_or_each_other() {
    let log = RequestLog::default();
    let flow = log.begin(flow_start(FlowKind::Discovery));
    exchange(&flow, "http://mine.test/", 200, &[], b"mine");
    drop(flow);
    let put = |client: &str| {
        let mut entry = Entry::new(log.lock().next_id(), EntryKind::ServerRequest, "GET", &format!("http://localhost/authorize?client_id={client}"));
        entry.status = Some(400);
        log.lock().put_inbound(entry, 1, &Default::default(), Vec::new());
    };
    put("quiet");
    for _ in 0..MAX_INBOUND_ENTRIES * 2 {
        put("noisy");
    }
    let view = raw(&log);
    assert_eq!(view.entries.len(), MAX_INBOUND_ENTRIES + 1);
    assert_eq!(flows(&view, FlowKind::Discovery).len(), 1);
    assert!(view.flows.iter().any(|flow| flow.client_id == "quiet"));

    // Ever new clients leave nothing behind.
    for client in 0..MAX_INBOUND_ENTRIES * 3 {
        put(&format!("client-{client}"));
    }
    let state = log.lock();
    assert!(state.flows().count() <= MAX_INBOUND_ENTRIES + 1);
}

#[tokio::test]
async fn a_flood_is_not_recorded_whole_and_is_still_answered() {
    let log = RequestLog::default();
    let base = serve(record_server(Router::new(), log.clone(), ServerIdentity { id: 1, port: 1, issuer_url: String::new() })).await;
    let http = reqwest::Client::new();
    for _ in 0..200 {
        assert_eq!(http.get(format!("{base}/x")).send().await.unwrap().status(), 404);
    }
    let view = settled(&log, |view| view.entries.len() as i64 + view.skipped == 200).await;
    assert!(view.skipped > 0);
    log.clear();
    assert_eq!(raw(&log).skipped, 0);
}

#[test]
fn secrets_learned_later_are_hidden_in_earlier_entries() {
    let log = RequestLog::default();
    let flow = log.begin(flow_start(FlowKind::Discovery));
    exchange(&flow, "http://a.test/opaque-value-12345/x", 200, &[], b"plain text with opaque-value-12345 in it");
    let before = serde_json::to_string(&log.view(Some(Vec::new()))).unwrap() + &response_text(&log, &[])[0].0;
    assert!(before.contains("opaque-value-12345"));
    exchange(&flow, "http://a.test/token", 200, &[("content-type", "application/json")], br#"{"access_token":"opaque-value-12345"}"#);
    let after = serde_json::to_string(&log.view(Some(Vec::new()))).unwrap() + &response_text(&log, &[])[0].0;
    assert!(!after.contains("opaque-value-12345"), "{after}");
}

#[test]
fn a_secret_at_the_cut_leaks_no_part_of_itself() {
    let secret = "Zq7Wv9Xk3Lm5Np8R";
    let forms: [fn(&str) -> String; 6] = [
        |s| format!("{{\"pad\":\"{{pad}}\",\"nested\":{{\"userData\":{{\"deep\":{{\"x\":1}},\"other\":\"{s}\"}}}}}}"),
        |s| format!("{{\"pad\":\"{{pad}}\",\"access_token\":\"{s}\"}}"),
        |s| format!("pad={{pad}}&client_secret={s}&x=1"),
        |s| format!("<p>{{pad}}</p><input type=\"hidden\" name=\"code\" value=\"{s}\">"),
        |s| format!("{{pad}} unlabelled {s} text"),
        |s| format!("{{pad}} userData {s}{s}{s}"),
    ];
    for form in forms {
        let empty = form(secret).replace("{pad}", "");
        let at = empty.find(secret).unwrap();
        for cut in 1..secret.len() {
            let pad = MAX_BODY_BYTES - at - cut;
            let body = form(secret).replace("{pad}", &"p".repeat(pad)) + &"tail ".repeat(10);
            let log = RequestLog::default();
            let flow = log.begin(flow_start(FlowKind::Discovery));
            exchange(&flow, "http://a.test/", 200, &[], body.as_bytes());
            let (shown, truncated) = response_text(&log, &[secret]).remove(0);
            assert!(truncated);
            for part in 4..=secret.len() {
                assert!(!shown.contains(&secret[..part]), "cut {cut}: {}", &shown[shown.len().saturating_sub(80)..]);
            }
        }
    }
}

#[test]
fn unfinished_json_keeps_its_complete_members() {
    let log = RequestLog::default();
    let flow = log.begin(flow_start(FlowKind::Discovery));
    let body = format!("{{\"scope\":\"kept\",\"password\":\"hidden-one\",\"list\":[1,2,{{\"pad\":\"{}", "p".repeat(MAX_BODY_BYTES));
    exchange(&flow, "http://a.test/", 200, &[], body.as_bytes());
    let (shown, _) = response_text(&log, &[]).remove(0);
    assert!(shown.contains("kept") && shown.contains("[REDACTED]") && !shown.contains("hidden-one"), "{shown}");
}

#[test]
fn a_strangers_values_are_hidden_in_its_own_flow_only() {
    let log = RequestLog::default();
    let put = |client: &str, extra: &str| {
        let url = format!("http://localhost/authorize?client_id={client}{extra}");
        let entry = Entry::new(log.lock().next_id(), EntryKind::ServerRequest, "GET", &url);
        log.lock().put_inbound(entry, 1, &Default::default(), Vec::new());
    };
    put("a", "&client_secret=authorize-me");
    put("a", "&note=authorize-me");
    put("b", "&note=authorize-me");
    let urls: Vec<String> = log.view(Some(Vec::new())).entries.into_iter().map(|entry| entry.url).collect();
    assert!(!urls[0].contains("authorize-me") && !urls[1].contains("authorize-me"), "{urls:?}");
    assert!(urls[2].contains("authorize-me"));
}

#[test]
fn no_planted_secret_leaves_in_the_default_read_or_the_event() {
    run(
        |ctx| async move {
            let (ts, client) = own_server(&ctx, |state| {
                state.user_based = true;
                state.mcp_enabled = true;
            })
            .await;
            let id = config_for(&ctx, &ts.base, client, "client_credentials");
            ctx.with_db(|conn| {
                auth_server::add_user(conn, ts.state.server_id, "ann", "PLANTEDpassword1", Some("PLANTEDuserdata1"))?;
                conn.execute("UPDATE auth_server_clients SET client_secret = 'PLANTEDserversecret1' WHERE id = ?1", [client]).map_err(|e| e.to_string())?;
                conn.execute(
                    "UPDATE oauth_client_configs SET client_secret = 'PLANTEDclientsecret1', refresh_token = 'PLANTEDrefresh1',
                     extra_params = '{\"custom\":\"PLANTEDextra1\"}' WHERE id = ?1",
                    [id],
                )
                .map_err(|e| e.to_string())?;
                Ok(())
            })
            .unwrap();
            let events = Arc::new(Mutex::new(Vec::new()));
            let seen = events.clone();
            ctx.request_log.set_listener(move |event| seen.lock().unwrap().push(serde_json::to_string(&event).unwrap()));

            actions::authorize(&ctx, id).await.unwrap();
            actions::refresh(&ctx, id).await.unwrap();
            actions::call_resource(&ctx, id, "PLANTEDaccess1").await.unwrap();
            let base = &ts.base;
            // A stranger's login, wrong and right, and every other place a secret can be in.
            for password in ["PLANTEDwrong1", "PLANTEDpassword1"] {
                let form = [("client_id", "x"), ("redirect_uri", "http://h.test/cb"), ("action", "login"), ("username", "ann"), ("password", password), ("user_data", "PLANTEDform1")];
                ts.http.post(format!("{base}/authorize")).form(&form).send().await.unwrap();
            }
            ts.http
                .get(format!("{base}/resource?access_token=PLANTEDquery1&x=https%3A%2F%2Fu%3APLANTEDuserinfo1%40h.test"))
                .header("cookie", "sid=PLANTEDcookie1")
                .header("authorization", "Basic aWQ6UExBTlRFRGJhc2ljMQ==")
                .header("x-api-key", "PLANTEDapikey1")
                .send()
                .await
                .unwrap();
            let flow = ctx.request_log.begin(flow_start(FlowKind::Discovery));
            exchange(
                &flow,
                "https://user:PLANTEDurl1@h.test/cb?code=PLANTEDcode1&state=kept",
                302,
                &[("set-cookie", "a=PLANTEDset1"), ("location", "https://h.test/cb?code=PLANTEDlocation1&state=kept")],
                br#"{"id_token":"PLANTEDid1","registration_access_token":"PLANTEDreg1","nested":{"code_verifier":"PLANTEDverifier1"},"note":"PLANTEDcode1 PLANTEDextra1 PLANTEDuserdata1"}"#,
            );
            exchange(&flow, "https://h.test/mcp", 200, &[("content-type", "text/event-stream")], b"event: message\ndata: {\"userData\":{\"a\":{\"b\":1},\"c\":\"PLANTEDevent1\"}}\n\n");
            exchange(&flow, "https://h.test/page", 200, &[], b"<form><input type=\"password\" name=\"pw\" value=\"PLANTEDhtml1\"></form>");
            let failing = ctx.request_log.begin(flow_start(FlowKind::Discovery));
            failing.failed("could not reach https://u:PLANTEDerr1@h.test/?token=PLANTEDerr2");

            settled(&ctx.request_log, |view| count(view, EntryKind::ServerRequest) == 6).await;
            let real = revealed(&ctx.request_log);
            for planted in ["clientsecret1", "refresh1", "extra1", "access1", "wrong1", "cookie1", "code1", "err1", "event1", "html1"] {
                assert!(real.contains(&format!("PLANTED{planted}")), "{planted} was not captured");
            }
            let hidden = redacted(&ctx);
            if let Some(at) = hidden.find("PLANTED").or_else(|| hidden.find("UExBTlRFRGJhc2lj")) {
                panic!("leaked: {}", &hidden[at.saturating_sub(300)..(at + 60).min(hidden.len())]);
            }
            assert!(hidden.contains("state=kept"));

            tokio::time::sleep(NOTICE_DELAY * 2).await;
            let events = events.lock().unwrap();
            assert!(!events.is_empty() && events.len() < 4, "{events:?}");
            assert!(events.iter().all(|event| event.starts_with("{\"newestId\":") && !event.contains("PLANTED")));
        },
        |_| {},
    );
}

#[test]
fn clearing_keeps_running_operations_in_their_flow() {
    let log = RequestLog::default();
    let flow = log.begin(flow_start(FlowKind::Authorize));
    let wait = flow.browser_opened("http://a.test/authorize?client_id=c&state=s");
    exchange(&flow, "http://a.test/", 200, &[], b"one");
    log.clear();
    assert!(raw(&log).entries.is_empty() && raw(&log).flows.is_empty());
    wait.end(BrowserEnding::Callback, None);
    drop(flow);
    let view = raw(&log);
    assert_eq!((view.entries.len(), view.flows.len()), (1, 1));
    log.clear();
    assert!(raw(&log).flows.is_empty());
}
