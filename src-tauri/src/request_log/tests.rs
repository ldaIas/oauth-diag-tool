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
        scopes: "read offline_access".into(),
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
        signing_alg: String::new(),
        signing_algs_supported: String::new(),
        introspection_url: format!("{base}/introspect"),
        assertion_audience: crate::client_registration::AssertionAudience::Endpoint,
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
    let mut recording = Recorder::Flow(flow.clone()).begin(None, "POST", url, &HeaderMap::new(), None);
    recording.response(status, &header_map(headers), url);
    recording.body(body);
    recording.body_ended();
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
                let url = page.split("<a id=\"continue\" href=\"").nth(1).unwrap().split('"').next().unwrap().replace("&amp;", "&");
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

            // Introspection sends the token and the client secret in the body.
            let access_token = body["access_token"].as_str().unwrap();
            let answer = actions::introspect_token(&ctx, id, access_token).await.unwrap();
            assert!(answer.body.contains(r#""active":true"#), "{}", answer.body);
            let view = settled(&ctx.request_log, |view| count(view, EntryKind::ServerRequest) == 6).await;
            assert_eq!(in_flow(&view, flows(&view, FlowKind::Introspect)[0].id).len(), 2);
            let secret = ctx.with_db(|conn| auth_client::lookup_config(conn, id)).unwrap().client_secret;
            let hidden = redacted(&ctx);
            for value in [access_token, secret.as_str()] {
                assert!(revealed(&ctx.request_log).contains(value));
                assert!(!hidden.contains(value), "{value} in {hidden}");
            }
            assert!(hidden.contains("token_type_hint=access_token"), "{hidden}");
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
            actions::register_client(&ctx, &format!("{}/register", ts.base), "Reg", "", TokenAuthMethod::ClientSecretBasic, "", "").await.unwrap();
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
fn a_refused_document_fetch_is_an_entry_with_its_reason() {
    run(
        |ctx| async move {
            let (ts, _) = own_server(&ctx, |state| state.cimd_fetch = crate::cimd::FetchPolicy::new("https://tunnel.example", &[])).await;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://127.0.0.1:{}/doc", listener.local_addr().unwrap().port());
            let doc = test_support::doc_for(&url);
            tokio::spawn(async move { axum::serve(listener, Router::new().route("/doc", get(move || async move { Json(doc) }))).await });
            ts.authorize(&url, test_support::REDIRECT, &test_support::challenge()).await;
            let view = settled(&ctx.request_log, |view| view.entries.len() == 2).await;
            let kinds: Vec<EntryKind> = view.entries.iter().map(|entry| entry.kind).collect();
            assert_eq!(kinds, [EntryKind::ServerRequest, EntryKind::DocumentFetch]);
            let refused = &view.entries[1];
            assert_eq!(refused.status, None);
            assert!(refused.error.as_deref().is_some_and(|error| error.contains("public URL set")), "{refused:?}");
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
    assert!(newest.url.starts_with("http://a.test/p?secret=[value of") && !newest.url.contains("sss"));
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

fn server_identity(port: u16, issuer_url: &str) -> ServerIdentity {
    ServerIdentity { id: 1, port, issuer_url: issuer_url.to_string() }
}

type Headers<'a> = &'a [(&'static str, &'a str)];

/// A finished request of an outside caller.
struct Outside<'a> {
    method: &'a str,
    url: &'a str,
    headers: Headers<'a>,
    body: &'a [u8],
    status: u16,
    response_headers: Headers<'a>,
    response_body: &'a [u8],
}

impl Default for Outside<'_> {
    fn default() -> Self {
        Self { method: "GET", url: "http://localhost/", headers: &[], body: b"", status: 200, response_headers: &[], response_body: b"" }
    }
}

impl Outside<'_> {
    fn put(&self, log: &RequestLog) -> i64 {
        self.put_with(log, &Default::default())
    }

    fn put_with(&self, log: &RequestLog, candidates: &store::Candidates) -> i64 {
        let mut state = log.lock();
        let mut entry = Entry::new(state.next_id(), EntryKind::ServerRequest, self.method, self.url);
        entry.request_headers = store::kept_headers(&header_map(self.headers));
        entry.request_body = Body::whole(self.body);
        entry.status = Some(self.status);
        entry.response_headers = store::kept_headers(&header_map(self.response_headers));
        entry.response_body = Body::whole(self.response_body);
        let id = entry.id;
        state.put_inbound(entry, 1, candidates, Vec::new());
        id
    }
}

const JSON: Headers<'static> = &[("content-type", "application/json")];
const FORM: Headers<'static> = &[("content-type", "application/x-www-form-urlencoded")];

fn hidden_text(log: &RequestLog) -> String {
    let view = log.view(Some(Vec::new()));
    let ids: Vec<i64> = view.entries.iter().map(|entry| entry.id).collect();
    serde_json::to_string(&(view, log.details(&ids, Some(Vec::new())))).unwrap()
}

#[test]
fn many_short_secrets_do_not_slow_reads_down() {
    let log = RequestLog::default();
    let mut next = 0;
    for _ in 0..100 {
        let members: Vec<String> = (0..64)
            .map(|_| {
                next += 1;
                format!("{{\"token\":\"a{next:06}\"}}")
            })
            .collect();
        let body = format!("[{}]", members.join(","));
        Outside { method: "POST", url: "http://localhost/register", headers: JSON, body: body.as_bytes(), status: 400, ..Default::default() }.put(&log);
    }
    let started = Instant::now();
    log.view(Some(Vec::new()));
    assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
    let most = log.lock().flow_secrets().values().map(Vec::len).max().unwrap();
    assert!(most <= 64, "{most}");
}

#[test]
fn a_known_login_does_not_lift_the_limits() {
    let log = RequestLog::default();
    let server = server_identity(1, "");
    let target = "/authorize?client_id=c&state=s";
    let admit = |target: &str| log.lock().admit(&server, "GET", target, &HeaderMap::new()).is_some();
    let admitted = |target: &str| (0..300).filter(|_| admit(target)).count();

    // A stranger's login earns nothing: it shares the limit of open requests with the others.
    Outside { url: &format!("http://localhost{target}"), ..Default::default() }.put(&log);
    assert_eq!(admitted(target), 32);
    assert!(!admit("/x"));

    // The app's own gets through a flood, but not without limit, and only at /authorize.
    let flow = log.begin(flow_start(FlowKind::Authorize));
    let wait = flow.browser_opened("http://localhost:1/authorize?client_id=mine&state=s");
    assert!(!admit("/token?client_id=mine&state=s"));
    assert_eq!(admitted("/authorize?client_id=mine&state=s"), 16);
    wait.end(BrowserEnding::Callback, None);
    drop(flow);
    assert!(!admit("/authorize?client_id=mine&state=s"));
}

#[test]
fn what_identifies_callers_takes_bounded_memory() {
    let log = RequestLog::default();
    for n in 0..600 {
        let long = format!("{n}-{}", "x".repeat(20_000));
        let body = format!("client_id={long}&state={long}&code={long}&refresh_token={long}");
        Outside { method: "POST", url: "http://localhost/token", headers: FORM, body: body.as_bytes(), ..Default::default() }.put(&log);
        let url = format!("http://localhost/authorize?client_id=c{n}&state={n}");
        Outside { url: &url, ..Default::default() }.put(&log);
    }
    let view = raw(&log);
    assert!(view.flows.iter().all(|flow| flow.client_id.len() <= 1024));
    assert!(flows(&view, FlowKind::Inbound).len() <= store::MAX_INBOUND_FLOWS);
    let state = log.lock();
    assert!(state.key_count() <= view.entries.len() * 8, "{}", state.key_count());
    assert!(state.inbound_bytes() <= store::MAX_INBOUND_BYTES);
}

#[test]
fn keys_go_with_the_entries_that_brought_them() {
    let log = RequestLog::default();
    let flow = log.begin(flow_start(FlowKind::Discovery));
    for n in 0..MAX_APP_ENTRIES * 2 {
        let body = format!("{{\"access_token\":\"token-number-{n}\"}}");
        exchange(&flow, "http://a.test/token", 200, JSON, body.as_bytes());
    }
    assert!(log.lock().key_count() <= MAX_APP_ENTRIES);
}

#[test]
fn cookie_attributes_are_not_secrets() {
    let log = RequestLog::default();
    let flow = log.begin(flow_start(FlowKind::Discovery));
    exchange(&flow, "http://a.test/", 200, &[("set-cookie", "sid=cookie-value-1; Path=/resource-path; SameSite=Strict")], b"");
    exchange(&flow, "http://a.test/resource-path", 200, &[], b"Strict and cookie-value-1");
    let hidden = hidden_text(&log);
    assert!(hidden.contains("/resource-path") && hidden.contains("Strict and"), "{hidden}");
    assert!(!hidden.contains("cookie-value-1"));
}

#[test]
fn a_cookie_that_repeats_the_host_does_not_hide_it() {
    for (url, host) in [("https://name.ngrok-free.dev/authorize", "name.ngrok-free.dev"), ("http://localhost:9500/authorize", "localhost:9500")] {
        let log = RequestLog::default();
        let flow = log.begin(flow_start(FlowKind::Discovery));
        let cookie = format!("abuse_interstitial={host}; sid=cookie-value-1; other=unrelated.example");
        let headers = header_map(&[("host", host), ("cookie", &cookie)]);
        let mut recording = Recorder::Flow(flow.clone()).begin(None, "GET", url, &headers, None);
        recording.response(200, &HeaderMap::new(), url);
        drop(recording);
        exchange(&flow, url, 200, &[("set-cookie", &format!("seen={host}; Path=/"))], b"cookie-value-1 unrelated.example");
        let hidden = hidden_text(&log);
        assert!(hidden.contains(url), "{hidden}");
        assert!(!hidden.contains("cookie-value-1") && !hidden.contains("unrelated.example"), "{hidden}");
        // The cookies themselves stay hidden.
        assert!(!hidden.contains("abuse_interstitial"), "{hidden}");
    }
}

#[tokio::test]
async fn a_body_that_broke_off_is_cut() {
    let secret = "Zq7Wv9Xk3Lm5Np8R";
    for cut in 1..secret.len() {
        let log = RequestLog::default();
        let flow = log.begin(flow_start(FlowKind::Discovery));
        let mut recording = Recorder::Flow(flow.clone()).begin(None, "GET", "http://a.test/", &HeaderMap::new(), None);
        recording.response(200, &header_map(&[("content-length", "900")]), "http://a.test/");
        recording.body(format!("some text {}", &secret[..cut]).as_bytes());
        drop(recording);
        let (shown, truncated) = response_text(&log, &[secret]).remove(0);
        assert!(truncated);
        assert!(cut < 4 || !shown.contains(&secret[..cut]), "{shown}");
    }

    // The same when the server goes away in the middle of an answer.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = stream.read(&mut [0; 1024]).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 900\r\n\r\nsome text").await.unwrap();
    });
    let log = RequestLog::default();
    fetch(&Net::new(REQUEST_TIMEOUT, None).in_flow(log.begin(flow_start(FlowKind::Discovery))), &url).await.unwrap_err();
    assert!(response_text(&log, &[])[0].1);

    // And when a caller of a server does.
    let log = RequestLog::default();
    let router = Router::new().route("/", post(|body: String| async move { body }));
    let base = serve(record_server(router, log.clone(), server_identity(1, ""))).await;
    {
        use tokio::io::AsyncWriteExt;
        let mut stream = tokio::net::TcpStream::connect(base.strip_prefix("http://").unwrap()).await.unwrap();
        stream.write_all(b"POST / HTTP/1.1\r\nhost: h\r\ncontent-length: 900\r\n\r\nsome text").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let view = settled(&log, |view| view.entries.len() == 1).await;
    assert!(log.details(&[view.entries[0].id], None)[0].request_body.truncated);
}

#[test]
fn secrets_are_hidden_in_every_kind_of_body() {
    let wide = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    let part = "--b\r\nContent-Disposition: form-data; name=\"client_secret\"\r\n\r\nplanted-value-1\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nkept\r\n--b--\r\n";
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("multipart/form-data; boundary=b", part.as_bytes().to_vec()),
        ("multipart/form-data", part.as_bytes().to_vec()),
        ("application/json; charset=utf-16le", wide("{\"password\":\"planted-value-1\"}")),
        ("application/json", wide("{\"password\":\"planted-value-1\"}")),
        ("text/event-stream", b"data: {\"password\":\ndata: \"planted-value-1\"}\n\n".to_vec()),
        ("text/plain", part.as_bytes().to_vec()),
        ("application/octet-stream", part.replace("\r\n", "\n").into_bytes()),
        ("text/plain", b"id: 1\n-----BEGIN PRIVATE KEY-----\nplanted-value-1\n-----END PRIVATE KEY-----\n".to_vec()),
        ("text/event-stream", b"id: 1\n-----BEGIN PRIVATE KEY-----\nplanted-value-1\n-----END PRIVATE KEY-----\ndata: x\n\n".to_vec()),
        ("text/event-stream", b"id: 1\n-----BEGIN PRIVATE KEY-----\ndata: x\n\nplanted-value-1\n-----END PRIVATE KEY-----\n".to_vec()),
        ("text/event-stream", b"data: {\"userData\":{\"a\":\r\ndata: \"planted-value-1\"}}\r\n\r\n".to_vec()),
    ];
    for (content_type, body) in cases {
        let log = RequestLog::default();
        let flow = log.begin(flow_start(FlowKind::Discovery));
        exchange(&flow, "http://a.test/", 200, &[("content-type", content_type)], &body);
        let shown = response_text(&log, &[]).remove(0).0;
        let spread = "planted-value-1".chars().map(String::from).collect::<Vec<_>>().join("\0");
        assert!(!shown.contains("planted-value-1") && !shown.contains(&spread), "{content_type}: {shown}");
    }
}

#[test]
fn secrets_in_the_urls_of_an_operation_are_hidden_in_its_answers() {
    run(
        |ctx| async move {
            let echo = serve(Router::new().fallback(|| async { (axum::http::StatusCode::BAD_REQUEST, "you sent PLANTEDkey1") })).await;
            actions::discover(&ctx, "", ResourceKind::Resource, &format!("{echo}/?custom=PLANTEDkey1")).await.err().unwrap();
            actions::register_client(&ctx, &format!("{echo}/register?custom=PLANTEDkey1"), "Reg", "", TokenAuthMethod::None, "", "").await.unwrap();
            assert!(revealed(&ctx.request_log).contains("you sent PLANTEDkey1"));
            let hidden = redacted(&ctx);
            assert!(!hidden.contains("PLANTEDkey1"), "{hidden}");
        },
        |_| {},
    );
}

/// A login of an app that is not this one: five requests, the token request accepted.
fn outside_login(log: &RequestLog) {
    let url = "http://localhost/authorize?client_id=user-app&state=user-state";
    Outside { url, ..Default::default() }.put(log);
    let location: Headers = &[("location", "http://h.test/cb?code=user-code-1&state=user-state")];
    Outside { method: "POST", url, status: 302, response_headers: location, ..Default::default() }.put(log);
    let body = b"grant_type=authorization_code&code=user-code-1&client_id=user-app";
    Outside { method: "POST", url: "http://localhost/token", headers: FORM, body, response_headers: JSON, response_body: br#"{"access_token":"user-token-1"}"#, ..Default::default() }.put(log);
    for _ in 0..2 {
        Outside { url: "http://localhost/resource", headers: &[("authorization", "Bearer user-token-1")], ..Default::default() }.put(log);
    }
}

#[test]
fn many_small_callers_do_not_push_out_a_finished_login() {
    let log = RequestLog::default();
    outside_login(&log);
    for n in 0..MAX_INBOUND_ENTRIES * 2 {
        Outside { url: &format!("http://localhost/authorize?client_id=c{n}&state={n}"), status: 400, ..Default::default() }.put(&log);
    }
    let login_entries = || {
        let view = raw(&log);
        let login = view.flows.iter().find(|flow| flow.client_id == "user-app").expect("the login is gone");
        in_flow(&view, login.id).len()
    };
    assert_eq!(login_entries(), 5);
    // Nor do fewer callers with more requests each.
    for n in 0..MAX_INBOUND_ENTRIES * 2 {
        let caller = n % (store::MAX_INBOUND_FLOWS - 10);
        Outside { url: &format!("http://localhost/authorize?client_id=d{caller}&state={caller}"), status: 400, ..Default::default() }.put(&log);
    }
    assert_eq!(login_entries(), 5);
}

#[test]
fn a_caller_with_the_apps_token_cannot_push_out_the_app_or_hide_text_elsewhere() {
    let log = RequestLog::default();
    let flow = log.begin(flow_start(FlowKind::Authorize));
    exchange(&flow, "http://a.test/token", 200, JSON, br#"{"access_token":"the-apps-token"}"#);
    let other = log.begin(flow_start(FlowKind::Discovery));
    exchange(&other, "http://b.test/", 200, &[], b"innocent words");
    for n in 0..1000 {
        let body = format!("client_secret=innocent&password=value-{n}");
        let headers: Headers = &[("authorization", "Bearer the-apps-token"), ("content-type", "application/x-www-form-urlencoded")];
        Outside { method: "POST", url: "http://localhost/resource", headers, body: body.as_bytes(), status: 400, ..Default::default() }.put(&log);
    }
    let view = raw(&log);
    let app = |flow: &FlowHandle| in_flow(&view, flow.0.id).iter().filter(|entry| entry.kind == EntryKind::ClientRequest).count();
    assert_eq!((app(&flow), app(&other)), (1, 1));
    let joined = in_flow(&view, flow.0.id).len() - 1;
    assert!((1..=store::MAX_JOINED).contains(&joined), "{joined}");
    let ids: Vec<i64> = in_flow(&view, other.0.id).iter().map(|entry| entry.id).collect();
    assert_eq!(log.details(&ids, Some(Vec::new()))[0].response_body.text, "innocent words");
}

#[test]
fn only_the_request_the_app_sent_is_the_other_side_of_it() {
    let server = server_identity(8099, "https://pub.test");
    let begin = |url: &str| {
        let log = RequestLog::default();
        let flow = log.begin(flow_start(FlowKind::Discovery));
        let recording = Recorder::Flow(flow.clone()).begin(None, "GET", url, &header_map(&[("accept", "*/*")]), None);
        (log, flow, recording)
    };
    let receive = |log: &RequestLog, headers: Headers| {
        let candidates = log.lock().admit(&server, "GET", "/x", &header_map(headers)).unwrap();
        let id = Outside { url: "http://localhost:8099/x", headers, ..Default::default() }.put_with(log, &candidates);
        raw(log).entries.into_iter().find(|entry| entry.id == id).unwrap()
    };
    let local = "http://localhost:8099/x";
    for (url, headers, paired) in [
        (local, &[("accept", "*/*"), ("host", "localhost:8099")] as Headers, true),
        ("https://pub.test/x", &[("accept", "*/*"), ("host", "pub.test"), ("x-forwarded-for", "1.2.3.4")], true),
        ("https://pub.test/x", &[("accept", "*/*"), ("host", "localhost:8099")], true),
        ("https://pub.test/x", &[("accept", "*/*"), ("host", "other.test")], false),
        ("https://elsewhere.test/x", &[("accept", "*/*"), ("host", "elsewhere.test")], false),
        (local, &[("accept", "*/*"), ("host", "pub.test")], false),
        (local, &[("accept", "*/*"), ("host", "localhost:8099"), ("cookie", "sid=strangers-cookie")], false),
        (local, &[("accept", "*/*"), ("host", "localhost:8099"), ("user-agent", "curl/8")], false),
        (local, &[("host", "localhost:8099")], false),
    ] {
        let (log, flow, recording) = begin(url);
        let entry = receive(&log, headers);
        assert_eq!(entry.pair_id.is_some(), paired, "{url} {headers:?}");
        assert_eq!(entry.flow_id == flow.0.id, paired);
        drop(recording);
        assert!(!log.lock().secrets().contains(&"strangers-cookie".to_string()));
    }

    // Two that fit: neither is believed.
    let (log, flow, recording) = begin(local);
    let headers: Headers = &[("accept", "*/*"), ("host", "localhost:8099")];
    let first = receive(&log, headers);
    assert_eq!(first.flow_id, flow.0.id);
    receive(&log, headers);
    // Nor is a third.
    receive(&log, headers);
    drop(recording);
    let view = raw(&log);
    assert!(view.entries.iter().all(|entry| entry.pair_id.is_none()));
    assert_eq!(in_flow(&view, flow.0.id).len(), 1, "{view:?}");
}

#[tokio::test]
async fn a_followed_redirect_keeps_the_url_that_was_sent() {
    let router = Router::new()
        .route("/from", get(|| async { axum::response::Redirect::temporary("/to") }))
        .route("/to", get(|| async { "there" }));
    let base = serve(router).await;
    let log = RequestLog::default();
    let net = Net::new(REQUEST_TIMEOUT, None).in_flow(log.begin(flow_start(FlowKind::Discovery)));
    let url = format!("{base}/from");
    let client = net.client(&url, Redirects::SameOrigin, REQUEST_TIMEOUT).await.unwrap();
    crate::net::read_text(client.send(|c| c.get(&url)).await.unwrap()).await.unwrap();
    let entry = raw(&log).entries.remove(0);
    assert_eq!((entry.url, entry.final_url), (url, Some(format!("{base}/to"))));
}

#[tokio::test]
async fn a_body_nobody_read_is_not_shown_as_empty() {
    let log = RequestLog::default();
    let base = serve(record_server(Router::new(), log.clone(), server_identity(1, ""))).await;
    reqwest::Client::new().post(format!("{base}/nowhere")).body("a body").send().await.unwrap();
    reqwest::get(format!("{base}/nowhere")).await.unwrap();
    let view = settled(&log, |view| view.entries.len() == 2).await;
    let ids: Vec<i64> = view.entries.iter().map(|entry| entry.id).collect();
    let not_read: Vec<bool> = log.details(&ids, None).iter().map(|details| details.request_body.not_read).collect();
    assert_eq!(not_read, [true, false]);
}

#[test]
fn a_failure_is_left_out_only_when_an_entry_shows_the_same_error() {
    let shown = |entry_error: &str, error: &str| {
        let log = RequestLog::default();
        let flow = log.begin(flow_start(FlowKind::Discovery));
        Recorder::Flow(flow.clone()).refused("http://a.test/", entry_error);
        flow.failed(error);
        count(&raw(&log), EntryKind::Failure) == 0
    };
    assert!(shown("connection refused", "connection refused"));
    assert!(shown("connection refused", "Request failed: connection refused"));
    assert!(shown("error sending request: connection refused", "Request failed: connection refused"));
    assert!(!shown("connection refused", "The answer is not JSON"));
    assert!(!shown("connection refused", "Request failed: "));
}

#[test]
fn problems_found_in_good_answers_are_failures() {
    run(
        |ctx| async move {
            let (ts, client) = own_server(&ctx, |_| {}).await;
            let answering = serve(Router::new().fallback(|| async { "not json" })).await;
            let id = config_for(&ctx, &ts.base, client, "client_credentials");
            ctx.with_db(|conn| conn.execute("UPDATE oauth_client_configs SET mcp_url = ?1 WHERE id = ?2", (format!("{answering}/mcp"), id)).map_err(|e| e.to_string()))
                .unwrap();
            actions::probe_mcp(&ctx, id, "some-token").await.unwrap();
            let view = raw(&ctx.request_log);
            assert_eq!(count(&view, EntryKind::Failure), 1, "{view:?}");
            assert_eq!(view.entries[0].purpose, Some(Purpose::McpInitialize));

            ctx.request_log.clear();
            ctx.with_db(|conn| {
                conn.execute(
                    "UPDATE oauth_client_configs SET registration_mode = 'cimd', client_id = ?1 WHERE id = ?2",
                    (format!("{answering}/doc"), id),
                )
                .map_err(|e| e.to_string())
            })
            .unwrap();
            let checks = actions::verify_client_document(&ctx, id).await.unwrap();
            assert!(checks.iter().any(|check| !check.passed));
            assert!(count(&raw(&ctx.request_log), EntryKind::Failure) > 0);
        },
        |_| {},
    );
}

#[test]
fn a_login_without_state_is_one_flow() {
    run(
        |ctx| async move {
            let (ts, client) = own_server(&ctx, |_| {}).await;
            let id = config_for(&ctx, &ts.base, client, "authorization_code");
            ctx.with_db(|conn| conn.execute("UPDATE oauth_client_configs SET disabled_params = '{\"state\":true}' WHERE id = ?1", [id]).map_err(|e| e.to_string()))
                .unwrap();
            actions::authorize(&ctx, id).await.unwrap();
            let view = settled(&ctx.request_log, |view| count(view, EntryKind::ServerRequest) == 3).await;
            assert_eq!(view.flows.len(), 1, "{view:?}");
            assert!(!view.entries[0].url.contains("state="));

            // Later requests with the same challenge are somebody else's.
            let url = view.entries[0].url.replace("localhost", "127.0.0.1");
            reqwest::get(&url).await.unwrap();
            let view = settled(&ctx.request_log, |view| count(view, EntryKind::ServerRequest) == 4).await;
            assert_eq!(flows(&view, FlowKind::Inbound).len(), 1);
        },
        approving,
    );
}

#[test]
fn a_closed_browser_shows_on_the_wait() {
    run(
        |ctx| async move {
            let (ts, client) = own_server(&ctx, |_| {}).await;
            let id = config_for(&ctx, &ts.base, client, "authorization_code");
            actions::authorize(&ctx, id).await.unwrap_err();
            let view = raw(&ctx.request_log);
            assert_eq!((view.entries.len(), view.entries[0].ending), (1, Some(BrowserEnding::BrowserClosed)));
        },
        |ctx| {
            ctx.login_settings = LoginSettings {
                callback_port: free_port(),
                open_browser: Arc::new(|_| {
                    let child = tokio::process::Command::new("sh").args(["-c", "exit 0"]).spawn().map_err(|e| e.to_string())?;
                    Ok(Some(auth_client::LaunchedBrowser::launched_earlier(child)))
                }),
                timeout: Duration::from_secs(20),
            };
        },
    );
}

#[test]
fn both_sides_of_a_document_the_app_serves_are_linked() {
    run(
        |ctx| async move {
            let (ts, client) = own_server(&ctx, |_| {}).await;
            let id = config_for(&ctx, &ts.base, client, "authorization_code");
            let client_id = format!("http://127.0.0.1:{}/client-metadata/{id}", ctx.login_settings.callback_port);
            ctx.with_db(|conn| {
                conn.execute(
                    "UPDATE oauth_client_configs SET registration_mode = 'cimd', serve_client_metadata = 1, client_id = ?1, client_secret = '' WHERE id = ?2",
                    (client_id, id),
                )
                .map_err(|e| e.to_string())
            })
            .unwrap();
            let _ = actions::authorize(&ctx, id).await;
            let view = settled(&ctx.request_log, |view| count(view, EntryKind::DocumentFetch) >= 1 && count(view, EntryKind::ClientMetadata) >= 1).await;
            assert_eq!(view.flows.len(), 1, "{view:?}");
            let one = |kind| view.entries.iter().find(|entry| entry.kind == kind).unwrap();
            let (fetched, served) = (one(EntryKind::DocumentFetch), one(EntryKind::ClientMetadata));
            assert_eq!((fetched.pair_id, served.pair_id), (Some(served.id), Some(fetched.id)));
        },
        |ctx| {
            approving(ctx);
            // The rest of the login does not matter here.
            ctx.login_settings.timeout = Duration::from_secs(1);
        },
    );
}

#[test]
fn an_event_stream_keeps_its_order() {
    let log = RequestLog::default();
    let flow = log.begin(flow_start(FlowKind::Discovery));
    let body = b"id: 1\nevent: message\ndata: one\n\nid: 2\ndata: two\n\n";
    exchange(&flow, "http://a.test/", 200, &[("content-type", "text/event-stream")], body);
    let shown = response_text(&log, &[]).remove(0).0;
    let at = |part: &str| shown.find(part).unwrap_or_else(|| panic!("{part} in {shown}"));
    assert!(at("id: 1") < at("data: one") && at("data: one") < at("id: 2") && at("id: 2") < at("data: two"));
}

#[test]
fn a_long_url_keeps_what_identifies_its_flow() {
    let log = RequestLog::default();
    let flow = log.begin(flow_start(FlowKind::Authorize));
    let url = format!("http://localhost:1/authorize?client_id=mine&request={}&state=s", "r".repeat(30_000));
    let _wait = flow.browser_opened(&url);
    let id = Outside { url: &url, ..Default::default() }.put(&log);
    let view = raw(&log);
    let joined = view.entries.iter().find(|entry| entry.id == id).unwrap();
    assert_eq!(joined.flow_id, flow.0.id);
    assert!(joined.url.len() < 1000 && joined.url.ends_with("&state=s"), "{}", joined.url);
    let many = format!("http://localhost:1/x?{}", "a=1&".repeat(20_000));
    let id = Outside { url: &many, ..Default::default() }.put(&log);
    assert!(raw(&log).entries.into_iter().find(|entry| entry.id == id).unwrap().url.len() < MAX_URL_BYTES);
}
