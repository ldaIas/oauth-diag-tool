// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! The HTTP side of the client operations: timeouts, redirects and response size for every
//! request, and for requests an AI tool started a [`Guard`], which decides before each
//! connection whether it may be made.

use reqwest::redirect::Policy;
use reqwest::Url;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::request_log::{FlowHandle, Purpose, Recorder, Recording};

pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REDIRECTS: usize = 10;

#[derive(Clone, Copy, PartialEq)]
pub enum Redirects {
    /// The redirect is the response.
    None,
    /// Only to the same scheme, host and port, so that credentials and bodies go nowhere else.
    SameOrigin,
    /// Anywhere; only for requests that carry nothing. A guarded request does not follow them by
    /// itself, see [`Net::is_guarded`].
    Anywhere,
}

/// How requests are made.
#[derive(Clone)]
pub struct Net {
    pub timeout: Duration,
    guard: Option<Arc<Guard>>,
    recorder: Recorder,
}

impl Default for Net {
    fn default() -> Self {
        Self::new(REQUEST_TIMEOUT, None)
    }
}

impl Net {
    pub fn new(timeout: Duration, guard: Option<Arc<Guard>>) -> Self {
        Self { timeout, guard, recorder: Recorder::Off }
    }

    /// The same, recording its requests in `flow`.
    pub fn in_flow(&self, flow: FlowHandle) -> Self {
        Self { recorder: Recorder::Flow(flow), ..self.clone() }
    }

    pub fn flow(&self) -> Option<&FlowHandle> {
        match &self.recorder {
            Recorder::Flow(flow) => Some(flow),
            Recorder::Off | Recorder::Inbound(_) => None,
        }
    }

    /// Whether the caller has to follow redirects itself, so that each one is checked.
    pub fn is_guarded(&self) -> bool {
        self.guard.is_some()
    }

    /// A client for one request to `url`. A guarded client connects only to the addresses that
    /// were checked, and to nothing else.
    pub async fn client(&self, url: &str, redirects: Redirects, timeout: Duration) -> Result<Client, String> {
        match self.build_client(url, redirects, timeout).await {
            Ok(inner) => Ok(Client::new(inner, self.recorder.clone())),
            Err(error) => {
                self.recorder.refused(url, &error);
                Err(error)
            }
        }
    }

    async fn build_client(&self, url: &str, redirects: Redirects, timeout: Duration) -> Result<reqwest::Client, String> {
        let mut builder = reqwest::Client::builder().timeout(timeout.min(self.timeout)).redirect(match redirects {
            Redirects::None => Policy::none(),
            Redirects::SameOrigin => same_origin(),
            Redirects::Anywhere if self.is_guarded() => Policy::none(),
            Redirects::Anywhere => Policy::limited(MAX_REDIRECTS),
        });
        if let Some(guard) = &self.guard {
            let url = Url::parse(url.trim()).map_err(|e| format!("Invalid URL: {e}"))?;
            let addresses = guard.addresses(&url).await?;
            // A proxy would look the name up again.
            builder = builder.no_proxy().resolve_to_addrs(url.host_str().unwrap_or_default(), &addresses);
        }
        builder.build().map_err(|e| e.to_string())
    }
}

/// Sends requests and records them.
pub struct Client {
    inner: reqwest::Client,
    recorder: Recorder,
}

impl Client {
    pub fn new(inner: reqwest::Client, recorder: Recorder) -> Self {
        Self { inner, recorder }
    }

    pub async fn send(&self, build: impl FnOnce(&reqwest::Client) -> reqwest::RequestBuilder) -> Result<Response, reqwest::Error> {
        self.send_for(None, build).await
    }

    /// Every request is sent here, so that none goes unrecorded.
    pub async fn send_for(
        &self,
        purpose: Option<Purpose>,
        build: impl FnOnce(&reqwest::Client) -> reqwest::RequestBuilder,
    ) -> Result<Response, reqwest::Error> {
        let request = build(&self.inner).build()?;
        let body = request.body().and_then(|body| body.as_bytes());
        let mut recording = self.recorder.begin(purpose, request.method().as_str(), request.url().as_str(), request.headers(), body);
        match self.inner.execute(request).await {
            Ok(inner) => {
                recording.response(inner.status().as_u16(), inner.headers(), inner.url().as_str());
                Ok(Response { inner, recording })
            }
            Err(error) => {
                recording.fail(&crate::auth_client::request_error_detail(&error));
                Err(error)
            }
        }
    }
}

/// A response whose body is recorded as it is read.
pub struct Response {
    inner: reqwest::Response,
    recording: Recording,
}

impl Response {
    pub fn status(&self) -> reqwest::StatusCode {
        self.inner.status()
    }

    pub fn headers(&self) -> &reqwest::header::HeaderMap {
        self.inner.headers()
    }

    pub fn content_length(&self) -> Option<u64> {
        self.inner.content_length()
    }

    pub async fn chunk(&mut self) -> Result<Option<axum::body::Bytes>, reqwest::Error> {
        match self.inner.chunk().await {
            Ok(chunk) => {
                match &chunk {
                    Some(chunk) => self.recording.body(chunk),
                    None => self.recording.body_ended(),
                }
                Ok(chunk)
            }
            Err(error) => {
                self.recording.fail(&crate::auth_client::request_error_detail(&error));
                Err(error)
            }
        }
    }

    /// Records why the rest of the body is not read.
    pub fn refuse_body(&mut self, why: &str) {
        self.recording.fail(why);
    }
}

fn same_origin() -> Policy {
    Policy::custom(|attempt| {
        if attempt.previous().len() > MAX_REDIRECTS {
            return attempt.error("too many redirects");
        }
        if attempt.previous().last().is_some_and(|from| from.origin() == attempt.url().origin()) {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

/// Where a redirect leads, if the response is one. The fragment never reaches the server.
pub fn redirect_target(from: &Url, status: u16, location: Option<&str>) -> Option<Url> {
    matches!(status, 301 | 302 | 303 | 307 | 308).then_some(())?;
    let mut target = from.join(location?).ok()?;
    target.set_fragment(None);
    Some(target)
}

/// Reads a text body of limited size, in the charset the response names.
pub async fn read_text(mut response: Response) -> Result<String, String> {
    let status = response.status().as_u16();
    let too_large = || format!("The response (HTTP {status}) is larger than {} MB, so it was not read", MAX_RESPONSE_BYTES / (1024 * 1024));
    if response.content_length().is_some_and(|length| length > MAX_RESPONSE_BYTES as u64) {
        response.refuse_body(&too_large());
        return Err(too_large());
    }
    let content_type = response.headers().get(reqwest::header::CONTENT_TYPE).cloned();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| crate::auth_client::request_error_detail(&e))? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_RESPONSE_BYTES {
            response.refuse_body(&too_large());
            return Err(too_large());
        }
    }
    let mut whole = axum::http::Response::new(body);
    if let Some(content_type) = content_type {
        whole.headers_mut().insert(reqwest::header::CONTENT_TYPE, content_type);
    }
    reqwest::Response::from(whole).text().await.map_err(|e| e.to_string())
}

/// How far away an address is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum Reach {
    Public,
    /// The user's own network.
    Private,
    /// This computer.
    Loopback,
}

/// None for addresses AI tools can never reach: link-local ones, which include the metadata
/// services of cloud machines, and those that name no single machine.
pub fn reach_of(ip: IpAddr) -> Option<Reach> {
    match ip {
        IpAddr::V4(ip) => reach_of_v4(ip),
        IpAddr::V6(ip) => reach_of_v6(ip),
    }
}

fn reach_of_v4(ip: Ipv4Addr) -> Option<Reach> {
    let [a, b, c, d] = ip.octets();
    match (a, b, c, d) {
        (127, ..) => Some(Reach::Loopback),
        (10, ..) | (192, 168, ..) | (100, 64..=127, ..) | (172, 16..=31, ..) => {
            // The metadata service of Alibaba Cloud.
            (ip != Ipv4Addr::new(100, 100, 100, 200)).then_some(Reach::Private)
        }
        (0 | 224.., ..) | (169, 254, ..) | (192, 0, 0 | 2, _) | (198, 18 | 19, ..) | (198, 51, 100, _) | (203, 0, 113, _) => None,
        // The platform service of Azure machines.
        (168, 63, 129, 16) => None,
        _ => Some(Reach::Public),
    }
}

fn reach_of_v6(ip: Ipv6Addr) -> Option<Reach> {
    let segments = ip.segments();
    let embedded = |high: u16, low: u16| {
        let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
        reach_of_v4(Ipv4Addr::new(a, b, c, d))
    };
    match segments {
        [0, 0, 0, 0, 0, 0, 0, 1] => Some(Reach::Loopback),
        // IPv4 addresses in IPv6 form: mapped, compatible, NAT64 and 6to4.
        [0, 0, 0, 0, 0, 0xffff | 0, high, low] => embedded(high, low),
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] => embedded(high, low),
        [0x2002, high, low, ..] => embedded(high, low),
        // The metadata service of AWS.
        [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254] => None,
        [0xfc00..=0xfdff, ..] => Some(Reach::Private),
        [0x2001, 0xdb8, ..] | [0x2001, 0, ..] => None,
        [0x2000..=0x3fff, ..] => Some(Reach::Public),
        _ => None,
    }
}

/// What a URL's host is before any name is looked up.
#[derive(Clone, Debug, PartialEq)]
pub enum Host {
    /// A running server of this app, at a path that only serves the caller.
    OwnServer,
    Address(Reach),
    /// `localhost` and names below it.
    LocalName,
    Name,
}

pub type PortCheck = Arc<dyn Fn(u16) -> bool + Send + Sync>;

/// This app's own ports.
#[derive(Clone)]
pub struct OwnPorts {
    /// Whether an OAuth server of this app is listening on the port.
    pub is_server: PortCheck,
    /// Ports AI tools must not reach: the login callback and the control MCP server.
    pub closed: Vec<u16>,
}

const OWN_PORT_REFUSAL: &str = "This port belongs to the app itself, so AI tools cannot send requests to it.";
const OWN_SERVER_REFUSAL: &str = "On this app's own servers AI tools can reach only /token, /resource, /mcp and /.well-known/, \
at http://localhost:<port> and without a query.";
const BLOCKED_REFUSAL: &str = "This address cannot be used: it is a link-local, metadata or reserved address.";

impl OwnPorts {
    fn check_loopback(&self, port: u16) -> Result<(), String> {
        if self.closed.contains(&port) {
            return Err(OWN_PORT_REFUSAL.to_string());
        }
        if (self.is_server)(port) {
            return Err(OWN_SERVER_REFUSAL.to_string());
        }
        Ok(())
    }

    /// What the URL leads to, or why AI tools cannot use it. Looks nothing up.
    ///
    /// The other paths of the app's own servers are closed because `/authorize` fetches whatever
    /// URL is given as the client ID, which would reach places nobody approved. `/token` and
    /// `/introspect` fetch that document too, and the JWKS it names, but a document's JWKS URL
    /// follows the same rules as a client ID URL, so it reaches no other kind of place.
    pub fn classify(&self, url: &Url) -> Result<Host, String> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err("Only http and https URLs can be used.".to_string());
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("A URL with a user name or password in it cannot be used.".to_string());
        }
        let port = url.port_or_known_default().unwrap_or_default();
        let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            if ip == IpAddr::V4(Ipv4Addr::LOCALHOST) && url.scheme() == "http" && (self.is_server)(port) {
                return own_server(url);
            }
            let reach = reach_of(ip).ok_or(BLOCKED_REFUSAL)?;
            if reach == Reach::Loopback {
                self.check_loopback(port)?;
            }
            return Ok(Host::Address(reach));
        }
        if host == "localhost" && url.scheme() == "http" && (self.is_server)(port) {
            return own_server(url);
        }
        let name = host.trim_end_matches('.');
        if name == "localhost" || name.ends_with(".localhost") {
            self.check_loopback(port)?;
            return Ok(Host::LocalName);
        }
        if name.is_empty() {
            return Err("The URL has no host.".to_string());
        }
        Ok(Host::Name)
    }
}

fn own_server(url: &Url) -> Result<Host, String> {
    let path = url.path();
    // Nothing is served at the root, but it is the issuer URL.
    let open = matches!(path, "/" | "/token" | "/introspect" | "/resource" | "/mcp" | "/jwks" | "/userinfo") || path.starts_with("/.well-known/");
    if open && url.query().is_none() {
        Ok(Host::OwnServer)
    } else {
        Err(OWN_SERVER_REFUSAL.to_string())
    }
}

/// Looks names up.
#[derive(Clone, Default)]
pub struct Resolver {
    #[cfg(test)]
    pub fixed: Arc<Mutex<std::collections::HashMap<String, Vec<IpAddr>>>>,
}

impl Resolver {
    pub(crate) async fn lookup(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
        #[cfg(test)]
        {
            let fixed = self.fixed.lock().unwrap().get(host).cloned();
            if let Some(addresses) = fixed {
                return Ok(addresses);
            }
        }
        match tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((host, port))).await {
            Ok(Ok(found)) => Ok(found.map(|address| address.ip()).collect()),
            Ok(Err(e)) => Err(format!("The name could not be looked up: {e}")),
            Err(_) => Err("Looking the name up took too long".to_string()),
        }
    }
}

/// Scheme, host and port that may be contacted, and how far away they may be.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Destination {
    pub origin: String,
    pub host: String,
    pub reach: Reach,
}

impl Destination {
    pub fn new(url: &Url, reach: Reach) -> Self {
        Self { origin: url.origin().ascii_serialization(), host: url.host_str().unwrap_or_default().to_string(), reach }
    }
}

/// Decides for one operation which connections may be made. Names are looked up once per
/// request, and the request goes to the checked addresses, so a name that changes its address
/// in between gains nothing.
pub struct Guard {
    pub allowed: Vec<Destination>,
    pub ports: OwnPorts,
    pub resolver: Resolver,
    /// The last destination that was refused for lack of an approval.
    refused: Mutex<Option<Destination>>,
}

impl Guard {
    pub fn new(allowed: Vec<Destination>, ports: OwnPorts, resolver: Resolver) -> Self {
        Self { allowed, ports, resolver, refused: Mutex::default() }
    }

    pub fn refused(&self) -> Option<Destination> {
        self.refused.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
    }

    fn refuse<T>(&self, url: &Url, reach: Reach, why: &str) -> Result<T, String> {
        let destination = Destination::new(url, reach);
        let message = format!("{} was not contacted: {why}", destination.origin);
        *self.refused.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(destination);
        Err(message)
    }

    /// The addresses a request to `url` may connect to.
    pub async fn addresses(&self, url: &Url) -> Result<Vec<SocketAddr>, String> {
        let host = self.ports.classify(url).map_err(|why| format!("{} was not contacted: {why}", url.origin().ascii_serialization()))?;
        let port = url.port_or_known_default().unwrap_or_default();
        let at = |ips: Vec<IpAddr>| ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
        if host == Host::OwnServer {
            // Servers of this app listen on this address only, whatever localhost means here.
            return Ok(at(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
        }
        let origin = url.origin().ascii_serialization();
        let Some(allowed) = self.allowed.iter().find(|allowed| allowed.origin == origin) else {
            let reach = match host {
                Host::Address(reach) => reach,
                Host::LocalName => Reach::Loopback,
                Host::Name | Host::OwnServer => Reach::Public,
            };
            return self.refuse(url, reach, "it needs the user's approval");
        };
        let name = url.host_str().unwrap_or_default();
        let ips = match host {
            Host::LocalName => vec![IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)],
            Host::Name => self.resolver.lookup(name, port).await.map_err(|why| format!("{origin} was not contacted: {why}"))?,
            Host::Address(_) | Host::OwnServer => name.trim_matches(['[', ']']).parse().into_iter().collect(),
        };
        if ips.is_empty() {
            return Err(format!("{origin} was not contacted: its name has no address"));
        }
        for ip in &ips {
            let reach = reach_of(*ip).ok_or_else(|| format!("{origin} was not contacted: {BLOCKED_REFUSAL}"))?;
            if reach == Reach::Loopback {
                self.ports.check_loopback(port).map_err(|why| format!("{origin} was not contacted: {why}"))?;
            }
            if reach != Reach::Public && reach != allowed.reach {
                return self.refuse(url, reach, match reach {
                    Reach::Loopback => "its name leads to this computer, which needs the user's approval",
                    _ => "its name leads to a private network, which needs the user's approval",
                });
            }
        }
        Ok(at(ips))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{header, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{any, get};
    use axum::Router;

    pub async fn serve(router: Router) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        port
    }

    fn ports(servers: &[u16], closed: &[u16]) -> OwnPorts {
        let servers = servers.to_vec();
        OwnPorts { is_server: Arc::new(move |port| servers.contains(&port)), closed: closed.to_vec() }
    }

    fn url(raw: &str) -> Url {
        Url::parse(raw).unwrap()
    }

    #[test]
    fn addresses_are_told_apart() {
        for (ip, reach) in [
            ("8.8.8.8", Some(Reach::Public)),
            ("172.15.0.1", Some(Reach::Public)),
            ("172.32.0.1", Some(Reach::Public)),
            ("100.63.0.1", Some(Reach::Public)),
            ("2606:4700::1", Some(Reach::Public)),
            ("10.0.0.1", Some(Reach::Private)),
            ("172.16.0.1", Some(Reach::Private)),
            ("172.31.255.255", Some(Reach::Private)),
            ("192.168.1.1", Some(Reach::Private)),
            ("100.64.0.1", Some(Reach::Private)),
            ("fc00::1", Some(Reach::Private)),
            ("fd12::1", Some(Reach::Private)),
            ("127.0.0.1", Some(Reach::Loopback)),
            ("127.9.9.9", Some(Reach::Loopback)),
            ("::1", Some(Reach::Loopback)),
            ("::ffff:127.0.0.1", Some(Reach::Loopback)),
            ("::127.0.0.1", Some(Reach::Loopback)),
            ("64:ff9b::7f00:1", Some(Reach::Loopback)),
            ("64:ff9b::808:808", Some(Reach::Public)),
            ("2002:7f00:1::", Some(Reach::Loopback)),
            ("2002:c0a8:101::1", Some(Reach::Private)),
            ("::ffff:10.0.0.1", Some(Reach::Private)),
            ("169.254.169.254", None),
            ("169.254.1.1", None),
            ("::ffff:169.254.169.254", None),
            ("64:ff9b::a9fe:a9fe", None),
            ("2002:a9fe:a9fe::", None),
            ("fe80::1", None),
            ("fec0::1", None),
            ("fd00:ec2::254", None),
            ("100.100.100.200", None),
            ("168.63.129.16", None),
            ("0.0.0.0", None),
            ("0.1.2.3", None),
            ("::", None),
            ("224.0.0.1", None),
            ("255.255.255.255", None),
            ("240.0.0.1", None),
            ("198.18.0.1", None),
            ("192.0.0.8", None),
            ("ff02::1", None),
            ("2001:db8::1", None),
            ("2001::1", None),
        ] {
            assert_eq!(reach_of(ip.parse().unwrap()), reach, "{ip}");
        }
    }

    #[test]
    fn hosts_are_classified_without_a_lookup() {
        let ports = ports(&[9500], &[5757]);
        for (raw, expected) in [
            ("https://idp.test/token", Host::Name),
            ("http://localhost:9500/token", Host::OwnServer),
            ("http://LOCALHOST:9500/mcp", Host::OwnServer),
            ("http://localhost:9500/introspect", Host::OwnServer),
            ("http://127.0.0.1:9500/.well-known/oauth-authorization-server", Host::OwnServer),
            ("http://127.1:9500/resource", Host::OwnServer),
            ("http://0x7f000001:9500/resource", Host::OwnServer),
            ("http://localhost:9501/x", Host::LocalName),
            ("http://a.localhost:9501/x", Host::LocalName),
            ("http://localhost.:9501/x", Host::LocalName),
            ("http://127.0.0.2:9501/x", Host::Address(Reach::Loopback)),
            ("http://[::1]:9501/x", Host::Address(Reach::Loopback)),
            ("http://2130706433:9501/x", Host::Address(Reach::Loopback)),
            ("http://0300.0250.0.1/x", Host::Address(Reach::Private)),
            ("https://10.1.2.3/x", Host::Address(Reach::Private)),
        ] {
            assert_eq!(ports.classify(&url(raw)), Ok(expected), "{raw}");
        }
        for raw in [
            "http://localhost:9500/authorize?client_id=https://evil.test/doc",
            "http://localhost:9500/authorize",
            "http://localhost:9500/register",
            "http://localhost:9500/token?x=1",
            "http://localhost:9500/.well-known/../authorize",
            "http://localhost:9500/.well-known/x?y",
            "http://[::1]:9500/token",
            "http://[::ffff:127.0.0.1]:9500/token",
            "http://127.0.0.2:9500/token",
            "http://a.localhost:9500/token",
            "http://localhost.:9500/token",
            "https://localhost:9500/token",
            "http://localhost:5757/callback?code=x",
            "http://127.0.0.1:5757/start",
            "http://[::1]:5757/",
            "http://0.0.0.0:9500/authorize",
            "http://0/",
            "http://169.254.169.254/latest/meta-data",
            "http://2852039166/",
            "http://[fe80::1]/",
            "http://user@idp.test/",
            "http://:pass@idp.test/",
            "ftp://idp.test/",
            "file:///etc/passwd",
        ] {
            assert!(ports.classify(&url(raw)).is_err(), "{raw}");
        }
    }

    fn guard(allowed: &[(&str, Reach)], names: &[(&str, &[&str])]) -> Guard {
        let resolver = Resolver::default();
        for (name, ips) in names {
            resolver.fixed.lock().unwrap().insert(name.to_string(), ips.iter().map(|ip| ip.parse().unwrap()).collect());
        }
        let allowed = allowed.iter().map(|(raw, reach)| Destination::new(&url(raw), *reach)).collect();
        Guard::new(allowed, ports(&[9500], &[5757]), resolver)
    }

    #[tokio::test]
    async fn only_approved_origins_get_addresses() {
        let guard = guard(&[("https://idp.test", Reach::Public)], &[("idp.test", &["203.1.2.3"]), ("other.test", &["203.1.2.4"])]);
        assert_eq!(guard.addresses(&url("https://idp.test/a")).await.unwrap(), ["203.1.2.3:443".parse().unwrap()]);
        assert!(guard.refused().is_none());
        for raw in ["https://other.test/", "http://idp.test/", "https://idp.test:444/", "https://sub.idp.test/", "http://127.0.0.1:1/"] {
            assert!(guard.addresses(&url(raw)).await.unwrap_err().contains("approval"), "{raw}");
            assert_eq!(guard.refused().unwrap().origin, url(raw).origin().ascii_serialization());
        }
        assert_eq!(guard.refused().unwrap().reach, Reach::Loopback);
        assert_eq!(guard.addresses(&url("http://localhost:9500/token")).await.unwrap(), ["127.0.0.1:9500".parse().unwrap()]);
        assert!(guard.addresses(&url("http://localhost:9500/authorize")).await.is_err());
    }

    #[tokio::test]
    async fn a_name_that_leads_somewhere_closer_is_refused() {
        let names: &[(&str, &[&str])] = &[
            ("home.test", &["203.1.2.3", "192.168.0.1"]),
            ("self.test", &["127.0.0.1"]),
            ("meta.test", &["169.254.169.254"]),
            ("mixed.test", &["203.1.2.3", "fe80::1"]),
            ("none.test", &[]),
            ("own.test", &["127.0.0.1"]),
        ];
        let allowed = [
            ("https://home.test", Reach::Public),
            ("https://self.test", Reach::Private),
            ("https://meta.test", Reach::Private),
            ("https://mixed.test", Reach::Loopback),
            ("https://none.test", Reach::Public),
            ("http://own.test:9500", Reach::Loopback),
            ("http://own.test:5757", Reach::Loopback),
        ];
        let guard = guard(&allowed, names);
        for (raw, reach) in [("https://home.test/", Reach::Private), ("https://self.test/", Reach::Loopback)] {
            assert!(guard.addresses(&url(raw)).await.is_err(), "{raw}");
            assert_eq!(guard.refused().unwrap(), Destination::new(&url(raw), reach));
        }
        for (raw, _) in &allowed[2..] {
            assert!(guard.addresses(&url(raw)).await.is_err(), "{raw}");
        }
        let closer = super::tests::guard(&[("https://home.test", Reach::Private)], names);
        assert_eq!(closer.addresses(&url("https://home.test/")).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_guarded_request_connects_to_the_checked_address_only() {
        let port = serve(Router::new().route("/", get(|| async { "hit" }))).await;
        let origin = format!("http://pinned.test:{port}");
        let guard = Arc::new(guard(&[(&origin, Reach::Loopback)], &[("pinned.test", &["127.0.0.1"])]));
        let net = Net::new(REQUEST_TIMEOUT, Some(guard));
        let client = net.client(&origin, Redirects::None, REQUEST_TIMEOUT).await.unwrap();
        assert_eq!(read_text(client.send(|c| c.get(&origin)).await.unwrap()).await.unwrap(), "hit");
    }

    #[tokio::test]
    async fn redirects_stay_on_the_same_origin_or_are_not_followed() {
        let other = serve(Router::new().fallback(any(|| async { "other" }))).await;
        let moved = |status: u16, to: String| any(move || async move { (StatusCode::from_u16(status).unwrap(), [(header::LOCATION, to)], "moved") });
        for status in [301, 302, 303, 307, 308] {
            let port = serve(
                Router::new()
                    .route("/away", moved(status, format!("http://127.0.0.1:{other}/")))
                    .route("/name", moved(status, format!("http://localhost:{other}/")))
                    .route("/near", moved(status, "/here".to_string()))
                    .route("/loop", moved(status, "/loop".to_string()))
                    .route("/here", any(|| async { "here" })),
            )
            .await;
            let get = |path: &str, redirects: Redirects| {
                let url = format!("http://127.0.0.1:{port}{path}");
                async move {
                    let client = Net::default().client(&url, redirects, REQUEST_TIMEOUT).await.unwrap();
                    match client.send(|c| c.get(&url)).await {
                        Ok(response) => read_text(response).await.unwrap(),
                        Err(_) => "error".to_string(),
                    }
                }
            };
            for (path, redirects, body) in [
                ("/near", Redirects::None, "moved"),
                ("/away", Redirects::None, "moved"),
                ("/near", Redirects::SameOrigin, "here"),
                ("/away", Redirects::SameOrigin, "moved"),
                ("/name", Redirects::SameOrigin, "moved"),
                ("/loop", Redirects::SameOrigin, "error"),
                ("/away", Redirects::Anywhere, "other"),
            ] {
                assert_eq!(get(path, redirects).await, body, "{status} {path}");
            }
        }
    }

    #[test]
    fn redirect_targets_are_resolved() {
        let from = url("https://a.test/x/y");
        let to = |status, location| redirect_target(&from, status, location).map(|url| url.to_string());
        assert_eq!(to(302, Some("../z#f")).as_deref(), Some("https://a.test/z"));
        assert_eq!(to(308, Some("//b.test")).as_deref(), Some("https://b.test/"));
        assert_eq!(to(200, Some("/z")), None);
        assert_eq!(to(304, Some("/z")), None);
        assert_eq!(to(301, None), None);
        assert_eq!(to(301, Some("http://[")), None);
    }

    #[tokio::test]
    async fn large_and_endless_bodies_are_not_read() {
        let endless = || async {
            let stream = axum::body::Body::from_stream(Endless);
            stream.into_response()
        };
        let port = serve(
            Router::new()
                .route("/endless", get(endless))
                .route("/large", get(|| async { "x".repeat(MAX_RESPONSE_BYTES + 1) }))
                .route("/fits", get(|| async { "x".repeat(MAX_RESPONSE_BYTES) }))
                .route("/latin", get(|| async { ([(header::CONTENT_TYPE, "text/plain; charset=iso-8859-1")], vec![0xe9u8]) })),
        )
        .await;
        let read = |path: &str| {
            let url = format!("http://127.0.0.1:{port}{path}");
            async move {
                let client = Net::default().client(&url, Redirects::None, REQUEST_TIMEOUT).await.unwrap();
                read_text(client.send(|c| c.get(&url)).await.unwrap()).await
            }
        };
        for path in ["/endless", "/large"] {
            assert!(read(path).await.unwrap_err().contains("larger than 1 MB"), "{path}");
        }
        assert_eq!(read("/fits").await.unwrap().len(), MAX_RESPONSE_BYTES);
        assert_eq!(read("/latin").await.unwrap(), "é");
    }

    /// A body that never ends.
    struct Endless;

    impl futures_core::Stream for Endless {
        type Item = Result<Vec<u8>, std::convert::Infallible>;

        fn poll_next(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Ready(Some(Ok(vec![b'x'; 4096])))
        }
    }
}
