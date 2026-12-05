# OAuth Diagnostic Tool

A cross-platform desktop application for running local OAuth servers and testing OAuth client configurations. Built with Tauri 2 (Rust) and TypeScript with React 19.

## Installation

Pre-built binaries are available on the [Releases](../../releases) page. Download the appropriate installer for your platform and install.

### macOS Note

macOS builds are not signed or notarized, so macOS may block the app the first time you open it. Try **Open Anyway** in System Settings > Privacy & Security.

If that doesn't work and you trust this download, this command removes the quarantine flag and bypasses that macOS security check:

```bash
xattr -dr com.apple.quarantine "/Applications/OAuth Diagnostic Tool.app"
```

## Usage

The app has a split-panel layout. The left side manages **OAuth Servers**, the right side manages **OAuth Client Configurations**.

### OAuth Servers

OAuth Servers let you spin up local OAuth authorization servers for testing.

**Creating a server:**
1. Click the create button on the left panel.
2. Enter a name and port (ports auto-assign starting at 9500).
3. Authorization and token URLs are derived automatically from the port.

**Managing clients on a server:**
- Expand a server card to see its clients section.
- Add clients to a server — each gets an auto-generated client ID (24 chars) and secret (48 chars).
- Delete clients individually; all clients are cascade-deleted when a server is removed.

**Starting/stopping a server:**
- Use the start/stop controls on each server card.
- Running servers expose the following endpoints:
  - `GET /authorize` — Authorization endpoint (renders a consent page for authorization_code flow)
  - `POST /authorize` — Processes approve/deny, issues auth codes
  - `POST /token` — Token endpoint (supports `client_credentials`, `authorization_code`, and `refresh_token` grants; PKCE S256)
  - `GET /resource` — Sample protected resource; validates the Bearer token and reports the access in the server card
  - `GET /.well-known/oauth-authorization-server` — Authorization server metadata (RFC 8414)
  - `POST /introspect` — Token introspection (RFC 7662), when the server's **Token introspection** setting is on (the default)
  - `GET /.well-known/openid-configuration` and `GET /jwks` — OpenID discovery and the public signing keys, when the server is an OpenID Provider
  - `GET`/`POST /userinfo` — the OpenID Connect UserInfo endpoint: `sub`, and on user-based servers `preferred_username` and the user's data, for an access token issued with the `openid` scope
- Client authentication supports `client_secret_post`, `client_secret_basic`, and client assertions (RFC 7523): `client_secret_jwt` (an HS256, HS384 or HS512 JWT signed with the client's secret) and `private_key_jwt` (a JWT signed with the client's private key, checked against its public keys). Give a manually added client its public keys on its card, as a JWKS or a JWKS URL; a client registered through `/register` or described by a client metadata document brings `jwks` or `jwks_uri` with it. RS256, RS384, RS512, ES256 and ML-DSA-44/65/87 keys are accepted. The assertion's `aud` may be the issuer or the URL of the endpoint it is sent to, it must expire within 10 minutes, and each `jti` is accepted once. A JWKS URL is fetched like a client metadata document: no redirects, the same address rules when the server has a public URL, and kept for 5 minutes or the response's `max-age` up to an hour.
- Access tokens are JWTs signed with a per-server HMAC-SHA256 key. Refresh tokens are issued when the requested scope includes `offline_access`.
- The **OpenID Connect** setting makes a server an OpenID Provider: it accepts the `openid` scope and returns ID tokens, serves discovery and a JWKS, and signs every token with an RS256 key, an ML-DSA-65 (post-quantum) key, or both. With both keys on, the JWKS publishes both, and each client gets the algorithm it registered as `id_token_signed_response_alg` (through `/register` or its client metadata document), else RS256. Choose a client's algorithm on its card, for manually added clients too. This lets you move clients and verifiers from RSA to ML-DSA one at a time. Keys are new at each start; **Rotate Keys** on a running server makes new ones and keeps the old keys in the JWKS until the tokens they signed expire. Without the setting, a request for the `openid` scope is refused with `invalid_scope`.
- Token introspection answers `active`, `scope`, `client_id`, `username`, `token_type`, `exp`, `iat`, `sub`, `aud`, `iss` and `jti` for the access and refresh tokens the server issued. Confidential clients may introspect any of them; public and metadata-document clients only their own, and every other token answers `{"active":false}`. Turn it off in the server's settings to get a 404.
- Token expiries and a redirect URL override are configurable per server in its settings.
- A server's endpoints accept request bodies up to 64 KB and keep at most 500 clients registered through `/register`, 500 users created from the login page (the ones you add in the app do not count), and a bounded number of authorization codes, refresh tokens and cached client metadata documents. This keeps a server that is reachable from outside through a tunnel from being filled up.
- A **Public URL** setting exposes a server through a tunnel or reverse proxy (for example ngrok). Set it to the https origin remote clients use, such as `https://example.ngrok-free.app`, and restart the server: the issuer, every URL in the server's metadata and protected resource metadata, the `WWW-Authenticate` challenges, and the token `iss` and expected audiences then use it. It takes an origin only, with no path. The server still listens on 127.0.0.1, so point the tunnel at `localhost:<port>`. Tokens issued under the previous issuer stop validating.
- All running servers are automatically stopped when the app closes.
- A server cannot be deleted while it is running.

### OAuth Client Configurations

Client Configurations let you store and test OAuth client details against any OAuth server (local or external).

**Creating a configuration:**
- Click the create button on the right panel and fill in the OAuth details: issuer, authorization URL, token URL, client ID, client secret, scopes, grant type, and any extra query parameters.
- Alternatively, click "Import" on a server client to pre-fill a configuration from a local server's client.

**Editing a configuration:**
- Click edit on any existing configuration to modify its details.

**Authorizing:**
- Click "Authorize" on a client configuration to initiate the OAuth flow.
- For `client_credentials`, the token request is made directly.
- For `authorization_code`, the app starts a local callback server on port 5757, opens the authorization URL in a browser, and exchanges the received code for tokens. PKCE (S256) is used automatically. Chrome is preferred (opened with an isolated profile and devtools); the OS default browser is used when Chrome isn't installed.
- For configs with a stored refresh token, "Refresh" exchanges it for new tokens; rotated refresh tokens are persisted automatically.
- Auth results appear in an expandable section on the configuration card.
- "Verify Token" finds the issuer's `jwks_uri` through its metadata, fetches the JWKS, and checks the newest access token (and ID token) for signature, issuer and expiry. When no JWKS can be fetched it says "Unable to verify token - server JWKS not available".
- "Introspect" POSTs the newest access token to the configuration's introspection URL with its client credentials. Pulling server metadata fills that URL from `introspection_endpoint`; you can also enter one.
- With Client ID Metadata Document or Dynamic Client Registration, the form offers an ID token signing algorithm from those the server's metadata lists; it is sent as `id_token_signed_response_alg`.
- **Client assertions (RFC 7523):** the form's token endpoint auth method can be `client_secret_jwt` (pre-registered and dynamic clients: an HS256 JWT signed with the client secret) or `private_key_jwt` (every registration mode). Every token, refresh and introspection request then carries a new assertion (`client_assertion` and `client_assertion_type`) instead of the secret: `iss` and `sub` are the client ID, it is valid for 60 seconds, and has its own `jti`. Its `aud` is the URL the request goes to, or the issuer URL if you choose that. For `private_key_jwt`, generate an RS256 or ML-DSA-65 (post-quantum) key on the configuration's card, or import an unencrypted PEM. The private key stays in the app. Give the server the public key: **Copy JWKS** for its registration, or the card's JWKS URL (`http://127.0.0.1:5757/client-jwks/<id>`), which the app serves while a login or token request of that configuration runs. A dynamic registration sends the public key as `jwks`, and a client metadata document declares it.

### Request Log

- "Request log" in the header shows the requests the app made and its servers received, grouped into flows, with errors opened.
- Filter by server, client configuration or flow, copy a request as cURL, or copy flows as JSON or Markdown.
- Switch between a timeline and a sequence diagram of the same flows. Select an arrow to see its request and response.
- "Copy as Mermaid" copies a flow as `sequenceDiagram` source for your own docs, without headers and bodies. Markdown copies include it.
- Secrets are hidden unless "Show secrets" is on. The log is kept in memory only and is lost when the app closes.

### Connecting AI Tools

The app has a built-in MCP server that lets AI tools on your computer, such as Claude Code, look at your setup and help explain problems. It is off by default and read-only unless you choose **full control**. Secrets stay hidden, and risky changes and browser logins wait for your approval in the app.

Turn it on in the settings menu (top right) and run the setup command shown there. The [guide to connecting AI tools](docs/mcp.md) explains the rest, including other clients, approvals, keeping the key safe, and troubleshooting.

## Development Setup

### Prerequisites

- **Rust** (1.94+) — [rustup.rs](https://rustup.rs)
- **Tauri CLI** (2.12+) — `cargo install tauri-cli --version "^2.12" --locked`
- **Node.js** (24 LTS, with npm) — [nodejs.org](https://nodejs.org)
- **Google Chrome** — optional; when installed, authorization_code flows open in Chrome with devtools for inspecting the consent step (otherwise the OS default browser is used)

#### macOS

```bash
# Install Xcode Command Line Tools
xcode-select --install

# Install Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Install Node.js 24 LTS (from nodejs.org, or a version manager such as nvm or fnm)

# Install Tauri CLI
cargo install tauri-cli --version "^2.12" --locked
```

#### Linux (Debian/Ubuntu)

```bash
# System dependencies for Tauri
sudo apt update
sudo apt install -y libwebkit2gtk-4.1-dev build-essential curl wget file \
  libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev

# Install Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Install Node.js 24 LTS (from nodejs.org, or a version manager such as nvm or fnm)

# Install Tauri CLI
cargo install tauri-cli --version "^2.12" --locked
```

#### Windows

```powershell
# Install Microsoft C++ Build Tools
# Download and run https://visualstudio.microsoft.com/visual-cpp-build-tools/
# Select "Desktop development with C++" workload

# Install WebView2 (pre-installed on Windows 10 1803+ and Windows 11)
# If needed: https://developer.microsoft.com/en-us/microsoft-edge/webview2/

# Install Rust
# Download and run https://rustup.rs

# Install Node.js 24 LTS from https://nodejs.org

# Install Tauri CLI
cargo install tauri-cli --version "^2.12" --locked
```

### Running in Development

Install the frontend dependencies once, then start the app:

```bash
cd ui && npm install
cargo tauri dev
```

`cargo tauri dev` starts the Vite dev server on port 5173 before launching the app.

### Building

```bash
cargo tauri build
```

`cargo tauri build` runs the frontend build (`npm run build`) first. The Rust crate also needs `ui/dist/` to exist at compile time (it is gitignored), so run `cd ui && npm run build` once, or `mkdir -p ui/dist`, before building or testing the Rust code directly.

### Building and Typechecking the Frontend Only

```bash
cd ui && npm run build       # typecheck + Vite build into ui/dist/
cd ui && npm run typecheck   # typecheck only
```

### Regenerating Bindings

`ui/src/bindings.ts` is generated from the Rust commands and events. After changing a command or event type, regenerate it by running `cargo tauri dev` or with:

```bash
cd src-tauri && UPDATE_BINDINGS=1 cargo test bindings_are_current
```

`cargo test` fails while the committed bindings are out of date.

### Testing

```bash
# Rust tests and lints (CI treats clippy warnings as errors)
cd src-tauri && cargo test
cd src-tauri && cargo clippy --all-targets -- -D warnings

# Frontend tests (Vitest)
cd ui && npm test
```

## Tech Stack

- **Backend:** Rust, Tauri 2, Axum, SQLite (via rusqlite)
- **Frontend:** TypeScript, React 19, Vite, vanilla CSS
- **IPC:** Typed Tauri `invoke()` calls and events generated by tauri-specta into `ui/src/bindings.ts`
