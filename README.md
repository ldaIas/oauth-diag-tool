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
- Client authentication supports both `client_secret_post` and `client_secret_basic`.
- Access tokens are JWTs signed with a per-server HMAC-SHA256 key. Refresh tokens are issued when the requested scope includes `offline_access`.
- Token expiries and a redirect URL override are configurable per server in its settings.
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

### Connecting AI Tools

The app has a built-in MCP server that lets AI tools on your computer, such as Claude Code, look at your setup and help explain problems, for example why a login failed. It is off by default. Once on, AI tools can only look, unless you choose **full control**.

**Turning it on:**
1. Open the settings menu (top right) and turn on **MCP server for AI tools**.
2. Choose **Copy setup command** and run it in a terminal. It looks like this:

   ```bash
   claude mcp add --transport http oauth-diag-tool http://127.0.0.1:5767/mcp --header "Authorization: Bearer <access key>"
   ```

The access key is shown only once; the app stores just a hash of it. If you lose it, use **Replace key**, which also stops the old key from working, then run `claude mcp remove oauth-diag-tool` and the new command. The key stays in your shell history and in the AI tool's settings, so treat both as private.

Other MCP clients can connect to the same URL with the same `Authorization` header. The port can be changed in the settings menu. If another program is using it, the menu says so.

**What AI tools can see:**
- Servers: names, URLs, settings, whether they are running, the number of users, and their clients without secrets.
- Client configurations: names, URLs, client IDs, scopes, and which parameters are sent. Extra parameter values are shown only for common harmless names such as `prompt`.
- The newest results of logins, refreshes, resource calls, MCP probes, document checks, discovery, and registration, kept in memory until the app closes. This includes what outside servers sent back.

**Full control:** in the settings menu you can let AI tools also change and run things. They can then create and change client configurations and local servers, add clients to local servers, start, stop and restart those servers, and run logins, token refreshes, resource calls, MCP probes, document checks and discovery. You can switch back to read-only at any time. It takes effect at once, cancels any login or test an AI tool started, and forgets what you approved. After switching, reconnect the AI tool if it does not notice its new tools.

Some things wait until you approve them in the app:
- Changes that could send a saved secret or token to a new URL, or send it where it was not sent before. An AI tool can avoid the wait by clearing the saved values instead.
- Changes to the URLs of a configuration you sign in with, or to the grant type, if you made or edited that configuration.
- Copying a local server's client secret into a configuration with URLs outside that server.
- Setting a server's public URL or redirect URL override, changing any setting of a server that has a public URL, and starting a server in a way that newly exposes its public URL.
- Creating a server on a local port that your saved configurations already send requests to.

- Every login that opens your browser. Sign in only if you expected it.
- Sending anything to a place for the first time: a token request, refresh, resource call, MCP probe or document check. The app asks once for each configuration and kind of request, and says which saved values are sent. It asks again when the configuration changes, the key is replaced, full control is switched off, the MCP server is turned off, or the app restarts.
- Discovery at a new address, including every address it is pointed to on the way. Nothing is sent there before you approve.

Requests that go only to a running local server of this app do not wait. Addresses on your own network or computer are pointed out. Link-local and cloud metadata addresses, such as 169.254.169.254, and the app's own ports for logins and AI tools can never be used.

The app shows what would happen, with the address in large type. At most three requests wait at once, each for five minutes. An approval covers exactly what is shown. If the settings changed in the meantime, it is refused. Approving and denying is possible only in the app.

**What they cannot see or do:**
- Client secrets, tokens, authorization codes, passwords, user data, the app's server users, and signing keys. Credentials and unknown query values in URLs are hidden too.
- They cannot delete anything or register clients, and they cannot cancel a login you started. In read-only mode they cannot change or run anything at all.

A login or test that an AI tool runs shows up on the configuration's card. Its result appears there too, and you can cancel a running login with **Cancel**. Only one browser login runs at a time, whoever started it.

Hiding works on known secrets, names, and typical shapes. Something secret that looks like ordinary text, such as a short password repeated in an error message or a token inside a URL path, can still be visible. Text from outside servers could also try to mislead an AI tool, so it is labelled as untrusted.

The server listens on 127.0.0.1 only, requires the key for every request, and refuses requests from web pages.

## Development Setup

### Prerequisites

- **Rust** (1.85+) — [rustup.rs](https://rustup.rs)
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
