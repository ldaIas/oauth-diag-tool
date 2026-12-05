# Changelog

## [Unreleased]
- Add the OpenID Connect UserInfo endpoint and list `scopes_supported` in an OpenID Provider's discovery document [PR](https://github.com/ldaIas/oauth-diag-tool/pull/55)
- Accept client assertions on servers: `client_secret_jwt` with the client's secret and `private_key_jwt` with RSA, P-256 or ML-DSA keys from a JWKS or JWKS URL, for manual, registered and metadata-document clients [PR](https://github.com/ldaIas/oauth-diag-tool/pull/57)
- Sign client assertions from client configs: `client_secret_jwt`, and `private_key_jwt` with RS256 or ML-DSA-65 keys generated in the app or imported as PEM, sent with registration, metadata documents and a local JWKS URL [PR](https://github.com/ldaIas/oauth-diag-tool/pull/58)

## [0.2.0] - 2026-12-04
- Name the problem when a 401 challenge's `resource_metadata` is not an absolute http(s) URL, instead of showing "builder error" [PR](https://github.com/ldaIas/oauth-diag-tool/pull/39)
- Add a settings menu in the header with a light mode switch [PR](https://github.com/ldaIas/oauth-diag-tool/pull/41)
- Shared client operations, redacted in-memory results and access tokens in the backend, as groundwork for an in-app MCP server [PR](https://github.com/ldaIas/oauth-diag-tool/pull/42)
- Add a read-only MCP server, turned on in the settings menu, so AI tools can look at servers, configs and recent results with secrets hidden [PR](https://github.com/ldaIas/oauth-diag-tool/pull/43)
- Add a full control mode to the MCP server, so AI tools can change configs and servers, with risky changes approved in the app [PR](https://github.com/ldaIas/oauth-diag-tool/pull/44)
- Let AI tools in full control run logins and tests, with browser logins and new addresses approved in the app [PR](https://github.com/ldaIas/oauth-diag-tool/pull/45)
- Show recent AI activity in the settings menu and add a setup guide for AI tools [PR](https://github.com/ldaIas/oauth-diag-tool/pull/46)
- Add a request log that shows the OAuth requests the app sends and receives as a text timeline, grouped into flows, with secrets hidden [PR](https://github.com/ldaIas/oauth-diag-tool/pull/48)
- Add a sequence diagram view to the request log, with a Mermaid export [PR](https://github.com/ldaIas/oauth-diag-tool/pull/49)
- Update dependencies to clear security advisories (rustls, webpki, SQLite and others); move to Tauri 2.13 and require Rust 1.94 [PR](https://github.com/ldaIas/oauth-diag-tool/pull/50)
- Add an OpenID Connect setting so a server signs with RS256, ML-DSA-65 or both and publishes a JWKS, with per-client signing algorithms, key rotation, a Verify Token check and AI tools for both [PR](https://github.com/ldaIas/oauth-diag-tool/pull/52)
- Add token introspection (RFC 7662): `POST /introspect` on servers behind a setting, an Introspect button on client configs, and AI tools that inspect and introspect tokens with identifying claims hidden [PR](https://github.com/ldaIas/oauth-diag-tool/pull/53)
- Fix the local login start page so an authorization URL from a server's metadata can no longer run script in the browser, and refuse non-web authorization URLs [Advisory](https://github.com/ldaIas/oauth-diag-tool/security/advisories/GHSA-6p93-5whg-5f3r)
- Limit request sizes, registered clients, users created from the login page, and in-memory codes, tokens and cached documents on OAuth servers, and reload the server list once for a burst of registrations [Advisory](https://github.com/ldaIas/oauth-diag-tool/security/advisories/GHSA-jfvv-m3pj-wp8h)
- Fix servers with a public URL fetching client metadata documents from this computer or private networks: they now refuse those hosts unless listed under a new Allowed client ID hosts setting, and never fetch from link-local or metadata addresses [Advisory](https://github.com/ldaIas/oauth-diag-tool/security/advisories/GHSA-gc62-vqw7-m9fg)

## [0.1.2] - 2026-11-18
- Add a per-server Public URL that replaces the loopback issuer in metadata, challenges and tokens, so a server can be used through a tunnel [PR](https://github.com/ldaIas/oauth-diag-tool/pull/31)

## [0.1.1] - 2026-11-17
- Fix the release build running from the wrong frontend directory. The v0.1.0 tag produced no release, so this is the first release with the 0.1.0 changes [PR](https://github.com/ldaIas/oauth-diag-tool/pull/30)

## [0.1.0] - 2026-11-17
- Replace the Elm frontend with TypeScript + React, using tauri-specta generated bindings; Tauri 2.12.5 [PR](https://github.com/ldaIas/oauth-diag-tool/pull/16)
- Add user-based access to OAuth servers [PR](https://github.com/ldaIas/oauth-diag-tool/pull/17)
  - Servers can have users (username, password, user data). Users can be added, edited (password, user data), and deleted from the server card, and created from the OAuth login page
  - New server setting "User-based access". When on, `/authorize` shows a login page (sign in or create a user) instead of the consent page; when off, the consent flow is unchanged. Takes effect on server restart. Users are kept when the setting is turned off
  - User data defaults to `example data for user <username>`
  - `GET /resource` responses include `username` and `userData` (null when the token has no user, e.g. client_credentials). With user-based access on, the response contains only those two fields and no token claims. Access tokens carry a `username` claim, and refresh keeps it
  - The Resource section shows the last user
- Add copy and decode actions to the access token in client responses [PR](https://github.com/ldaIas/oauth-diag-tool/pull/18)
- Collapse server and client config cards to a name row, add list search, and fail the authorization code flow when the browser closes [PR](https://github.com/ldaIas/oauth-diag-tool/pull/19)
- Show metadata fetch errors on the client config form and add a Pull Now button for authorization server metadata [PR](https://github.com/ldaIas/oauth-diag-tool/pull/20)
- Serve RFC 8414 authorization server metadata at `/.well-known/oauth-authorization-server` and build the metadata URL per RFC 8414 §3 [PR](https://github.com/ldaIas/oauth-diag-tool/pull/21)
- Add feature-pr skill documenting the draft PR -> changelog flow [PR](https://github.com/ldaIas/oauth-diag-tool/pull/22)
- Add release skill covering the version bump, tag, Release workflow, and publishing the draft release [PR](https://github.com/ldaIas/oauth-diag-tool/pull/23)
- Add ⓘ help icons with hover text to server and client config fields, with the text kept in `ui/src/help/en.json` [PR](https://github.com/ldaIas/oauth-diag-tool/pull/24)
- Add a landing page with OS-specific downloads and a manual Cloudflare Pages deploy workflow [PR](https://github.com/ldaIas/oauth-diag-tool/pull/25)
- Add MCP authorization: discovery from resource and MCP URLs, CIMD and DCR client registration on both sides, and an optional MCP endpoint on servers [PR](https://github.com/ldaIas/oauth-diag-tool/pull/26)
- Fix usability problems in server and client flows: working local client metadata defaults, restart-needed state, form validation, clearer stopped-server and restart errors, and delete confirmations [PR](https://github.com/ldaIas/oauth-diag-tool/pull/27)
- Fix grammar in the client registration message [PR](https://github.com/ldaIas/oauth-diag-tool/pull/28)

## [0.0.6] -2026-04-22
- Fix tauri updater to allow auto updates [PR](https://github.com/ldaIas/oauth-diag-tool/pull/15)

## [0.0.5] - 2026-04-22
- Add debug statements for the auto updater [PR](https://github.com/ldaIas/oauth-diag-tool/pull/14)

## [0.0.4] - 2026-04-22
- Bump version as it was missed in last update [PR](https://github.com/ldaIas/oauth-diag-tool/pull/13)

## [0.0.3] - 2026-04-21
- Main add refresh token flow + optimize elm output [PR](https://github.com/ldaIas/oauth-diag-tool/pull/11)


## [0.0.2] - 2026-04-15
- Main tauri.conf.json Config update [PR](https://github.com/ldaIas/oauth-diag-tool/pull/1)
  - **BREAKING CHANGE** - Users will need to re-add clients and servers due to change in application data directory
- Main - Add authorization server metadata call to oauth clients [PR](https://github.com/ldaIas/oauth-diag-tool/pull/2)
- Main OAuth Server Overrides (redirect, access & refresh expiry) [PR](https://github.com/ldaIas/oauth-diag-tool/pull/4)
- UI Label update [PR](https://github.com/ldaIas/oauth-diag-tool/pull/6)
- Prepare for auto-update of application [PR](https://github.com/ldaIas/oauth-diag-tool/pull/7)
- Resource endpoint and token validation [PR](https://github.com/ldaIas/oauth-diag-tool/pull/9)

## [0.0.1] - 2026-04-13
### Added
- Initial release
- OAuth servers support client credentials
- Oauth clients support auth code and client credentials
- Multiple auth server and client configurations