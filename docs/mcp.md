# Connecting AI tools

The app has a built-in MCP server. It lets an AI tool on your computer, such as Claude Code, look at your OAuth servers, client configurations and recent results, and help explain problems. If you allow it, the tool can also change things and run logins.

It is off until you turn it on, and read-only until you allow more.

**Do not confuse it with the `/mcp` endpoint of your OAuth servers.** They share only the protocol:

| | MCP server for AI tools (this page) | `/mcp` on an OAuth server |
| --- | --- | --- |
| Purpose | Lets an AI tool use this app | A test target for MCP clients that log in with OAuth |
| Turned on in | The app's settings menu | Each server's settings |
| Address | `http://127.0.0.1:5767/mcp` | `http://localhost:<server port>/mcp`, or under the server's public URL |
| Access | An access key from the app | An OAuth access token |
| Tools | The app's servers, configurations and results | `whoami` and `echo` |

## Turn it on

1. Open the settings menu (top right) and turn on **MCP server for AI tools**.
2. Wait for **Running on port 5767**.
3. Copy the setup command. It holds the access key, which is shown **only now**.

## Connect Claude Code

Run the copied command in a terminal. It looks like this:

```bash
claude mcp add --transport http oauth-diag-tool http://127.0.0.1:5767/mcp --header "Authorization: Bearer <access key>"
```

This adds the server for the project folder you run it in. Add `--scope user` after `claude mcp add` to use it in all your projects. In Claude Code, `/mcp` shows whether it is connected.

To use a new key or port, first remove the old entry, then run the new command:

```bash
claude mcp remove oauth-diag-tool
```

## Connect another MCP client

Any client works if it runs on this computer, supports Streamable HTTP, and lets you set a header:

- URL: `http://127.0.0.1:5767/mcp`
- Header: `Authorization: Bearer <access key>`

Many clients use a file like this one, which Claude Code also reads as `.mcp.json`. Here the key comes from the environment variable `ODT_KEY`, so it is not in the file:

```json
{
  "mcpServers": {
    "oauth-diag-tool": {
      "type": "http",
      "url": "http://127.0.0.1:5767/mcp",
      "headers": { "Authorization": "Bearer ${ODT_KEY}" }
    }
  }
}
```

Names in this file differ between tools, so check your tool's documentation. The client must not send an `Origin` header (see [Troubleshooting](#troubleshooting)).

## Read-only and full control

You choose the mode under **AI tools may** in the settings menu.

**Only look (read-only)** is the default. AI tools can see:

- Servers: names, URLs, settings, whether they run, the number of users, their clients without secrets (with whether each has public keys for client assertions, and its JWKS URL), and for an OpenID Provider the ids and algorithms of its published public keys.
- Client configurations: names, URLs, client IDs, scopes, how they authenticate (with the algorithm of a configuration's private key, never the key), and which parameters are sent. Extra parameter values are shown only for common harmless names such as `prompt`.
- The newest results of logins, refreshes, resource calls, introspections, MCP probes, document checks, token checks, discovery and registration. This includes what outside servers answered. Results are gone when the app closes.
- What a configuration's newest access token says about how it is used (`inspect_token`). The app decodes it locally and sends nothing; see [Token claims](#token-claims).
- The help texts of the app's fields.

**Also change things (full control)** adds:

- Create and change local servers, add clients to them, start, stop and restart them, and rotate the signing keys of a running OpenID Provider. The old keys stay published until the tokens they signed expire.
- Create and change client configurations.
- Run logins, refreshes, resource calls, introspections, MCP probes, document checks, token checks and discovery, and cancel logins they started. A token check (`verify_token`) checks a configuration's newest access token against the keys its issuer publishes. The token itself is never sent or shown. Introspection (`introspect_token`) sends that token to the configuration's introspection URL and shows the answer under the same claim rule as `inspect_token`.

Switching back to read-only takes effect at once. It cancels what AI tools are running and everything that waits for you, and forgets what you approved.

A login or test that an AI tool runs appears on the configuration's card, with its result. You can stop a login there with **Cancel**. Only one browser login runs at a time, whoever started it.

## What waits for your approval

Some requests wait until you decide in the app. The dialog shows what would happen, with the address in large type.

Changes that wait:

- Sending a saved secret or token to a new URL, or sending it where it was held back before. A configuration's private key counts as a saved secret, because the client assertions it signs prove the client's identity. An AI tool can avoid the wait by clearing the saved values, which removes the private key too.
- Changing the URLs or grant type of a configuration you sign in with, if you made or edited it.
- Copying a local server's client secret into a configuration with URLs outside that server.
- Setting a server's public URL, redirect URL override or allowed client ID hosts, changing anything on a server that has a public URL (rotating its keys included), and starting a server so that its public URL becomes reachable.
- Creating a server on a port that your saved configurations already send requests to.

Logins and tests that wait:

- **Every** login that opens your browser. Sign in only if you expected it.
- The first token request, refresh, resource call, introspection, MCP probe or document check of a configuration. You are asked once for each kind, and again if the configuration changes.
- Discovery or a token check at a new address, including each new address it is pointed to on the way, such as where the issuer publishes its keys. Both carry nothing saved, so an address approved for one is approved for the other.

Requests that go only to a running local server of this app usually do not wait. Browser logins always do. The dialog says when an address is on your own network or computer.

At most three requests wait at once, for five minutes each. An approval covers exactly what is shown. If the settings changed in the meantime, it is refused. Approvals are forgotten when you replace the key, leave full control, turn the server off, or close the app.

## What AI tools can never do

- Read client secrets, tokens, authorization codes, passwords, user data, signing keys or a configuration's private key. Credentials and unknown query values in URLs are hidden too.
- Delete servers, clients, users, configurations or results. In full control they can clear a configuration's saved secrets and tokens.
- Approve their own requests, or cancel a login you started.
- Register a client at an OAuth server.
- Set a configuration's introspection URL. It comes from you, from pulled metadata, or from copying a local server's client.
- Set the public keys or JWKS URL of a local server's client.
- Choose `client_secret_jwt` or `private_key_jwt` for a configuration, change the audience of its client assertions, or generate or import its private key.
- See who a token is about. See [Token claims](#token-claims).
- Change the access mode, the key or the port of this MCP server.
- Reach link-local and cloud metadata addresses such as `169.254.169.254`, or the app's own ports for logins and AI tools.
- See or clear the list of recent AI activity.

## Token claims

Tokens from real identity providers carry details about real people, so `inspect_token` and `introspect_token` show values only for claims that say how a token is used: `iss`, `aud`, `exp`, `iat`, `nbf`, `scope`, `client_id`, `azp`, `jti`, `token_type` and `active`, and `alg`, `kid` and `typ` in the header. Every other claim, such as `sub`, `username` or `email`, keeps its name, its JSON type and its length, and its value becomes a placeholder such as `value-1`. Equal values share a placeholder within one answer, but the numbering starts again in every answer. When a hidden value equals something the AI tool can already see, such as the configuration's client ID, the placeholder says so with `sameAs`. The signature is never shown, and shown values still pass through the secret filter.

`inspect_token` does not check the signature, so the claims may be forged; `verify_token` checks it. An encrypted or opaque token cannot be decoded, and the answer points to introspection instead. An introspection answer that is not a JSON object is hidden whole; error answers are shown as they are.

## See what AI tools did

**Recent AI activity** at the bottom of the settings menu lists the newest 50 calls: when, which tool, how it ended, and the server or configuration involved. **Failed** also covers calls the app refused. What the tool sent or received is not kept. Repeated questions about the status of an approval or login are counted in one line.

A dot on the settings button means an AI tool was active in the last minute.

The list is kept in memory. It stays when you replace the key or turn the server off, and is lost when the app closes. **Clear** empties only the list. It cancels nothing and takes back no approval.

## Example prompts

Read-only:

- "Use oauth-diag-tool to find out why the last login of 'Staging' failed."
- "Compare the 'Staging' and 'Production' configurations and list the differences."
- "Which local servers need a restart, and why?"

Full control:

- "Create a local server with a client and a client credentials configuration for it, start the server, and log in."
- "Refresh the token of 'Staging', call its resource, and explain the answer."
- "Find the login metadata for https://example.com/mcp."
- "Rotate the keys of my local OpenID server and check that the token of 'Staging' still verifies."

## Keep the key safe

Anyone on your computer who has the key can use the server in the mode you chose.

- The app stores only a hash of the key, but your AI tool needs the key itself. Claude Code keeps it as plain text in `~/.claude.json`, and the setup command stays in your shell history.
- Do not put the key into a file you commit or share, such as a project's `.mcp.json`. Use an environment variable there if your tool supports it.
- If the key may have leaked, choose **Replace key**. The old key stops working at once. Then look at **Recent AI activity**.
- Turn the server off, or go back to read-only, when you do not need it.

Text from outside servers can try to mislead an AI tool. The app labels it as untrusted, but the AI tool decides what to do with it. Read every approval before you accept it.

## Troubleshooting

| Problem | Cause and fix |
| --- | --- |
| "Port 5767 is already in use" | Another program, or a second copy of this app, uses the port. Close it and choose **Try again**, or save another port and set up your AI tools again. |
| 401, or the client wants to start an OAuth login | The key is missing or wrong. This server has no OAuth login. Check the header, or replace the key. |
| The key is lost | It cannot be shown again. Choose **Replace key**, then set up your AI tools again. |
| 403 "Requests from web pages are not allowed" | The client sent an `Origin` header. Browser-based tools do this and are not supported. |
| 403 "This host name is not allowed" | Use `127.0.0.1` or `localhost` with the right port. Other names, `[::1]` and most proxies are refused. |
| 404 or 405 | The address must end in `/mcp`. Only POST is supported: there is no event stream. |
| Tools are missing after switching the mode | The server does not announce the switch. Reconnect: in Claude Code, `/mcp`, then **Reconnect**. In another tool, restart it. |
| "The app is in read-only mode" | Only you can allow changes, in the settings menu. |
| A remote or cloud AI tool cannot connect | The server listens on 127.0.0.1 only, so the tool must run on this computer. Do not expose the port through a tunnel. |
| It worked before and cannot connect now | The app must be open, with the server turned on. |

## Known limits

- Hiding works on known secrets, names and typical shapes. A secret that looks like ordinary text, such as a short password repeated in an error message or a token inside a URL path, can still be visible.
- There is one key for all AI tools, so the app cannot tell them apart.
- Recent AI activity holds 50 calls. A busy tool pushes older ones out.
- Answers are cut at 100 KB, and requests over 64 KB are refused.
- Connections close after five minutes at most. Clients then open a new one.
