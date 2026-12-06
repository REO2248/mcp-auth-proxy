# MCP Auth Proxy

**One Worker. Any compatible remote MCP.** · [日本語](README.ja.md)

A Cloudflare Worker that lets web MCP clients that require OAuth (ChatGPT, Gemini App, Claude Web, …) use a remote MCP server that is only protected by static HTTP headers (Bearer token, Basic, API key, Cloudflare Access service token).

- No per-server configuration, redeploy or pre-registration. Add `https://<worker>/mcp` to your client, then enter the upstream URL and its headers on the OAuth authorization page.
- Upstream URLs and credentials are never stored: they are encrypted into the tokens the client holds. Normal MCP traffic does not touch storage at all.
- Only the minimum OAuth control state (single-use codes, refresh families, dynamic registrations) lives in a SQLite Durable Object of the same deployment.

> [!WARNING]
> **Experimental.** Implemented and covered by automated tests in a local Workers runtime (workerd) with mock upstreams. It has **not** been verified with real MCP clients or on a production Cloudflare account, and it has **not** had an independent security audit. Do not read this as a claim of verified security or compatibility.
>
> Not yet verified (checklist: [docs/verification.md](docs/verification.md), tracked in issues #9 and #14):
> - Connecting, refreshing and re-authorizing from ChatGPT, Gemini App and Claude Web (especially Gemini with rotating refresh tokens).
> - **Deploying**: the Deploy button (whether it accepts an empty `ADMIN_SECRET` field, and whether its first build creates `TOKEN_KEY` as designed), `npm run deploy` against a real account, Workers Builds permissions and Worker-name overrides.
> - **Free plan**: CPU time per request (10 ms limit), whether the Rate Limiting binding is available.
> - **Cloudflare Access**: protecting only the `/authorize` path on a `workers.dev` host name.
> - **Egress / SSRF**: that a public name resolving to a private IP cannot be reached from Workers. Until this is confirmed, set `UPSTREAM_HOST_ALLOWLIST`.
> - Production behaviour of compressed upstream responses and client disconnects; real browsers and assistive technology on the authorization page.

Specification (Japanese): [SPEC.md](SPEC.md).

## How it works

```
MCP client ──OAuth──▶ Worker (authorization server: /authorize /token /register /revoke)
     │                    │  upstream URL + headers encrypted (JWE, A256GCM) into the client's tokens
     └──Bearer──▶ Worker /mcp ─┴─ decrypt → validate → forward over HTTPS with only the upstream headers ──▶ upstream MCP
```

## Deploy

You choose at most one value, the optional admin password. The token encryption key (`TOKEN_KEY`) is created for you.

### 1. Choose an admin password (optional)

`ADMIN_SECRET` is the password typed on the authorization page to approve each connection. It can be **any text**: any length, any characters including Unicode. It is compared exactly as stored, with no trimming or Unicode normalization. The one exception is a line break (CR or LF): a browser password field cannot send one, so the Worker reports that value as misconfigured.

- **With a password** (recommended): a long random value from a password manager is safest. Nothing enforces strength and there is no lockout, so a short or guessable password can be guessed, especially without the optional [rate limiter](#rate-limiting-optional). A weak value is accepted, but it is not a security guarantee.
- **Without a password** (empty or unset): the authorization page skips the admin check, but each connection still needs an explicit approval in the browser. **Anyone who finds your Worker URL can then create connections through it.** They cannot see your existing connections or their credentials. They can, however, use your Worker as a public proxy to any HTTPS MCP server that passes the URL checks. That uses your Workers quota, reaches upstreams from Cloudflare addresses under your account, and may break Cloudflare's or the upstream's terms. Prefer this only for short tests, or combine it with `UPSTREAM_HOST_ALLOWLIST`, the rate limiter or [Cloudflare Access](#cloudflare-access-optional).
- **Do not use `TOKEN_KEY` as the password.** It is not refused, but anyone who sees the password (shoulder surfing, a synced password manager, a phishing page) could then decrypt and forge every token.
- **Change or remove it later**:
  - Set or change it with `npx wrangler secret put ADMIN_SECRET`, or in the dashboard (Worker → Settings → Variables and Secrets).
  - To remove it, delete the secret there or run `npx wrangler secret delete ADMIN_SECRET`.
  - A change voids authorization pages that are open at that moment. Existing connections keep working.

### 2a. Deploy to Cloudflare button

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/REO2248/mcp-auth-proxy)

The button creates the Worker and its Durable Object and builds it with Workers Builds. It asks only for `ADMIN_SECRET`, read from [`.dev.vars.example`](.dev.vars.example) with the description in `package.json`, and pre-fills the deploy command `npm run deploy`, which creates `TOKEN_KEY` (see below). Keep that command.

**Not verified yet**:
- Whether the form accepts an empty field. If it does not, either enter a password, or enter any value and delete the `ADMIN_SECRET` secret afterwards.
- Whether the build's API token can list secrets.
- How the build names the Worker.

If the button fails, use the CLI below.

### 2b. CLI

```sh
git clone https://github.com/REO2248/mcp-auth-proxy.git
cd mcp-auth-proxy
npm ci
npx wrangler login
npm run deploy                        # the first deploy also creates TOKEN_KEY
npx wrangler secret put ADMIN_SECRET  # optional; paste interactively (stays out of shell history)
```

Use `npm run deploy`, not a bare `npx wrangler deploy`: for a new Worker, the bare command deploys without `TOKEN_KEY` and the Worker stays on its setup page.

### How TOKEN_KEY is created

`TOKEN_KEY` encrypts every token and authorization page. `npm run deploy` ([`scripts/deploy.mjs`](scripts/deploy.mjs)) first asks `wrangler secret list` which secret **names** the target Worker has. It never reads a value. It asks about the same Worker the deploy goes to, using the Workers Builds name override when one is set. Then:

| The target Worker… | What happens |
|---|---|
| has `TOKEN_KEY` | A normal deploy. All existing secrets are kept; the key is never read or replaced. |
| does not exist, or has neither `TOKEN_KEY` nor `TOKEN_KEY_PROVISIONED` | 32 bytes from Node's CSPRNG are uploaded with the marker `TOKEN_KEY_PROVISIONED` through `wrangler deploy --secrets-file`. The file is temporary and deleted right afterwards. It is created with mode `0600` (readable only by you) on Linux and macOS; on Windows that mode has no effect and the file is protected by your user's `%TEMP%` folder permissions instead. The value never appears in arguments, logs, the repository or the build output. |
| has `TOKEN_KEY_PROVISIONED` but no `TOKEN_KEY` | The key was lost. Nothing is deployed and the script prints the recovery steps (below). It never silently creates a new key. |
| cannot be checked (not signed in, missing permission, network error, unexpected output, extra flags or `CLOUDFLARE_ENV`) | Nothing is deployed and nothing is generated. |

- Keep the `TOKEN_KEY_PROVISIONED` secret: it is only a marker (value `1`).
- The script needs no permission beyond deploying. According to Cloudflare's documentation, the tokens from `wrangler login` and from Workers Builds include Workers Scripts (edit), which covers listing secrets. This is not verified on a real account.
- Known limit: two *first* deploys of one Worker started at the same moment can each create a key. The last one wins, and tokens issued in between stop working (reconnect). Later deploys never generate a key.

**Setting TOKEN_KEY by hand**: use this for custom flags or environments, or if you prefer to manage the key yourself. Create 32 random bytes as base64url (43 characters):

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
# or
openssl rand -base64 32 | tr '+/' '-_' | tr -d '='
```

Then set it as a secret:
- on an existing Worker, with `npx wrangler secret put TOKEN_KEY` or in the dashboard;
- on a new Worker, put it in a secrets file and run `npx wrangler deploy --secrets-file <file>`.

The Worker's setup page also has a **Generate** button that creates a value in your browser. `npm run deploy` respects a `TOKEN_KEY` you set and never replaces it.

**Recovering TOKEN_KEY**: if `TOKEN_KEY` was deleted on a Worker that already worked, either:
- restore the original value with `npx wrangler secret put TOKEN_KEY`, or
- start over with a new key, which makes every client reconnect: run `npx wrangler secret delete TOKEN_KEY_PROVISIONED`, then `npm run deploy`.

To rotate the key on purpose, set a new value with `npx wrangler secret put TOKEN_KEY`. That too signs every client out.

**Upgrading from 1.1**:
- Your `TOKEN_KEY` and connections are kept. The first `npm run deploy` only adds `TOKEN_KEY_PROVISIONED`.
- One meaning changed: with `AUTH_MODE=secret` (the default), an empty or missing `ADMIN_SECRET` used to disable the Worker. It now means "no admin password" (see above).

### Updating an existing deployment

Settings are kept on update: secrets (`TOKEN_KEY`, `ADMIN_SECRET`, `TOKEN_KEY_PROVISIONED`) are never touched by a deploy, and since 1.2.1 `wrangler.jsonc` sets `keep_vars: true` and no `vars`, so dashboard variables (`AUTH_MODE`, `PUBLIC_ORIGIN`, `UPSTREAM_HOST_ALLOWLIST`) are kept too.

**Created with the Deploy button**: the button copied this repository into your GitHub account and connected the copy to Workers Builds, so every push to the copy redeploys your Worker with `npm run deploy`. To take a new version, merge this repository into your copy and push:

```sh
git clone https://github.com/<you>/<your-copy>.git && cd <your-copy>
git remote add upstream https://github.com/REO2248/mcp-auth-proxy.git
git fetch upstream
git merge upstream/main   # if Git reports "unrelated histories": git merge --allow-unrelated-histories upstream/main
git push                  # Workers Builds deploys it
```

If you never changed the copy and the merge reports conflicts, take this repository's version of each file (`git checkout --theirs -- . && git add -A && git commit`). Whether the button's copy shares history with this repository is not verified; the commands above work either way. Alternatively, apply the changed files through GitHub's web editor.

**Created with the CLI**: `git pull`, then `npm ci` and `npm run deploy`.

**After updating from 1.2.0 or earlier**: those versions set `AUTH_MODE` in `wrangler.jsonc` without `keep_vars`, so every deploy reset `AUTH_MODE` to `secret` and removed other dashboard variables. Open Worker → Settings → Variables and Secrets and add back any variable you had set (for example `AUTH_MODE=access`). If you rely on Access and `ADMIN_SECRET` is empty, check this first: until `AUTH_MODE=access` is back, the authorization page has no password.

### 3. Check the setup

`https://<worker>.<account>.workers.dev/healthz` returns `ok` when configured. Otherwise it returns `503 misconfigured: …` naming the settings to fix (never their values), and every endpoint except `/healthz` and the setup page stays disabled (fail closed).

### Free plan

Workers Free allows 100,000 requests per day and 10 ms CPU per request; SQLite Durable Objects are available on Free with 100,000 requests per day (Cloudflare documentation, December 2026). MCP calls count as Worker requests but do not use the Durable Object. Intended for personal and small-team use.

## Connect a client

1. Open `https://<worker>/` and copy the MCP URL (`https://<worker>/mcp`).
2. Add it to your client as a custom connector / remote MCP server.
3. The client opens the authorization page. Check where you will be sent back to, enter the admin password if one is set, enter the upstream MCP URL, choose its authentication (none, Bearer or Basic) and add any extra headers (Access service token, API-key headers), then approve.
   - Clients that identify themselves with a Client ID Metadata Document (ChatGPT, Claude) get two steps: step 1 checks the client (and the password, if set); the upstream URL and credentials are asked on step 2.
   - There is nothing to enter on the home page (`/`): the settings only appear once the client opens the authorization page.

**Labels.** To keep several connections apart, use `https://<worker>/mcp/<label>` (letters, digits, `-` and `_`, up to 4 segments). A label is only a name: it never selects the upstream. Some clients only use the root discovery documents; if a labelled URL fails, use `/mcp`.

**Reconnecting.** When upstream credentials change or expire, the server key was rotated, or the client asks to sign in again: remove the connector in the client and add it again.

### Client notes

From official documentation (December 2026). **Not verified with the real clients.**

| Client | Registration | Callback | Notes |
|---|---|---|---|
| ChatGPT | Client ID Metadata Document (`https://chatgpt.com/oauth/client.json`) preferred, DCR supported | `https://chatgpt.com/connector_platform_oauth_redirect` | Cannot send API keys directly, so this proxy is needed. The proxy uses the `none` token-endpoint method the document offers. |
| Gemini App | DCR (`registration_endpoint` required) or manually entered client details | `https://oauth-redirect.googleusercontent.com/r/...` | Google's developer documentation mentions not rotating refresh tokens; behaviour with this proxy's rotation is unverified (SPEC §8). |
| Claude Web | CIMD / DCR / own client | `https://claude.ai/api/mcp/auth_callback` | If you can set an API key or custom header directly, you may not need this proxy. |

### What the authorization page tells you — and what it doesn't

- It shows the host you return to, the exact redirect URI, the client ID, the self-declared name and the MCP URL (resource).
- **Dynamic registration**: anyone can register a client; the name is self-declared.
- **Client ID Metadata Document ("Metadata checked")**: the document at the client ID URL lists this redirect URI. That shows whoever runs that URL accepts this callback — **it does not prove who the operator is.**
- After you approve, the AI in that client can call the upstream with the credentials you entered until the tokens expire or you remove the connection. Give upstream credentials the least privilege that works.
- If you make a mistake, the page keeps only the authentication choice and the Access service token checkbox; the URL, header names and every secret are cleared and must be entered again (any of them may contain a secret). Nothing you typed is sent back to the browser or stored.
- Credentials are used exactly as typed. A Bearer token, header value or service token that starts or ends with a space or line break is reported as an error instead of being trimmed silently (HTTP would drop that whitespace). The Basic user name and password are sent byte for byte as UTF-8, spaces included.

## Cloudflare Access (optional)

The default protection is `ADMIN_SECRET` (or none, if it is empty). Alternatively, protect the authorization page with Cloudflare Access identities:

1. In Zero Trust → Access → Applications, create a self-hosted application for **only** the path `<worker>.<account>.workers.dev/authorize`. Do not protect `/token`, `/register`, `/revoke`, `/.well-known` or `/mcp` (clients would hit the Access login page).
2. In the dashboard (Worker → Settings → Variables and Secrets), add the text variable `AUTH_MODE` with the value `access`. Do **not** add a `vars` block to `wrangler.jsonc`: values there override the dashboard on every deploy. `ADMIN_SECRET` is ignored in Access mode, and Access mode never falls back to "no password".
   - Recommended: also set `ADMIN_SECRET`. It is unused while `AUTH_MODE=access`, but if the variable is ever removed, the page asks for that password instead of becoming password-less.
3. The Worker reads the identity with `ctx.access.getIdentity()`, which only exists when Access authenticated the request. Without it, or if the identity changes during an authorization, every POST of the page (language switch and cancel included) answers 403 (fail closed). `Cf-Access-*` request headers are never trusted.
4. Connections approved earlier keep working when you switch modes or remove someone from Access: grants live in the clients' tokens (up to 90 days). To cut them off, revoke the upstream credential or rotate `TOKEN_KEY`.

Path-level Access on a `workers.dev` host name is not verified. If it does not work, attach a custom domain and pin it with `PUBLIC_ORIGIN`.

If the **upstream** is protected by Cloudflare Access, tick "Cloudflare Access service token" on the authorization page and enter the service token. No Zero Trust setup is needed on the proxy side.

## Configuration

| Name | Kind | Default | Meaning |
|---|---|---|---|
| `TOKEN_KEY` | Secret | created by `npm run deploy` | 32 random bytes, base64url (43 characters). The format check catches mistakes such as placeholders; it cannot measure entropy. |
| `TOKEN_KEY_PROVISIONED` | Secret | set by `npm run deploy` | Marker that the key was created once, so a lost key is reported instead of silently replaced. Not read by the Worker. |
| `ADMIN_SECRET` | Secret | none = no admin password | Any text, compared exactly (no trimming or normalization), up to the platform's secret size limit; no line breaks. Empty or unset: no admin password (see [Deploy](#1-choose-an-admin-password-optional)). |
| `AUTH_MODE` | Var | `secret` | `secret` or `access`. Any other value disables the Worker. |
| `PUBLIC_ORIGIN` | Var | none | e.g. `https://mcp.example.com`; any other host name gets 421. Applies to this proxy's own host, not to client metadata hosts. |
| `UPSTREAM_HOST_ALLOWLIST` | Var | none | e.g. `api.example.com,.tools.example.net` (a leading `.` matches subdomains). Invalid entries make the Worker fail closed. **Recommended** until the egress boundary is verified. |

Set variables (`Var`) in the dashboard: Worker → Settings → Variables and Secrets, type Text. Deploys keep them (`keep_vars: true` in `wrangler.jsonc`). For `wrangler dev`, put them in `.dev.vars`.

`UPSTREAM_HOST_ALLOWLIST` limits upstream servers only. Client ID Metadata Documents are fetched from the client's own host (for example `chatgpt.com`), so the allowlist does not apply to them; they get the same URL checks instead.

Lifetimes (access token 15 min, refresh idle 30 days, grant 90 days, code 120 s, authorization page 10 min, unused registration 7 days) and size limits are constants in `src/config.ts`.

### Rate limiting (optional)

If the Workers Rate Limiting binding is available to you, add to `wrangler.jsonc` (`period` is 10 or 60 seconds):

```jsonc
"ratelimits": [{ "name": "RATE_LIMITER", "namespace_id": "1001", "simple": { "limit": 30, "period": 60 } }]
```

It applies per client IP (as an HMAC, never stored raw) to `POST /authorize`, `/token`, `/register` and `/revoke`. Limits are approximate and per Cloudflare location, not global. Whether the binding works on the Free plan is not documented and not verified, so it is not enabled by default. Without it, size limits, TTLs and the fair admission of anonymous registrations still apply (pending registrations: 200 in total, 5 per IPv4 address or IPv6 /64; approved registrations are never evicted).

## Security model and limitations

- **What is verified**: only automated tests, all offline.
  - 149 tests run in local workerd with mock upstreams: OAuth flows, auth modes, replay handling, token schema and size limits, egress name checks, redirects, caching options, streaming, compression and UI escaping. Another 14 test the deploy script and `wrangler.jsonc` against a mocked wrangler.
  - Real browsers (Chromium, Firefox, WebKit and a mobile Chromium profile) run the authorization page against the built Worker in local workerd over HTTPS: password, no-password and (emulated) Access modes, DCR and CIMD, every authentication type, errors, language switch, back button, cancel, JavaScript off, cross-site and sandboxed submissions, and the whole chain through token exchange, MCP calls, refresh and revocation.
  - Nothing has been verified on production Cloudflare, with real Cloudflare Access or with real clients.
- **No admin password**: anyone who reaches the Worker can create connections and relay traffic through it (see [Deploy](#1-choose-an-admin-password-optional)). Existing connections stay private: their credentials live only inside the tokens their clients hold. The URL checks, size limits, registration admission, optional rate limiter and allowlist all still apply. Unauthenticated visitors can also make the Worker fetch a client's metadata document, one fetch per explicit "check" with the same URL checks. That is no more than the proxy itself allows.
- **Admin password strength**: whatever you set is accepted. A weak password is no real protection, because there is no lockout and rate limiting is optional and approximate.
- **Token contents**: access and refresh tokens carry the upstream URL and headers, encrypted. A stolen token works through the proxy until it expires. Whoever holds `TOKEN_KEY` can decrypt every token; there is no forward secrecy.
- **The AI uses upstream permissions**: the client's AI can act with the credentials you entered. Use least-privilege upstream credentials.
- **Revocation delay**: access tokens (15 min) are stateless and cannot be revoked individually; revocation stops refresh only. Streams also end at access-token expiry. In an emergency, revoke the upstream credential (most reliable) or rotate `TOKEN_KEY`.
- **Refresh**: public clients rotate on every refresh; presenting an old refresh token revokes the whole family. Concurrent or retried refreshes may therefore require re-authorization (fails safe).
- **Code replay**: a reused authorization code revokes its grant only if it is presented with the original issuer, client, redirect URI and PKCE verifier; other presentations are rejected without side effects.
- **Client metadata**: CIMD contents are checked once at authorization and fixed into the grant. Changing or withdrawing the document does not revoke existing grants.
- **Storage retention**: expired rows are ignored immediately and deleted by an alarm shortly after their deadline (codes and transactions) or within an hour (registrations, grants) — not at an exact instant. Deleted rows can remain in Durable Object point-in-time recovery for up to 30 days; encrypted code payloads there need both `TOKEN_KEY` and the code.
- **Egress / SSRF**: upstream and metadata URLs must be `https` on port 443 with a public DNS name; IP literals, localhost, special-use and internal names, userinfo and the proxy's own host are refused; redirects are never followed. Name checks cannot stop DNS rebinding or a public name that resolves to a private address; whether Cloudflare blocks such fetches is **unverified**, and `global_fetch_strictly_public` is not a private-network firewall. Use `UPSTREAM_HOST_ALLOWLIST`, do not give the admin password to untrusted people, and keep in mind that without a password anyone is "trusted".
- **Caching**: upstream and metadata fetches use `cache: "no-store"`, so Cloudflare's cache is bypassed for origins outside Cloudflare. Caches operated by the upstream itself (or cache rules of an upstream zone on Cloudflare) are outside the proxy's control.
- **Compression**: the proxy asks upstreams for identity encoding. If a body still arrives with `Content-Encoding`, gzip and deflate are decoded here, and the result (or a body the runtime already decoded) must be UTF-8 text from start to end; anything else, such as brotli bytes, is refused with `502 upstream_bad_response`.
- **Request size**: MCP request bodies over 16 MiB get `413`, whether or not `Content-Length` was sent.
- **Upstream behaviour** (for example an upstream echoing credentials in a response) is outside the protection.
- **Not supported**: loopback callbacks (CLI / native apps), the old HTTP+SSE transport, MCP version translation, upstream OAuth, mTLS.

## Troubleshooting

| Symptom | What to check |
|---|---|
| `/healthz` says `misconfigured: …` | Fix the named settings. `TOKEN_KEY is missing`: deploy with `npm run deploy`, or see [Recovering TOKEN_KEY](#how-token_key-is-created). `ADMIN_SECRET contains a line break`: set it again without one. |
| `npm run deploy` stops with "Could not tell whether TOKEN_KEY already exists" | Sign in to the right account (`npx wrangler whoami`) with permission to edit Workers. Or set `TOKEN_KEY` by hand and deploy with wrangler directly. |
| `npm run deploy` stops with "TOKEN_KEY is missing on this Worker" | The key was deleted. Follow [Recovering TOKEN_KEY](#how-token_key-is-created). |
| The authorization page says "Submissions from another site are refused" | Versions up to 1.2.0 refused every browser (issue #18): update. Otherwise the form was sent from another site or from an embedded or sandboxed page; open the link from the client in a normal tab. |
| The authorization page says the configuration changed | `ADMIN_SECRET` or `AUTH_MODE` changed while the page was open. Start the connection again from the client. |
| "This client is not registered … or its registration expired" | Unused registrations are deleted after 7 days (or pushed out by newer anonymous registrations), or the client registered under another label. Remove and add the connector again. |
| `invalid_client` "unknown or expired client; register again" at `/token` | Same as above: the client must register again. |
| A labelled URL fails | The client may ignore `resource` / the protected-resource metadata. Use `/mcp`. |
| `502 upstream_auth_error` | The **upstream** rejected the stored credentials (not this proxy). Re-authorize with valid upstream credentials. |
| `502 upstream_redirect` / `upstream_bad_response` | Wrong upstream URL (it returns a login page, a redirect, HTML or an unsupported encoding). Check `upstream_status`. |
| `401` with `WWW-Authenticate: Bearer … error="invalid_token"` | **This proxy's** token is expired or invalid. The client should refresh; otherwise reconnect. |
| Refresh fails with `invalid_grant` "reuse detected" | An old refresh token was presented (concurrent refresh or retry). The grant was revoked for safety; reconnect. |
| Everything fails after changing `TOKEN_KEY` | Expected: all tokens are invalid. Reconnect every client. |

## Development

```sh
npm ci
npm run typecheck   # tsc (strict)
npm run lint        # tsc with extra checks (unused code, implicit returns, …); there is no separate linter
npm test            # Vitest in workerd (149 tests) + node --test for scripts/deploy.mjs and wrangler.jsonc (14 tests); offline
npm run build       # wrangler deploy --dry-run
npx playwright install chromium firefox webkit   # once
npm run test:e2e    # build, then real browsers against the Worker in local workerd (e2e/); offline
```

To run locally, copy `.dev.vars.example` to `.dev.vars`, set `ADMIN_SECRET` (or leave it empty), add a `TOKEN_KEY` line as the file explains, and run `npx wrangler dev --local-protocol https` (plain http gets 421). `global_fetch_strictly_public` has no effect in local workerd.

## License

MIT. The OAuth design took inspiration from [cloudflare/workers-oauth-provider](https://github.com/cloudflare/workers-oauth-provider) (MIT); no code was copied.
