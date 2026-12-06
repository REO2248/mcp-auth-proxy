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
> - **Free plan**: the Deploy button, CPU time per request (10 ms limit), whether the Rate Limiting binding is available.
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

### 1. Create two secrets

Both `TOKEN_KEY` and `ADMIN_SECRET` must be **different** 32-byte random values encoded as base64url (43 characters).

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
# or
openssl rand -base64 32 | tr '+/' '-_' | tr -d '='
```

Without a terminal, open the deployed Worker's home page before configuring it: it shows a setup page with a **Generate** button that creates a value locally in your browser (nothing is sent or saved).

Store `ADMIN_SECRET` in a password manager — you enter it each time you authorize a connection. Changing `TOKEN_KEY` invalidates every connection (everyone re-authorizes).

### 2a. Deploy to Cloudflare button

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/REO2248/mcp-auth-proxy)

The button creates the Worker and its Durable Object, and asks for `TOKEN_KEY` and `ADMIN_SECRET` (read from [`.dev.vars.example`](.dev.vars.example), with the descriptions in `package.json`). **Deploying with the button (especially on the Free plan) is not verified yet.** If it fails, use the CLI below.

### 2b. CLI

```sh
git clone https://github.com/REO2248/mcp-auth-proxy.git
cd mcp-auth-proxy
npm ci
npx wrangler login
npx wrangler deploy
npx wrangler secret put TOKEN_KEY     # paste interactively (stays out of shell history)
npx wrangler secret put ADMIN_SECRET
```

### 3. Check the setup

`https://<worker>.<account>.workers.dev/healthz` returns `ok` when configured. Otherwise it returns `503 misconfigured: …` naming the settings to fix (never their values), and every endpoint except `/healthz` and the setup page stays disabled (fail closed).

### Free plan

Workers Free allows 100,000 requests per day and 10 ms CPU per request; SQLite Durable Objects are available on Free with 100,000 requests per day (Cloudflare documentation, December 2026). MCP calls count as Worker requests but do not use the Durable Object. Intended for personal and small-team use.

## Connect a client

1. Open `https://<worker>/` and copy the MCP URL (`https://<worker>/mcp`).
2. Add it to your client as a custom connector / remote MCP server.
3. The client opens the authorization page. Check where you will be sent back to, sign in with the admin secret, enter the upstream MCP URL, choose its authentication (none, Bearer or Basic) and add any extra headers (Access service token, API-key headers), then approve.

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
- If you make a mistake, the page keeps safe values (the URL unless it has a query string or a token-like path segment, the selected options, header names) and asks you to re-enter secrets. Secrets are never sent back to the browser or stored.

## Cloudflare Access (optional)

The default protection is `ADMIN_SECRET`. Alternatively, protect the authorization page with Cloudflare Access identities:

1. In Zero Trust → Access → Applications, create a self-hosted application for **only** the path `<worker>.<account>.workers.dev/authorize`. Do not protect `/token`, `/register`, `/revoke`, `/.well-known` or `/mcp` (clients would hit the Access login page).
2. Set `"AUTH_MODE": "access"` in `wrangler.jsonc` `vars` and deploy. `ADMIN_SECRET` is then not required.
3. The Worker reads the identity with `ctx.access.getIdentity()`, which only exists when Access authenticated the request. Without it, or if the identity changes during an authorization, it answers 403 (fail closed). `Cf-Access-*` request headers are never trusted.

Path-level Access on a `workers.dev` host name is not verified. If it does not work, attach a custom domain and pin it with `PUBLIC_ORIGIN`.

If the **upstream** is protected by Cloudflare Access, tick "Cloudflare Access service token" on the authorization page and enter the service token. No Zero Trust setup is needed on the proxy side.

## Configuration

| Name | Kind | Default | Meaning |
|---|---|---|---|
| `TOKEN_KEY` | Secret | (required) | 32 random bytes, base64url (43 characters) |
| `ADMIN_SECRET` | Secret | (required in `secret` mode) | 43–256 visible ASCII characters with at least 16 distinct characters; different from `TOKEN_KEY`. Generate it like `TOKEN_KEY`. These checks catch mistakes; they cannot measure entropy. |
| `AUTH_MODE` | Var | `secret` | `secret` or `access` |
| `PUBLIC_ORIGIN` | Var | none | e.g. `https://mcp.example.com`; any other host name gets 421 |
| `UPSTREAM_HOST_ALLOWLIST` | Var | none | e.g. `api.example.com,.tools.example.net` (a leading `.` matches subdomains). Invalid entries make the Worker fail closed. **Recommended** until the egress boundary is verified. |

Lifetimes (access token 15 min, refresh idle 30 days, grant 90 days, code 120 s, authorization page 10 min, unused registration 7 days) and size limits are constants in `src/config.ts`.

### Rate limiting (optional)

If the Workers Rate Limiting binding is available to you, add to `wrangler.jsonc` (`period` is 10 or 60 seconds):

```jsonc
"ratelimits": [{ "name": "RATE_LIMITER", "namespace_id": "1001", "simple": { "limit": 30, "period": 60 } }]
```

It applies per client IP (as an HMAC, never stored raw) to `POST /authorize`, `/token`, `/register` and `/revoke`. Limits are approximate and per Cloudflare location, not global. Whether the binding works on the Free plan is not documented and not verified, so it is not enabled by default. Without it, size limits, TTLs and the fair admission of anonymous registrations still apply (pending registrations: 200 in total, 5 per IPv4 address or IPv6 /64; approved registrations are never evicted).

## Security model and limitations

- **What is verified**: only by automated tests in local workerd with mock upstreams (117 tests: OAuth flows, replay handling, token schema, egress name checks, redirects, caching options, streaming, compression, UI escaping). Nothing has been verified on production Cloudflare or with real clients.
- **Token contents**: access and refresh tokens carry the upstream URL and headers, encrypted. A stolen token works through the proxy until it expires. Whoever holds `TOKEN_KEY` can decrypt every token; there is no forward secrecy.
- **The AI uses upstream permissions**: the client's AI can act with the credentials you entered. Use least-privilege upstream credentials.
- **Revocation delay**: access tokens (15 min) are stateless and cannot be revoked individually; revocation stops refresh only. Streams also end at access-token expiry. In an emergency, revoke the upstream credential (most reliable) or rotate `TOKEN_KEY`.
- **Refresh**: public clients rotate on every refresh; presenting an old refresh token revokes the whole family. Concurrent or retried refreshes may therefore require re-authorization (fails safe).
- **Code replay**: a reused authorization code revokes its grant only if it is presented with the original issuer, client, redirect URI and PKCE verifier; other presentations are rejected without side effects.
- **Client metadata**: CIMD contents are checked once at authorization and fixed into the grant. Changing or withdrawing the document does not revoke existing grants.
- **Storage retention**: expired rows are ignored immediately and deleted by an alarm shortly after their deadline (codes and transactions) or within an hour (registrations, grants) — not at an exact instant. Deleted rows can remain in Durable Object point-in-time recovery for up to 30 days; encrypted code payloads there need both `TOKEN_KEY` and the code.
- **Egress / SSRF**: upstream and metadata URLs must be `https` on port 443 with a public DNS name; IP literals, localhost, special-use and internal names, userinfo and the proxy's own host are refused; redirects are never followed. Name checks cannot stop DNS rebinding or a public name that resolves to a private address; whether Cloudflare blocks such fetches is **unverified**, and `global_fetch_strictly_public` is not a private-network firewall. Use `UPSTREAM_HOST_ALLOWLIST` and do not give the admin secret to untrusted people.
- **Caching**: upstream and metadata fetches use `cache: "no-store"`, so Cloudflare's cache is bypassed for origins outside Cloudflare. Caches operated by the upstream itself (or cache rules of an upstream zone on Cloudflare) are outside the proxy's control.
- **Compression**: the proxy asks upstreams for identity encoding and decodes gzip itself if needed; other encodings (e.g. brotli) are refused with `502 upstream_bad_response`.
- **Upstream behaviour** (for example an upstream echoing credentials in a response) is outside the protection.
- **Not supported**: loopback callbacks (CLI / native apps), the old HTTP+SSE transport, MCP version translation, upstream OAuth, mTLS.

## Troubleshooting

| Symptom | What to check |
|---|---|
| `/healthz` says `misconfigured: …` | Fix the named settings. `TOKEN_KEY` must be 43 base64url characters; `ADMIN_SECRET` at least 43 characters and different. Upgrading from v1: 32–42 character admin secrets are no longer accepted. |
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
npm test            # Vitest + @cloudflare/vitest-plugin in workerd (117 tests, offline)
npm run build       # wrangler deploy --dry-run
```

To run locally, copy `.dev.vars.example` to `.dev.vars`, fill in values and run `npx wrangler dev --local-protocol https` (plain http gets 421). `global_fetch_strictly_public` has no effect in local workerd.

## License

MIT. The OAuth design took inspiration from [cloudflare/workers-oauth-provider](https://github.com/cloudflare/workers-oauth-provider) (MIT); no code was copied.
