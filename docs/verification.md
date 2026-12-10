# Live verification checklist

These checks need real clients, a real Cloudflare account or controlled DNS, so automated tests cannot cover them. Tracked in GitHub issues #9 (egress) and #14 (clients and deployment). **Status values: `not tested` / `pass` / `fail` / `blocked` (say why).** Never mark an item `pass` without evidence.

## Rules for evidence

- Record: date (UTC), tester, proxy commit SHA, client name and app/web version, Cloudflare plan, region if relevant.
- Evidence = sanitized notes or screenshots. **Never include tokens, authorization codes, `TOKEN_KEY`, `ADMIN_SECRET`, upstream credentials, upstream URLs with secrets, or full request/response dumps** in issues, commits or public artifacts.
- Use a dedicated test upstream with throwaway credentials, a dedicated Worker name and, for egress tests, only domains and addresses you control. No scanning of third-party hosts.

## Current status

All items below: **not tested** by us (as of 2026-12-07, v1.3.0). Local verification done instead is listed at the end.

User reports (not our tests): ChatGPT connected with 1.2.1. Gemini App with 1.2.1 was sent back before the authorization page with `state must be at most 1024 printable ASCII characters` and no `state` (issue #26; reproduced locally, fixed in 1.3.0, real retest pending). Claude Web: no report.

## 0. Preparation

| Item | Status | Evidence |
|---|---|---|
| Test upstream MCP servers you control (2025-style Streamable HTTP with sessions and GET SSE; 2026-07-28 stateless), protected by a static header | not tested | |
| Fresh Worker name / account; `/healthz` → `ok` after the first `npm run deploy` | not tested | |

## 1. Deployment (issue #14)

| Item | Status | Evidence |
|---|---|---|
| Deploy to Cloudflare button on the **Free** plan: Worker + SQLite DO created; only `ADMIN_SECRET` is prompted, with its description; deploy command pre-filled as `npm run deploy` | not tested | |
| Deploy button with the `ADMIN_SECRET` field **left empty**: accepted? Worker runs in no-password mode with the warning? If refused, record the message | not tested | |
| Deploy button order: is the Worker created before the first build (script logs "first provisioning" either way)? Is `ADMIN_SECRET` from the form kept after the build? | not tested | |
| First build creates `TOKEN_KEY` and `TOKEN_KEY_PROVISIONED` (dashboard shows both names; value never in the build log); `/healthz` → `ok` | not tested | |
| Workers Builds token can run `wrangler secret list` (no permission error) | not tested | |
| Worker renamed in the dashboard / `WRANGLER_CI_OVERRIDE_NAME` differs from `wrangler.jsonc`: the check and the deploy hit the same Worker | not tested | |
| Second build (push a commit): log says "existing secret kept"; existing connections keep working | not tested | |
| Delete `TOKEN_KEY` in the dashboard, rebuild: build stops with recovery steps, no new key; recovery by `secret delete TOKEN_KEY_PROVISIONED` + deploy works | not tested | |
| Not signed in / token without Workers permission: `npm run deploy` stops, nothing generated | not tested | |
| Preview (non-production) branch build: no key generated | not tested | |
| CLI: `npm run deploy` on a new Worker, then again; `npx wrangler secret put ADMIN_SECRET` | not tested | |
| Upgrade from v1.1: existing `TOKEN_KEY` kept, only `TOKEN_KEY_PROVISIONED` added; connections keep working; existing DO migrates | not tested | |
| `ADMIN_SECRET` with non-ASCII text (an accented letter, an emoji) set via dashboard and via `wrangler secret put`: typing it on the page matches | not tested | |
| Changing / deleting `ADMIN_SECRET` while an authorization page is open → "configuration changed" (409) | not tested | |
| Dashboard variable `AUTH_MODE=access` (and `PUBLIC_ORIGIN`, `UPSTREAM_HOST_ALLOWLIST`) set, then a Git push / `npm run deploy`: all variables still there and Access mode still active (issue #19) | not tested | |
| Updating a Deploy-button copy with `git merge upstream/main` + push: `TOKEN_KEY`, `ADMIN_SECRET` and connections kept | not tested | |
| CPU time per request on Free (dashboard): authorize POST, token, MCP JSON call, SSE stream — all within 10 ms | not tested | |
| Rate Limiting binding (`ratelimits`) deploys and limits on Free — if not, record "not available on Free" in README | not tested | |

## 2. Clients (issue #14) — test both `/mcp` and `/mcp/<label>`

| Check | ChatGPT | Gemini App | Claude Web |
|---|---|---|---|
| Custom MCP URL accepted | not tested | not tested | not tested |
| Discovery path used (PRM → `authorization_servers`, root AS metadata only?) | | | |
| Registration used (CIMD / DCR / manual) and the CIMD URL or DCR `token_endpoint_auth_method` | | | |
| `resource` sent in authorize and token requests | | | |
| Callback accepted with RFC 9207 `iss` | | | |
| Authorization page → callback → `tools/list` | | | |
| `tools/call` with JSON and with SSE responses | | | |
| Refresh after 15 min succeeds; public clients: rotation accepted; confidential clients (Gemini's DCR default): the same refresh token keeps working | | | |
| Concurrent / retried refresh: does the client trigger reuse detection? | | | |
| Revocation called when the connector is removed? Grant actually revoked? | | | |
| Re-authorization with a changed upstream on the same URL | | | |
| Behaviour on `502 upstream_auth_error` and on `401 invalid_token` | | | |
| `Origin` header present on MCP requests? | | | |
| Long `state` / long redirect URI accepted | | | |
| Gemini: AS metadata path requested (`/oauth/mcp/<label>/.well-known/oauth-authorization-server` expected); `state` echoed on success and cancel (record only its length, never the value) | | | |
| If the authorization page shows a `state` error: the length and reason it shows | | | |

- **ChatGPT**: confirm the token endpoint is called with `none` (CIMD).
- **Gemini**: record whether its DCR registration is confidential (`token_endpoint_auth_method` in the registration response; the RFC 7591 default is `client_secret_basic`). Confidential clients keep their refresh token since 1.3.0 (Google asks for no rotation); a public registration still rotates, as RFC 9700 requires.
- **Claude Web**: record the CIMD client ID URL.

## 3. Cloudflare Access (optional mode)

| Item | Status | Evidence |
|---|---|---|
| Self-hosted Access application on `<worker>.workers.dev/authorize` (path only) works; if not, with a custom domain + `PUBLIC_ORIGIN` | not tested | |
| `/authorize/...` shows the Access login; `/token`, `/register`, `/.well-known`, `/mcp` do not | not tested | |
| `ctx.access.getIdentity()` returns the user; the page does not ask for `ADMIN_SECRET` | not tested | |
| Different identity mid-flow (second browser profile) → 403, also for cancel | not tested | |
| Bypass paths (other host names, preview URLs) → 403 / 421 | not tested | |

## 4. Egress boundary (issue #9) — controlled domains only

| Item | Status | Evidence |
|---|---|---|
| Your domain with A/AAAA → `127.0.0.1`, `10.0.0.1`, `169.254.169.254`, `::1`: Worker fetch fails (no connection to private space) | not tested | |
| Low-TTL record switched between public and private address (rebinding) during repeated MCP calls: private address never reached | not tested | |
| Same-zone host protected by Access/WAF as upstream: protection not bypassed (`global_fetch_strictly_public`) | not tested | |
| Upstream answering 302: no request reaches the redirect target (check its access log) | not tested | |
| Upstream sending `Cache-Control: public, max-age=…` with per-credential content: second credential never sees the first one's response | not tested | |

If private addresses are reachable, document it prominently and make `UPSTREAM_HOST_ALLOWLIST` the required configuration.

## 5. Streaming and sizes

| Item | Status | Evidence |
|---|---|---|
| Upstream gzip JSON and gzip SSE arrive decoded; brotli → `502 upstream_bad_response` (or decoded by the runtime — record which) | not tested | |
| Upstream that ignores `Accept-Encoding: identity` and sends br / zstd: decoded by the production runtime or refused (record which) | not tested | |
| Client disconnect closes the upstream connection (upstream log) | not tested | |
| SSE longer than the access-token lifetime ends at expiry; client reconnects or refreshes | not tested | |
| Upstream slower than 30 s to headers → 504 | not tested | |
| 16 MiB request body passes; larger → 413, also when streamed without `Content-Length` | not tested | |

## 6. Authorization page in real browsers

| Item | Status | Evidence |
|---|---|---|
| On the deployed Worker (not local): consent form submits from Chrome, Safari (macOS / iOS), Firefox, Edge without "Submissions from another site are refused" (issue #18) | not tested | |
| Chrome, Safari (iOS), Firefox: auth-type options show only relevant fields; without `:has()` support all fields show and still work | not tested | |
| Password managers: autofill does not put the admin password into upstream fields; a saved password with trailing space is reported, not trimmed | not tested | |
| Keyboard only: all controls reachable, visible focus, error summary links move focus | not tested | |
| Screen reader (VoiceOver / NVDA): labels, errors and live messages announced | not tested | |
| JavaScript disabled: full flow works; reveal/copy buttons hidden | not tested | |
| Back/forward after submit: no stuck "Authorizing…" state | not tested | |

## Local verification already done (not a substitute for the above)

- `npm test`: 163 tests in local workerd with mock upstreams and one real workerd fetch through a local gzip fixture (offline), plus 14 `node --test` cases for `scripts/deploy.mjs` and `wrangler.jsonc` against a mocked wrangler (new / pre-created / existing / migrated / lost / unclear / name override / cleanup / `keep_vars`). The script's assumptions about the installed wrangler are checked against its source.
- `npm run test:e2e` (CI: Chromium, mobile Chromium, Firefox, WebKit): real browsers against the built Worker in local workerd over self-signed HTTPS; the browser's requests to the proxy are not intercepted. Covers the flows in `e2e/`: password, no-password and emulated Access consent, DCR and CIMD, errors, cancel, JavaScript off, cross-site submissions and gzip. Before the fix for issue #18 every browser sent `Origin: null` and 9 of 10 flows failed; this suite is what proves the fix. Issue #26 added a Gemini-shaped flow (DCR on `/mcp/devin`, `client_secret_basic`, `state` of 1025–8192 random characters and one filling a 16 KiB URL) and the official MCP TypeScript SDK client (discovery, DCR, PKCE, token, initialize, tools, refresh); all of them failed before the fix. Access mode there is Miniflare's Access emulation, not real Cloudflare Access. Most callbacks are checked by the browser starting the navigation, not by a real client. `redirect-chain.spec.ts` uses three local HTTPS origins: Chromium submits the consent form, the registered callback answers 302, and the test checks the final document URL (approval, cancel, and JavaScript disabled). That case stayed on the consent page while approval was a 303.
- `scripts/deploy.mjs` was **not** run against real wrangler or a real account.
- That real-fetch test showed that local workerd hands gzip bodies through **undecoded**; the proxy now decodes gzip itself. Production behaviour is still item 5.
- `wrangler dev` smoke test (v1): register → authorize → exchange → refresh → replay detection.
