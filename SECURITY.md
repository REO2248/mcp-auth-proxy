# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately through the repository host's private vulnerability reporting (e.g. GitHub "Report a vulnerability"), not in public issues.

Never include real secrets in a report: no `TOKEN_KEY`, `ADMIN_SECRET`, access or refresh tokens, authorization codes, upstream URLs with credentials, or upstream API keys. Use fictitious values and describe how to reproduce.

## Supported versions

There are no releases yet; only the current `main` branch is supported. Redeploy to update.

This project is experimental: it has not been verified against real clients or a production Cloudflare account, and it has not had an independent security audit (see README).

## Security model (summary)

See README "Security model and limitations" ([日本語](README.ja.md)) and SPEC.md §7–§13. In short:

- Self-hosted, trusted operator only; not a public multi-tenant service.
- Upstream credentials live only inside encrypted tokens held by the client. Whoever holds `TOKEN_KEY` can decrypt every token; there is no forward secrecy.
- Access tokens (15 min) cannot be revoked individually; revocation stops refresh. Emergency response: revoke the upstream credential, or rotate `TOKEN_KEY` (everyone re-authorizes).
- Egress is limited to public DNS names over https:443 without redirects; DNS rebinding is not prevented by name checks, and whether Cloudflare's network boundary blocks private addresses is unverified. Deployments should set `UPSTREAM_HOST_ALLOWLIST`.
- Short-lived encrypted authorization-code payloads may persist in Durable Object point-in-time recovery after deletion; decrypting them needs both `TOKEN_KEY` and the code.
