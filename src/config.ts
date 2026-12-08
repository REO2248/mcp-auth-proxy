import type { OAuthState } from './state';

export interface Env {
  OAUTH_STATE: DurableObjectNamespace<OAuthState>;
  TOKEN_KEY?: string;
  ADMIN_SECRET?: string;
  AUTH_MODE?: string;
  PUBLIC_ORIGIN?: string;
  UPSTREAM_HOST_ALLOWLIST?: string;
  RATE_LIMITER?: RateLimit;
}

/** Lifetimes in seconds. Fixed; the README lists them under Configuration. */
export const TTL = {
  tx: 600,
  code: 120,
  access: 900,
  refreshIdle: 30 * 86400,
  grant: 90 * 86400,
  dcrUnused: 7 * 86400,
  clockSkew: 30,
} as const;

export const LIMITS = {
  // Every limit below is sized from the largest value an earlier stage accepts (test/review.test.ts,
  // test/compat.test.ts), so nothing this proxy issues is later refused by the proxy itself.
  // Cloudflare Workers accept URLs up to 16 KB; the authorization request's values (state, client_id,
  // redirect_uri) all come from that URL. Not enforced here: the platform does, and the sealed
  // transaction is measured before it is issued.
  url: 16 * 1024,
  // Token/revoke forms: a refresh token (≤ token) plus a CIMD client_id percent-encoded (≤ 3 × 2048).
  controlBody: 32 * 1024,
  // The consent form carries the encrypted transaction (≤ tx), upstream fields and an ADMIN_SECRET
  // of any length the platform allows (5 KiB per secret, up to 3× that when percent-encoded).
  consentBody: 128 * 1024,
  // Sealed transaction from a 16 KB authorization URL: JSON at most doubles each URL byte (a raw `\`
  // or `%01` → `\u0001`), plus the verified client's copy of client_id / redirect_uri, then JWE's 4/3.
  tx: 80 * 1024,
  mcpBody: 16 * 1024 * 1024,
  token: 16 * 1024,
  // Sealed code payload (stored, never sent): a token's fields plus the redirect URI.
  code: 24 * 1024,
  // Anonymous (not yet admin-approved) DCR registrations; approved ones are not capped or evicted.
  pending: { maxPending: 200, perSource: 5 },
  upstreamJson: 4096,
} as const;

/**
 * Refresh tokens of confidential clients are not rotated: the same token comes back and its idle
 * expiry slides. Google's MCP OAuth guide requires this ("avoid rotating the Refresh Token … return
 * the exact same Refresh Token"); a lost response or parallel refresh would otherwise trip replay
 * detection and unlink the connection. RFC 9700 §4.14.2 / OAuth 2.1 §4.3.1 require rotation (or
 * sender-constraining) only for public clients, which always rotate. A confidential client's token
 * is useless without its client secret, and is still bound to it and to the grant's 90-day cap.
 */
export const ROTATE_CONFIDENTIAL_REFRESH = false;

export interface Config {
  tokenKey: Uint8Array;
  /** Exactly as configured, never trimmed or normalized. Null in the `access` and `none` modes. */
  adminSecret: string | null;
  /** Effective mode. `none`: AUTH_MODE=secret (the default) with ADMIN_SECRET empty or unset. */
  authMode: 'secret' | 'access' | 'none';
  publicOrigin: string | null;
  upstreamAllowlist: string[];
}

const PLACEHOLDER = /placeholder|change[-_ ]?me|example|replace|your[-_ ]/i;
// TOKEN_KEY format checks only: they reject obvious mistakes (placeholders, short or repetitive
// values) but cannot measure entropy. `npm run deploy` generates it with a CSPRNG.
const variedEnough = (s: string) => new Set(s).size >= 16;
const HOST_RULE = /^\.?[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$/;

export function decodeBase64url(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) return null;
  try {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

/**
 * Validates the configuration. `problems` names the offending settings (never their values) so the
 * health check can say what to fix; any problem makes the Worker fail closed.
 */
export function checkConfig(env: Env): { cfg: Config | null; problems: string[] } {
  const problems: string[] = [];
  const rawKey = env.TOKEN_KEY ?? '';
  const tokenKey = /^[A-Za-z0-9_-]{43}$/.test(rawKey) && !PLACEHOLDER.test(rawKey) && variedEnough(rawKey) ? decodeBase64url(rawKey) : null;
  if (!tokenKey || tokenKey.length !== 32) problems.push(rawKey ? 'TOKEN_KEY is invalid' : 'TOKEN_KEY is missing');

  const mode = env.AUTH_MODE === undefined || env.AUTH_MODE === '' ? 'secret' : env.AUTH_MODE;
  if (mode !== 'secret' && mode !== 'access') problems.push('AUTH_MODE is invalid');

  // ADMIN_SECRET is whatever the operator chose: no length, character or strength rules. The one
  // refusal is a line break, which a browser password field strips, so that value could never match.
  let adminSecret: string | null = null;
  let effective: Config['authMode'] = mode === 'access' ? 'access' : 'secret';
  if (mode === 'secret') {
    const s = env.ADMIN_SECRET ?? '';
    if (s === '') effective = 'none';
    else if (/[\r\n]/.test(s)) problems.push('ADMIN_SECRET contains a line break, which a browser password field cannot submit');
    else adminSecret = s;
  }

  let publicOrigin: string | null = null;
  if (env.PUBLIC_ORIGIN) {
    try {
      const u = new URL(env.PUBLIC_ORIGIN);
      if (u.protocol === 'https:' && u.origin === env.PUBLIC_ORIGIN) publicOrigin = u.origin;
    } catch {
      // reported below
    }
    if (!publicOrigin) problems.push('PUBLIC_ORIGIN is invalid');
  }

  const upstreamAllowlist = (env.UPSTREAM_HOST_ALLOWLIST ?? '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  // An entry that could never be a host name is a typo; refusing it beats silently allowing or denying.
  if (upstreamAllowlist.some((h) => !HOST_RULE.test(h))) problems.push('UPSTREAM_HOST_ALLOWLIST is invalid');

  if (problems.length > 0 || !tokenKey) return { cfg: null, problems };
  return { cfg: { tokenKey, adminSecret, authMode: effective, publicOrigin, upstreamAllowlist }, problems };
}

/** Returns null for any missing, malformed or placeholder value: the Worker then fails closed. */
export function loadConfig(env: Env): Config | null {
  return checkConfig(env).cfg;
}

/** The issuer origin comes from the URL the request actually reached, never from Host-like headers. */
export function gatewayOrigin(request: Request, cfg: Config): string | null {
  const url = new URL(request.url);
  if (url.protocol !== 'https:') return null;
  if (cfg.publicOrigin && url.origin !== cfg.publicOrigin) return null;
  return url.origin;
}
