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

/** Lifetimes in seconds. Fixed on purpose: see SPEC.md §9.3. */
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
  controlBody: 16 * 1024,
  // The consent form carries the encrypted transaction (≤ 12 KiB) plus upstream fields.
  consentBody: 32 * 1024,
  tx: 12 * 1024,
  mcpBody: 16 * 1024 * 1024,
  token: 12 * 1024,
  // Anonymous (not yet admin-approved) DCR registrations; approved ones are not capped or evicted.
  pending: { maxPending: 200, perSource: 5 },
  upstreamJson: 4096,
} as const;

/**
 * Refresh tokens of confidential clients are rotated too unless a target client is shown to need
 * otherwise (RFC 9700 §4.14.2 only requires rotation or sender-constraining for public clients).
 */
export const ROTATE_CONFIDENTIAL_REFRESH = true;

export interface Config {
  tokenKey: Uint8Array;
  adminSecret: string | null;
  authMode: 'secret' | 'access';
  publicOrigin: string | null;
  upstreamAllowlist: string[];
}

const PLACEHOLDER = /placeholder|change[-_ ]?me|example|replace|your[-_ ]/i;
// Format checks only: they reject obvious mistakes (placeholders, short or repetitive values) but
// cannot measure entropy. Generate both values with a CSPRNG as the README shows.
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

  let adminSecret: string | null = null;
  if (mode === 'secret') {
    const s = env.ADMIN_SECRET ?? '';
    if (!s) problems.push('ADMIN_SECRET is missing');
    else if (s.length < 43 || s.length > 256 || !/^[\x21-\x7e]+$/.test(s) || PLACEHOLDER.test(s) || !variedEnough(s)) problems.push('ADMIN_SECRET is invalid');
    else if (s === rawKey) problems.push('ADMIN_SECRET must differ from TOKEN_KEY');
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
  return { cfg: { tokenKey, adminSecret, authMode: mode as Config['authMode'], publicOrigin, upstreamAllowlist }, problems };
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
