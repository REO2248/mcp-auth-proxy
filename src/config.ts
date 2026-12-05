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
  maxClients: 1000,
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

export function decodeBase64url(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) return null;
  try {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

/** Returns null for any missing, malformed or placeholder value: the Worker then fails closed. */
export function loadConfig(env: Env): Config | null {
  const rawKey = env.TOKEN_KEY ?? '';
  const tokenKey = /^[A-Za-z0-9_-]{43}$/.test(rawKey) && !PLACEHOLDER.test(rawKey) ? decodeBase64url(rawKey) : null;
  if (!tokenKey || tokenKey.length !== 32) return null;

  const mode = env.AUTH_MODE === undefined || env.AUTH_MODE === '' ? 'secret' : env.AUTH_MODE;
  if (mode !== 'secret' && mode !== 'access') return null;

  let adminSecret: string | null = null;
  if (mode === 'secret') {
    const s = env.ADMIN_SECRET ?? '';
    if (s.length < 32 || s.length > 256 || !/^[\x21-\x7e]+$/.test(s) || PLACEHOLDER.test(s) || s === rawKey) return null;
    adminSecret = s;
  }

  let publicOrigin: string | null = null;
  if (env.PUBLIC_ORIGIN) {
    try {
      const u = new URL(env.PUBLIC_ORIGIN);
      if (u.protocol !== 'https:' || u.origin !== env.PUBLIC_ORIGIN) return null;
      publicOrigin = u.origin;
    } catch {
      return null;
    }
  }

  const upstreamAllowlist = (env.UPSTREAM_HOST_ALLOWLIST ?? '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);

  return { tokenKey, adminSecret, authMode: mode, publicOrigin, upstreamAllowlist };
}

/** The issuer origin comes from the URL the request actually reached, never from Host-like headers. */
export function gatewayOrigin(request: Request, cfg: Config): string | null {
  const url = new URL(request.url);
  if (url.protocol !== 'https:') return null;
  if (cfg.publicOrigin && url.origin !== cfg.publicOrigin) return null;
  return url.origin;
}
