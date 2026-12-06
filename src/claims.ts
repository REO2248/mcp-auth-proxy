import type { AuthMethod, ClientInfo } from './clients';
import { TTL } from './config';
import type { Upstream } from './net';

/**
 * Schema checks for every authenticated payload (access, refresh, code, transaction). `unseal`
 * already proved integrity, purpose and version; these checks pin the issuer, audience, identifiers
 * and a bounded lifetime so a payload minted for one context is useless in another.
 */

type O = Record<string, unknown>;
export interface Expect {
  iss: string;
  aud: string;
  now: number;
}

const METHODS = new Set<unknown>(['none', 'client_secret_basic', 'client_secret_post']);
const ID16 = /^[A-Za-z0-9_-]{22}$/; // 128-bit random identifiers
const ID32 = /^[A-Za-z0-9_-]{43}$/; // 256-bit values
const S256 = ID32;

const text = (v: unknown, max = 2048): v is string => typeof v === 'string' && v.length > 0 && v.length <= max;
const int = (v: unknown): v is number => Number.isSafeInteger(v);

function timesOk(o: O, now: number, maxLife: number): boolean {
  const { iat, exp } = o;
  return int(iat) && int(exp) && iat <= now + TTL.clockSkew && exp > now && exp > iat && exp - iat <= maxLife;
}

function upstreamShape(v: unknown): v is Upstream {
  if (typeof v !== 'object' || v === null) return false;
  const u = v as O;
  return text(u['url']) && Array.isArray(u['headers']) && u['headers'].length <= 8;
}

function grantOk(o: O, e: Expect): boolean {
  return o['iss'] === e.iss && o['aud'] === e.aud && text(o['sub'], 512) && text(o['cid']) && ID16.test(String(o['gid'])) && upstreamShape(o['up']);
}

interface GrantClaims {
  sub: string;
  cid: string;
  gid: string;
  exp: number;
  up: Upstream;
}

export interface AccessClaims extends GrantClaims {
  /** Checked by the resource server so a missing scope yields insufficient_scope, not invalid_token. */
  scp: unknown[];
}

export function accessClaims(o: O | null, e: Expect): AccessClaims | null {
  if (!o || !grantOk(o, e) || !ID16.test(String(o['jti'])) || !timesOk(o, e.now, TTL.access) || !Array.isArray(o['scp'])) return null;
  return { sub: o['sub'] as string, cid: o['cid'] as string, gid: o['gid'] as string, exp: o['exp'] as number, up: o['up'] as Upstream, scp: o['scp'] };
}

export interface RefreshClaims extends GrantClaims {
  am: AuthMethod;
  gen: number;
}

export function refreshClaims(o: O | null, e: Expect): RefreshClaims | null {
  if (!o || !grantOk(o, e) || !ID16.test(String(o['jti'])) || !METHODS.has(o['am']) || !timesOk(o, e.now, TTL.grant)) return null;
  const gen = o['gen'];
  if (!int(gen) || gen < 1) return null;
  return { sub: o['sub'] as string, cid: o['cid'] as string, gid: o['gid'] as string, exp: o['exp'] as number, up: o['up'] as Upstream, am: o['am'] as AuthMethod, gen };
}

export interface CodeClaims {
  sub: string;
  cid: string;
  gid: string;
  am: AuthMethod;
  kind: 'cimd' | 'dcr';
  rf: boolean;
  ru: string;
  cc: string;
  up: Upstream;
}

export function codeClaims(o: O | null, e: Expect): CodeClaims | null {
  if (!o || !grantOk(o, e) || !METHODS.has(o['am']) || !timesOk(o, e.now, TTL.code)) return null;
  if ((o['kind'] !== 'cimd' && o['kind'] !== 'dcr') || typeof o['rf'] !== 'boolean' || !text(o['ru']) || !S256.test(String(o['cc']))) return null;
  return {
    sub: o['sub'] as string, cid: o['cid'] as string, gid: o['gid'] as string, am: o['am'] as AuthMethod, kind: o['kind'],
    rf: o['rf'], ru: o['ru'] as string, cc: o['cc'] as string, up: o['up'] as Upstream,
  };
}

/** Consent transaction: bound to the issuer, the auth configuration it started under and, once known, the subject. */
export interface Tx {
  iss: string;
  /** `access`, `none` or `secret:<keyed digest of ADMIN_SECRET>`. */
  mode: string;
  cid: string;
  ru: string;
  cc: string;
  st: string | null;
  tid: string;
  csrf: string;
  iat: number;
  exp: number;
  client: ClientInfo | null;
  sub: string | null;
}

export function txClaims(o: O | null, e: Omit<Expect, 'aud'>): Tx | null {
  if (!o || o['iss'] !== e.iss || !/^(access|none|secret:[0-9a-f]{64})$/.test(String(o['mode'])) || !timesOk(o, e.now, TTL.tx)) return null;
  if (!text(o['cid']) || !text(o['ru']) || !S256.test(String(o['cc'])) || !ID16.test(String(o['tid'])) || !ID32.test(String(o['csrf']))) return null;
  // An empty state is a value too (RFC 6749 §4.1.2 echoes it exactly); only its size is bounded.
  if (o['st'] !== null && !(typeof o['st'] === 'string' && /^[\x20-\x7e]{0,1024}$/.test(o['st']))) return null;
  if (o['sub'] !== null && !text(o['sub'], 512)) return null;
  const c = o['client'];
  if (c !== null && (typeof c !== 'object' || !Array.isArray((c as O)['redirectUris']) || !METHODS.has((c as O)['authMethod']))) return null;
  return o as unknown as Tx;
}
