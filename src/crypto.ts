import { CompactEncrypt, compactDecrypt } from 'jose';

const te = new TextEncoder();
const td = new TextDecoder();

export function b64u(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** CSPRNG value encoded as base64url. 16 bytes = 128 bits, 32 bytes = 256 bits. */
export function randomToken(bytes = 32): string {
  return b64u(crypto.getRandomValues(new Uint8Array(bytes)));
}

export async function sha256(data: string | Uint8Array): Promise<Uint8Array> {
  const input = typeof data === 'string' ? te.encode(data) : data;
  return new Uint8Array(await crypto.subtle.digest('SHA-256', input));
}

export async function sha256Hex(data: string): Promise<string> {
  return [...(await sha256(data))].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.byteLength === b.byteLength && crypto.subtle.timingSafeEqual(a, b);
}

/** Compares two secrets without leaking length or content through timing. */
export async function secretEquals(a: string, b: string): Promise<boolean> {
  return timingSafeEqual(await sha256(a), await sha256(b));
}

/** RFC 7636 S256: BASE64URL(SHA256(ASCII(code_verifier))) compared in constant time. */
export async function pkceMatches(verifier: string, challenge: string): Promise<boolean> {
  return timingSafeEqual(te.encode(b64u(await sha256(verifier))), te.encode(challenge));
}

export type Purpose = 'tx' | 'access' | 'refresh' | 'code' | 'code-index' | 'code-bind' | 'rate' | 'source' | 'auth-config';

async function hkdf(ikm: Uint8Array, salt: Uint8Array, info: string): Promise<Uint8Array> {
  const base = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: te.encode(info) }, base, 256);
  return new Uint8Array(bits);
}

const SALT = te.encode('mcp-auth-proxy');
// Derived keys are cached per isolate: Free plan allows 10 ms CPU per request.
const keyCache = new Map<string, Promise<Uint8Array>>();

/** Purpose-separated 256-bit key derived from TOKEN_KEY (HKDF-SHA256). */
export function purposeKey(master: Uint8Array, purpose: Purpose): Promise<Uint8Array> {
  const id = `${b64u(master)}|${purpose}`;
  let k = keyCache.get(id);
  if (!k) {
    k = hkdf(master, SALT, `mcp-auth-proxy/v1/${purpose}`);
    keyCache.set(id, k);
  }
  return k;
}

/** The code payload key needs both TOKEN_KEY and the code: a DB snapshot plus a leaked code is not enough. */
export function codePayloadKey(master: Uint8Array, code: string): Promise<Uint8Array> {
  return hkdf(master, te.encode(code), 'mcp-auth-proxy/v1/code-payload');
}

export async function hmacHex(master: Uint8Array, purpose: 'code-index' | 'code-bind' | 'rate' | 'source' | 'auth-config', data: string): Promise<string> {
  const key = await crypto.subtle.importKey('raw', await purposeKey(master, purpose), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, te.encode(data)));
  return [...mac].map((b) => b.toString(16).padStart(2, '0')).join('');
}

const typ = (purpose: Purpose) => `mcpap-${purpose}+jwe`;
const JWE_SHAPE = /^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{22}$/;

/** JWE compact, alg=dir, enc=A256GCM; jose draws a fresh 96-bit IV for every call. */
export async function seal(key: Uint8Array, purpose: Purpose, claims: Record<string, unknown>): Promise<string> {
  return new CompactEncrypt(te.encode(JSON.stringify({ ...claims, v: 1, p: purpose })))
    .setProtectedHeader({ alg: 'dir', enc: 'A256GCM', typ: typ(purpose) })
    .encrypt(key);
}

/** Returns the claims only if the token decrypts under this purpose's key and carries exactly our header. */
export async function unseal(key: Uint8Array, purpose: Purpose, token: string, maxLength: number): Promise<Record<string, unknown> | null> {
  if (token.length > maxLength || !JWE_SHAPE.test(token)) return null;
  try {
    const { plaintext, protectedHeader } = await compactDecrypt(token, key, {
      keyManagementAlgorithms: ['dir'],
      contentEncryptionAlgorithms: ['A256GCM'],
    });
    if (Object.keys(protectedHeader).sort().join(',') !== 'alg,enc,typ' || protectedHeader.typ !== typ(purpose)) return null;
    const claims: unknown = JSON.parse(td.decode(plaintext));
    if (typeof claims !== 'object' || claims === null || Array.isArray(claims)) return null;
    const c = claims as Record<string, unknown>;
    return c['v'] === 1 && c['p'] === purpose ? c : null;
  } catch {
    return null;
  }
}
