import { afterEach, describe, expect, it, vi } from 'vitest';
import { isCimdClientId, parseCimdDocument } from '../src/clients';
import { LIMITS } from '../src/config';
import {
  ADMIN, ORIGIN, UPSTREAM_FIELDS, call, connect, continuationTarget, form, mockFetch, pkce, postedCallback, submit,
} from './helpers';

// Regression tests for #26 (Gemini state refusal and the spec review that followed).
afterEach(() => vi.restoreAllMocks());

const GOOGLE_CB = 'https://oauth-redirect.googleusercontent.com/r/test-connector-0001';
const RP = '/mcp/devin';

/** Seeded PRNG (mulberry32) so failures reproduce. */
function rng(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const ALPHABET = ['a', 'Z', '0', '-', '_', '.', '~', '+', '%', '%2B', '&', '=', ' ', '/', '?', '#', '"', '\\', "'", '<', '>', 'é', '日', '😀', '\t', '\n', '\u0000', '\u007f', '�'];
function randomState(r: () => number, len: number): string {
  let s = '';
  while (s.length < len) s += ALPHABET[Math.floor(r() * ALPHABET.length)]!;
  return s;
}

async function googleClient(extra: Record<string, unknown> = {}) {
  const res = await call(`/register${RP}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: [GOOGLE_CB], client_name: 'Gemini-shaped client', grant_types: ['authorization_code', 'refresh_token'], ...extra }),
  });
  return (await res.json()) as Record<string, string>;
}

/** GET /authorize with an already-encoded query string (so raw encodings can be tested). */
async function authorizeRaw(query: string) {
  const res = await call(`/authorize${RP}?${query}`);
  const html = await res.clone().text();
  return { res, html, tx: /name="tx" value="([^"]+)"/.exec(html)?.[1] ?? '', cookie: (res.headers.get('set-cookie') ?? '').split(';')[0] ?? '' };
}

function baseQuery(clientId: string, challenge: string, extra: Record<string, string> = {}) {
  return new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: GOOGLE_CB, code_challenge: challenge, code_challenge_method: 'S256', resource: ORIGIN + RP, ...extra });
}

const basic = (id: string, secret: string) => `Basic ${btoa(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`)}`;

describe('Gemini-shaped DCR flow on a labeled resource (#26)', () => {
  it('a long state is accepted and echoed exactly through consent, token, refresh', async () => {
    const reg = await googleClient(); // no token_endpoint_auth_method: RFC 7591 default client_secret_basic
    expect(reg['token_endpoint_auth_method']).toBe('client_secret_basic');
    const { verifier, challenge } = await pkce();
    const state = `${'AbC-_9'.repeat(400)}+/=%`; // 2404 characters, beyond the old 1024 cap
    const a = await authorizeRaw(baseQuery(reg['client_id']!, challenge, { state, scope: 'mcp:access' }).toString());
    expect(a.res.status).toBe(200);
    const r = await submit(RP, a, { action: 'authorize', admin_secret: ADMIN, ...UPSTREAM_FIELDS });
    const loc = await postedCallback(r);
    expect(loc.origin + loc.pathname).toBe(GOOGLE_CB);
    expect(loc.searchParams.get('state')).toBe(state);
    expect(loc.searchParams.get('iss')).toBe(`${ORIGIN}/oauth${RP}`);

    const auth = { authorization: basic(reg['client_id']!, reg['client_secret']!) };
    const tokenInit = form({ grant_type: 'authorization_code', code: loc.searchParams.get('code')!, redirect_uri: GOOGLE_CB, code_verifier: verifier, resource: ORIGIN + RP });
    const t = await call(`/token${RP}`, { ...tokenInit, headers: { ...tokenInit.headers, ...auth } });
    expect(t.status).toBe(200);
    const tok = (await t.json()) as Record<string, string>;
    expect(tok['refresh_token']).toBeTruthy();

    // Google: confidential clients keep the same refresh token (no rotation), so retries and parallel refreshes work.
    for (let i = 0; i < 3; i++) {
      const rInit = form({ grant_type: 'refresh_token', refresh_token: tok['refresh_token']! });
      const rr = await call(`/token${RP}`, { ...rInit, headers: { ...rInit.headers, ...auth } });
      expect(rr.status).toBe(200);
      expect(((await rr.json()) as Record<string, string>)['refresh_token']).toBe(tok['refresh_token']);
    }
  });

  it('serves authorization server metadata at the issuer-appended path Gemini requests', async () => {
    const res = await call(`/oauth${RP}/.well-known/oauth-authorization-server`);
    expect(res.status).toBe(200);
    const m = (await res.json()) as Record<string, unknown>;
    expect(m['issuer']).toBe(`${ORIGIN}/oauth${RP}`);
    expect(m['registration_endpoint']).toBe(`${ORIGIN}/register${RP}`);
    const inserted = (await (await call(`/.well-known/oauth-authorization-server/oauth${RP}`)).json()) as Record<string, unknown>;
    expect(m).toEqual(inserted);
    // Not an OpenID Provider: no OIDC discovery anywhere.
    for (const p of [`/oauth${RP}/.well-known/openid-configuration`, `/.well-known/openid-configuration/oauth${RP}`, '/.well-known/openid-configuration']) {
      expect((await call(p)).status, p).toBe(404);
    }
    // The appended alias exists for labeled issuers only; the root issuer's path is the plain one.
    expect((await call('/oauth/mcp/.well-known/oauth-authorization-server')).status).toBe(404);
  });
});

describe('state is opaque and echoed exactly (#26)', () => {
  it('random states (seeded) round-trip through success, cancel and error redirects', async () => {
    const reg = await googleClient({ token_endpoint_auth_method: 'none' });
    const r = rng(26);
    const lengths = [1, 2, 7, 64, 1023, 1024, 1025, 2048, 4096];
    for (const [i, len] of lengths.entries()) {
      const state = randomState(r, len);
      const { challenge } = await pkce();
      const a = await authorizeRaw(baseQuery(reg['client_id']!, challenge, { state }).toString());
      expect(a.res.status, `len ${len}`).toBe(200);
      const action = i % 2 ? 'cancel' : 'authorize';
      const res = await submit(RP, a, { action, admin_secret: ADMIN, ...UPSTREAM_FIELDS });
      expect(res.status, `len ${len} ${action}`).toBe(200);
      const html = await res.clone().text();
      const raw = /<a href="([^"]*)" rel="noreferrer">/.exec(html)![1]!;
      expect(raw, `len ${len} ${action}`).not.toMatch(/[\x00-\x20\x7f-￿]/);
      const loc = new URL(continuationTarget(html));
      expect(loc.searchParams.get('state'), `len ${len} ${action}`).toBe(state);
      // A protocol error after the redirect URI is verified returns the same state.
      const e = await call(`/authorize${RP}?${baseQuery(reg['client_id']!, challenge, { state, response_type: 'token' })}`);
      expect(e.status).toBe(303);
      const el = new URL(e.headers.get('location')!);
      expect([el.searchParams.get('error'), el.searchParams.get('state')]).toEqual(['unsupported_response_type', state]);
    }
  });

  it('keeps the encoded meaning: + is space, %2B is plus, %25 is percent; empty differs from absent', async () => {
    const reg = await googleClient({ token_endpoint_auth_method: 'none' });
    const { challenge } = await pkce();
    const q = baseQuery(reg['client_id']!, challenge, { response_type: 'token' }).toString();
    const echo = async (raw: string | null) => {
      const res = await call(`/authorize${RP}?${q}${raw === null ? '' : `&state=${raw}`}`);
      expect(res.status).toBe(303);
      return new URL(res.headers.get('location')!).searchParams.get('state');
    };
    expect(await echo('a+b%2Bc%25d%26e%3Df')).toBe('a b+c%d&e=f');
    expect(await echo('%E6%97%A5%F0%9F%98%80')).toBe('日😀');
    expect(await echo('100%')).toBe('100%'); // a lone % is literal (WHATWG form decoding)
    expect(await echo('')).toBe('');
    expect(await echo(null)).toBeNull();
  });

  it('a state that cannot be echoed exactly is a local error, never a redirect without state', async () => {
    const reg = await googleClient({ token_endpoint_auth_method: 'none' });
    const { challenge } = await pkce();
    const q = baseQuery(reg['client_id']!, challenge).toString();
    for (const bad of ['state=%FF%FE', 'state=%C3', 'state=a&state=b', `state=${'%5C'.repeat(100_000)}`]) {
      const res = await call(`/authorize${RP}?${q}&${bad}`);
      expect(res.status, bad.slice(0, 20)).toBe(400);
      expect(res.headers.get('location')).toBeNull();
      const html = await res.text();
      expect(html).toContain('state');
      expect(html).not.toContain('%FF');
    }
  });
});

describe('16 KB authorization URL (Cloudflare Workers URL limit) round-trips (#26)', () => {
  const longRu = `https://client.example.com/${'r'.repeat(2048 - 27)}`;
  /** Authorization URL of exactly LIMITS.url bytes; the state (raw `\`, doubling in JSON) fills what is left. */
  function maxUrl(clientId: string, challenge: string) {
    const q = baseQuery(clientId, challenge, { redirect_uri: longRu }).toString();
    const prefix = `${ORIGIN}/authorize${RP}?${q}&state=`;
    const state = '\\'.repeat(LIMITS.url - prefix.length);
    expect((prefix + state).length).toBe(LIMITS.url);
    return { url: prefix + state, state };
  }
  async function consentThenCallback(url: string, verify: boolean) {
    const res = await call(url);
    expect(res.status).toBe(200);
    const html = await res.text();
    let s = { tx: /name="tx" value="([^"]+)"/.exec(html)![1]!, cookie: res.headers.get('set-cookie')!.split(';')[0]! };
    if (verify) {
      const v = await submit(RP, s, { action: 'verify', admin_secret: ADMIN });
      expect(v.status).toBe(200);
      s = { ...s, tx: /name="tx" value="([^"]+)"/.exec(await v.text())![1]! };
    }
    const r = await submit(RP, s, { action: 'authorize', admin_secret: ADMIN, ...UPSTREAM_FIELDS });
    return postedCallback(r);
  }

  it('DCR client', async () => {
    const reg = await googleClient({ token_endpoint_auth_method: 'none', redirect_uris: [longRu] });
    const { url, state } = maxUrl(reg['client_id']!, (await pkce()).challenge);
    expect((await consentThenCallback(url, false)).searchParams.get('state')).toBe(state);
  });

  it('CIMD client with the longest client_id (verified client stored in the transaction too)', async () => {
    const cid = `https://client.example.com/${'c'.repeat(2048 - 27)}`;
    mockFetch({ 'client.example.com': () => Response.json({ client_id: cid, client_name: 'n'.repeat(100), redirect_uris: [longRu] }) });
    const { url, state } = maxUrl(cid, (await pkce()).challenge);
    expect((await consentThenCallback(url, true)).searchParams.get('state')).toBe(state);
  });
});

describe('request parameters (#26)', () => {
  it('ignores unrecognized parameters even when repeated; empty values count as omitted', async () => {
    const reg = await googleClient({ token_endpoint_auth_method: 'none' });
    const { challenge } = await pkce();
    const q = baseQuery(reg['client_id']!, challenge, { state: 's' });
    q.delete('resource');
    const res = await call(`/authorize${RP}?${q}&x-ext=1&x-ext=2&resource=&response_mode=&scope=`);
    expect(res.status).toBe(200);
  });

  it('repeated resource is invalid_target and other repeated OAuth parameters invalid_request, both with state', async () => {
    const reg = await googleClient({ token_endpoint_auth_method: 'none' });
    const { challenge } = await pkce();
    const q = baseQuery(reg['client_id']!, challenge, { state: 'keep me' }).toString();
    for (const [extra, error] of [[`&resource=${encodeURIComponent(`${ORIGIN}/mcp/other`)}`, 'invalid_target'], ['&scope=a&scope=b', 'invalid_request'], ['&code_challenge_method=S256', 'invalid_request']] as const) {
      const res = await call(`/authorize${RP}?${q}${extra}`);
      expect(res.status, extra).toBe(303);
      const loc = new URL(res.headers.get('location')!);
      expect([loc.searchParams.get('error'), loc.searchParams.get('state')], extra).toEqual([error, 'keep me']);
    }
    // client_id / redirect_uri repeated: not verifiable, so no redirect.
    expect((await call(`/authorize${RP}?${q}&redirect_uri=${encodeURIComponent(GOOGLE_CB)}`)).status).toBe(400);
  });

  it('token endpoint: repeated resource is invalid_target; unknown repeated parameters are ignored', async () => {
    const reg = await googleClient({ token_endpoint_auth_method: 'none' });
    const body = `grant_type=refresh_token&refresh_token=x&client_id=${reg['client_id']}`;
    const t = async (extra: string) => (await (await call(`/token${RP}`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: body + extra })).json()) as Record<string, string>;
    expect((await t(`&resource=${encodeURIComponent(ORIGIN + RP)}&resource=${encodeURIComponent(ORIGIN + RP)}`))['error']).toBe('invalid_target');
    expect((await t('&x=1&x=2&resource='))['error']).toBe('invalid_grant'); // reached grant validation
  });
});

describe('MCP data plane (#26)', () => {
  it('relays an upstream HTTP error status without its non-MCP body (405 text/plain for GET)', async () => {
    const { access } = await connect();
    mockFetch({ 'upstream.example.net': () => new Response('Method Not Allowed', { status: 405, headers: { 'content-type': 'text/plain' } }) });
    const res = await call('/mcp', { method: 'GET', headers: { authorization: `Bearer ${access}`, accept: 'text/event-stream' } });
    expect(res.status).toBe(405);
    expect(res.headers.get('content-type')).toBeNull();
    expect(await res.text()).toBe('');
  });
});

describe('Client ID Metadata Documents, draft-ietf-oauth-client-id-metadata-document-03 (#26)', () => {
  const ID = 'https://client.example.com/oauth/client.json';
  const doc = (auth: Record<string, unknown>) => ({ client_id: ID, client_name: 'x', redirect_uris: ['https://client.example.com/cb'], ...auth });
  const ok = (auth: Record<string, unknown>) => parseCimdDocument(ID, doc(auth)).ok;

  it('§5: none only when neither auth property is present, or when declared', () => {
    expect(ok({})).toBe(true);
    expect(ok({ token_endpoint_auth_method: 'none' })).toBe(true);
    expect(ok({ token_endpoint_auth_methods_supported: ['none'] })).toBe(true);
    // ChatGPT's published document: singular private_key_jwt, plural none + private_key_jwt.
    expect(ok({ token_endpoint_auth_method: 'private_key_jwt', token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'] })).toBe(true);
  });

  it('§5: never downgrades a client that declared only methods this server lacks', () => {
    for (const auth of [
      { token_endpoint_auth_methods_supported: ['private_key_jwt'] },
      { token_endpoint_auth_method: 'private_key_jwt' },
      { token_endpoint_auth_methods_supported: [] },
      { token_endpoint_auth_methods_supported: 'none' },
      { token_endpoint_auth_methods_supported: ['none', 7] },
      { token_endpoint_auth_method: 'none', token_endpoint_auth_methods_supported: ['private_key_jwt'] }, // contradicting
      { token_endpoint_auth_method: 7 },
      { token_endpoint_auth_methods_supported: ['none', 'client_secret_basic'] }, // shared secrets are forbidden in a CIMD
      { token_endpoint_auth_method: 'client_secret_post' },
      { client_secret: 'x' },
    ]) expect(ok(auth), JSON.stringify(auth)).toBe(false);
  });

  it('§3: client_id URL rules, compared as an exact string (no normalization)', () => {
    for (const id of ['https://client.example.com/c', 'https://client.example.com:443/c', 'https://Client.Example.com/c', 'https://client.example.com:8443/c', 'https://client.example.com/c?x=1', 'https://client.example.com/a%2Fb']) {
      expect(isCimdClientId(id), id).toBe(true);
    }
    for (const id of ['https://client.example.com', 'https://client.example.com/', 'https://u:p@client.example.com/c', 'https://client.example.com/c#f', 'https://client.example.com/a/../c', 'https://client.example.com/./c', 'https://client.example.com/a/%2e%2E/c', 'http://client.example.com/c', 'https://client.example.com/a b']) {
      expect(isCimdClientId(id), id).toBe(false);
    }
    expect(parseCimdDocument('https://client.example.com:443/c', { ...doc({}), client_id: 'https://client.example.com/c' }).ok).toBe(false);
  });
});
