import { createExecutionContext } from 'cloudflare:test';
import { afterEach, describe, expect, it, vi } from 'vitest';
import worker from '../src/index';
import { CALLBACK, ORIGIN, UPSTREAM_FIELDS, env, form, mockFetch, pkce, postedCallback, registerClient } from './helpers';

afterEach(() => vi.restoreAllMocks());

type E = typeof env;
const withEnv = (over: Record<string, string | undefined>) => ({ ...env, ...over }) as E;
const NO_AUTH = withEnv({ ADMIN_SECRET: '' });

function send(e: E, path: string, init: RequestInit = {}, ctx = createExecutionContext()) {
  return worker.fetch(new Request(ORIGIN + path, { redirect: 'manual', ...init }) as Request<unknown, IncomingRequestCfProperties>, e, ctx);
}

async function start(e: E, clientId: string, rp = '/mcp') {
  const { verifier, challenge } = await pkce();
  const q = new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: CALLBACK, code_challenge: challenge, code_challenge_method: 'S256', state: 'st' });
  const res = await send(e, `/authorize${rp}?${q}`);
  const html = await res.text();
  return { res, html, verifier, tx: /name="tx" value="([^"]+)"/.exec(html)?.[1] ?? '', cookie: (res.headers.get('set-cookie') ?? '').split(';')[0] ?? '' };
}

function post(e: E, s: { tx: string; cookie: string }, fields: Record<string, string>, headers: Record<string, string> = {}, rp = '/mcp') {
  const init = form({ tx: s.tx, ...fields });
  return send(e, `/authorize${rp}`, { ...init, headers: { ...init.headers, cookie: s.cookie, origin: ORIGIN, ...headers } });
}

async function exchange(e: E, clientId: string, code: string, verifier: string) {
  const res = await send(e, '/token/mcp', form({ grant_type: 'authorization_code', code, redirect_uri: CALLBACK, code_verifier: verifier, client_id: clientId }));
  return { status: res.status, json: (await res.json()) as Record<string, unknown> };
}

describe('no admin password (ADMIN_SECRET empty or unset)', () => {
  it('still requires an explicit approval in the browser, and warns that the proxy is public', async () => {
    for (const e of [NO_AUTH, withEnv({ ADMIN_SECRET: undefined })]) {
      const home = await (await send(e, '/')).text();
      expect(home).toContain('No admin password is set');
      const id = (await registerClient()).json['client_id']!;
      const s = await start(e, id);
      expect(s.res.status).toBe(200); // a page, never an automatic redirect
      expect(s.html).not.toContain('name="admin_secret"');
      expect(s.html).toContain('no admin password');
      const r = await post(e, s, { action: 'authorize', ...UPSTREAM_FIELDS });
      const code = (await postedCallback(r)).searchParams.get('code')!;
      expect((await exchange(e, id, code, s.verifier)).status).toBe(200);
    }
    const ignored = await (await send(NO_AUTH, '/?lang=ja', { headers: { 'accept-language': 'ja' } })).text();
    expect(ignored).toContain('No admin password is set');
    expect(ignored).toContain('<html lang="en">');
  });

  it('keeps CSRF, origin, PKCE, redirect and client checks', async () => {
    const id = (await registerClient()).json['client_id']!;
    const s = await start(NO_AUTH, id);
    expect((await post(NO_AUTH, { ...s, cookie: '' }, { action: 'authorize', ...UPSTREAM_FIELDS })).status).toBe(403);
    expect((await post(NO_AUTH, s, { action: 'authorize', ...UPSTREAM_FIELDS }, { origin: 'https://evil.example' })).status).toBe(403);
    expect((await send(NO_AUTH, `/authorize/mcp?${new URLSearchParams({ response_type: 'code', client_id: id, redirect_uri: 'https://evil.example/cb', code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', code_challenge_method: 'S256' })}`)).status).toBe(400);
    expect((await send(NO_AUTH, `/authorize/mcp?${new URLSearchParams({ response_type: 'code', client_id: 'unknown', redirect_uri: CALLBACK })}`)).status).toBe(400);
    const ok = await post(NO_AUTH, s, { action: 'authorize', ...UPSTREAM_FIELDS });
    const loc = await postedCallback(ok);
    const code = loc.searchParams.get('code')!;
    expect(loc.searchParams.get('iss')).toBe(ORIGIN);
    expect((await exchange(NO_AUTH, id, code, (await pkce()).verifier)).json['error']).toBe('invalid_grant');
    // Upstream checks are unchanged too.
    const s2 = await start(NO_AUTH, id);
    expect((await post(NO_AUTH, s2, { action: 'authorize', upstream_url: 'http://10.0.0.1/mcp', auth_type: 'none' })).status).toBe(400);
  });

  it('fetches a CIMD document only after an explicit verify, with the usual checks', async () => {
    const CIMD = 'https://client.example.com/oauth/client.json';
    const m = mockFetch({ 'client.example.com': () => Response.json({ client_id: CIMD, client_name: 'X', redirect_uris: [CALLBACK], token_endpoint_auth_method: 'none' }) });
    const s = await start(NO_AUTH, CIMD);
    expect(m.seen.length).toBe(0);
    const v = await post(NO_AUTH, s, { action: 'verify' });
    expect(v.status).toBe(200);
    expect(m.seen.length).toBe(1);
    expect(m.seen[0]!.cache).toBe('no-store');
  });
});

describe('ADMIN_SECRET is compared exactly', () => {
  it('accepts any Unicode value byte for byte, with no trimming or normalization', async () => {
    const secret = 'パスワード 🔑 café ';
    const e = withEnv({ ADMIN_SECRET: secret });
    const id = (await registerClient()).json['client_id']!;
    const s = await start(e, id);
    expect(s.html).toContain('name="admin_secret"');
    for (const wrong of [secret.trim(), secret.normalize('NFC'), ` ${secret}`, '']) {
      expect((await post(e, s, { action: 'authorize', admin_secret: wrong, ...UPSTREAM_FIELDS })).status).toBe(401);
    }
    expect((await postedCallback(await post(e, s, { action: 'authorize', admin_secret: secret, ...UPSTREAM_FIELDS }))).searchParams.get('code')).toBeTruthy();
  });

  it('treats a whitespace-only or one-character secret as a password, not as empty', async () => {
    for (const secret of [' ', 'x']) {
      const e = withEnv({ ADMIN_SECRET: secret });
      const s = await start(e, (await registerClient()).json['client_id']!);
      expect(s.html).toContain('name="admin_secret"');
      expect((await post(e, s, { action: 'authorize', ...UPSTREAM_FIELDS })).status).toBe(401);
      expect((await postedCallback(await post(e, s, { action: 'authorize', admin_secret: secret, ...UPSTREAM_FIELDS }))).searchParams.get('code')).toBeTruthy();
    }
  });

  it('accepts a secret of the platform maximum size', async () => {
    const secret = '秘'.repeat(1700); // 5100 bytes of UTF-8, 15 KiB percent-encoded
    const e = withEnv({ ADMIN_SECRET: secret });
    const s = await start(e, (await registerClient()).json['client_id']!);
    expect((await postedCallback(await post(e, s, { action: 'authorize', admin_secret: secret, ...UPSTREAM_FIELDS }))).searchParams.get('code')).toBeTruthy();
  });
});

describe('a consent transaction is bound to the auth configuration it started under', () => {
  const A = withEnv({ ADMIN_SECRET: 'first secret' });
  const B = withEnv({ ADMIN_SECRET: 'second secret' });

  it('turning a password on voids transactions started without one', async () => {
    const s = await start(NO_AUTH, (await registerClient()).json['client_id']!);
    expect((await post(A, s, { action: 'authorize', admin_secret: 'first secret', ...UPSTREAM_FIELDS })).status).toBe(409);
  });

  it('changing the password voids transactions, even ones already past the password check', async () => {
    const s = await start(A, (await registerClient()).json['client_id']!);
    expect((await post(B, s, { action: 'authorize', admin_secret: 'second secret', ...UPSTREAM_FIELDS })).status).toBe(409);

    // CIMD: the page after "verify" no longer asks for the password; it must not survive a change.
    const CIMD = 'https://client.example.com/oauth/client.json';
    mockFetch({ 'client.example.com': () => Response.json({ client_id: CIMD, client_name: 'X', redirect_uris: [CALLBACK], token_endpoint_auth_method: 'none' }) });
    const c = await start(A, CIMD);
    const verified = await post(A, c, { action: 'verify', admin_secret: 'first secret' });
    const tx = /name="tx" value="([^"]+)"/.exec(await verified.text())![1]!;
    expect((await post(B, { tx, cookie: c.cookie }, { action: 'authorize', ...UPSTREAM_FIELDS })).status).toBe(409);
    expect((await post(NO_AUTH, { tx, cookie: c.cookie }, { action: 'authorize', ...UPSTREAM_FIELDS })).status).toBe(409);
    expect((await postedCallback(await post(A, { tx, cookie: c.cookie }, { action: 'authorize', ...UPSTREAM_FIELDS }))).searchParams.get('code')).toBeTruthy();
  });

  it('switching to no password voids transactions started with one', async () => {
    const s = await start(A, (await registerClient()).json['client_id']!);
    expect((await post(NO_AUTH, s, { action: 'authorize', ...UPSTREAM_FIELDS })).status).toBe(409);
  });
});

describe('fail closed', () => {
  it('Access mode without an identity is refused even when ADMIN_SECRET is empty', async () => {
    const e = withEnv({ AUTH_MODE: 'access', ADMIN_SECRET: '' });
    const s = await start(e, (await registerClient()).json['client_id']!);
    expect(s.res.status).toBe(403);
    expect(await (await send(e, '/')).text()).not.toContain('No admin password');
  });

  it('an unknown AUTH_MODE disables the proxy', async () => {
    const e = withEnv({ AUTH_MODE: 'off', ADMIN_SECRET: '' });
    expect((await send(e, '/healthz')).status).toBe(503);
    expect((await send(e, '/register/mcp', { method: 'POST', body: '{}' })).status).toBe(503);
  });

  it('a line break in ADMIN_SECRET is reported without the value', async () => {
    const e = withEnv({ ADMIN_SECRET: 'hunter2\n' });
    const h = await send(e, '/healthz');
    expect(h.status).toBe(503);
    expect(await h.text()).not.toContain('hunter2');
  });
});
