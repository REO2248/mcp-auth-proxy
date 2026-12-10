import { createExecutionContext, runInDurableObject } from 'cloudflare:test';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { checkConfig, loadConfig } from '../src/config';
import { purposeKey, randomToken, seal } from '../src/crypto';
import worker from '../src/index';
import { sourcePrefix } from '../src/oauth';
import { stateStub } from '../src/state';
import {
  ADMIN, CALLBACK, ORIGIN, UPSTREAM_FIELDS, authorizeDcr, call, connect, env, exchange, form, mockFetch, postedCallback, refresh, registerClient, startAuthorize, submit,
} from './helpers';

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe('code replay is bound to the original context (#3)', () => {
  it('a mismatched presentation of a consumed code is rejected without revoking the grant', async () => {
    const id = (await registerClient()).json['client_id']!;
    const other = (await registerClient()).json['client_id']!;
    const a = await authorizeDcr(id);
    const first = await exchange('/mcp', id, a.code, a.s.verifier);
    expect(first.res.status).toBe(200);
    const rt = String(first.json['refresh_token']);

    const wrongVerifier = `${a.s.verifier.slice(0, -1)}${a.s.verifier.endsWith('A') ? 'B' : 'A'}`;
    for (const [cid, extra] of [
      [id, { code_verifier: wrongVerifier }],
      [id, { redirect_uri: 'https://client.example.com/other' }],
      [other, {}],
    ] as const) {
      expect((await exchange('/mcp', cid, a.code, a.s.verifier, extra)).json['error']).toBe('invalid_grant');
    }
    // Another issuer: the client is unknown there, nothing happens to this grant.
    expect((await exchange('/mcp/x', id, a.code, a.s.verifier, { resource: `${ORIGIN}/mcp/x` })).res.status).toBe(401);
    const r = await refresh('/mcp', id, rt);
    expect(r.res.status).toBe(200);

    // The real replay (same client, redirect URI and verifier) still revokes the family.
    expect((await exchange('/mcp', id, a.code, a.s.verifier)).json['error']).toBe('invalid_grant');
    expect((await refresh('/mcp', id, String(r.json['refresh_token']))).json['error']).toBe('invalid_grant');
  });

  it('keeps only a keyed digest in the tombstone, and refuses legacy rows without a binding', async () => {
    const id = (await registerClient()).json['client_id']!;
    const a = await authorizeDcr(id);
    await exchange('/mcp', id, a.code, a.s.verifier);
    const rows = await runInDurableObject(stateStub(env), (_i, state) =>
      state.storage.sql.exec<{ payload: string | null; bind: string | null }>('SELECT payload, bind FROM codes').toArray());
    for (const r of rows.filter((x) => x.payload === null)) expect(r.bind).toMatch(/^[0-9a-f]{64}$/);
    const t = Math.floor(Date.now() / 1000);
    expect(await stateStub(env).consumeCode('nope', id, 'x'.repeat(64), t, null, null)).toBe('invalid');
  });
});

describe('registration lifetime vs. grants (#4)', () => {
  it('an approved registration cannot expire between consent and exchange, and then lives as long as its grant', async () => {
    const reg = await registerClient('/mcp', { token_endpoint_auth_method: 'client_secret_post' });
    const id = reg.json['client_id']!;
    const secret = reg.json['client_secret']!;
    const base = Date.now();
    vi.useFakeTimers({ now: base + 7 * 86400_000 - 60_000, toFake: ['Date'] }); // 1 min before the unused deadline
    const a = await authorizeDcr(id);
    vi.setSystemTime(base + 7 * 86400_000 + 30_000); // after the unused deadline, code still valid
    const t = await exchange('/mcp', id, a.code, a.s.verifier, { client_secret: secret });
    expect(t.res.status).toBe(200);
    vi.setSystemTime(base + 30 * 86400_000); // past the unused deadline, within refresh idle
    await runInDurableObject(stateStub(env), (instance) => instance.alarm());
    const r = await refresh('/mcp', id, String(t.json['refresh_token']), { client_secret: secret });
    expect(r.res.status).toBe(200);
  });
});

describe('short-lived rows are cleaned up near their deadline (#5)', () => {
  it('schedules the alarm at the code deadline and removes the payload on use and the row after expiry', async () => {
    const id = (await registerClient()).json['client_id']!;
    const a = await authorizeDcr(id);
    const stub = stateStub(env);
    const codeExp = Math.floor(Date.now() / 1000) + 120;
    const alarm = await runInDurableObject(stub, (_i, state) => state.storage.getAlarm());
    expect(alarm).not.toBeNull();
    expect(alarm!).toBeLessThanOrEqual((codeExp + 2) * 1000);

    await exchange('/mcp', id, a.code, a.s.verifier);
    const count = () => runInDurableObject(stub, (_i, state) =>
      state.storage.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM codes WHERE expires_at <= ?', Math.floor(Date.now() / 1000) + 130).one());
    const before = await count();
    expect(before.n).toBeGreaterThan(0);

    vi.useFakeTimers({ now: Date.now() + 10 * 60_000, toFake: ['Date'] });
    await runInDurableObject(stub, (instance) => instance.alarm());
    expect((await count()).n).toBe(0);
    const next = await runInDurableObject(stub, (_i, state) => state.storage.getAlarm());
    expect(next === null || next <= Date.now() + 3600_000 + 1000).toBe(true);
  });
});

describe('Cloudflare Access mode binds the transaction to one identity (#7)', () => {
  const accessEnv = { ...env, AUTH_MODE: 'access' } as typeof env;
  const as = (email: string | null) => Object.assign(createExecutionContext(), {
    access: email === null ? undefined : { aud: 'test', getIdentity: async () => ({ email }) },
  }) as ExecutionContext;
  const send = (path: string, init: RequestInit, ctx: ExecutionContext, e = accessEnv) =>
    worker.fetch(new Request(ORIGIN + path, { redirect: 'manual', ...init }) as Request<unknown, IncomingRequestCfProperties>, e, ctx);

  async function start(email: string | null) {
    const id = (await registerClient()).json['client_id']!;
    const q = new URLSearchParams({ response_type: 'code', client_id: id, redirect_uri: CALLBACK, code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', code_challenge_method: 'S256' });
    const res = await send(`/authorize/mcp?${q}`, {}, as(email));
    const html = await res.text();
    return { res, html, tx: /name="tx" value="([^"]+)"/.exec(html)?.[1] ?? '', cookie: (res.headers.get('set-cookie') ?? '').split(';')[0] ?? '' };
  }
  const post = (s: { tx: string; cookie: string }, ctx: ExecutionContext, e = accessEnv) => {
    const init = form({ tx: s.tx, action: 'authorize', ...UPSTREAM_FIELDS });
    return send('/authorize/mcp', { ...init, headers: { ...init.headers, cookie: s.cookie, origin: ORIGIN } }, ctx, e);
  };

  it('fails closed without an identity, and never asks for the admin secret', async () => {
    expect((await start(null)).res.status).toBe(403);
    const s = await start('a@example.com');
    expect(s.res.status).toBe(200);
    expect(s.html).not.toContain('admin_secret');
    expect((await post(s, as(null))).status).toBe(403);
  });

  it('refuses a different identity than the one that opened the page, and accepts the same one', async () => {
    const s = await start('a@example.com');
    expect((await post(s, as('b@example.com'))).status).toBe(403);
    expect((await postedCallback(await post(s, as('a@example.com')))).searchParams.get('code')).toBeTruthy();
  });

  it('refuses a transaction started under another auth mode', async () => {
    const id = (await registerClient()).json['client_id']!;
    const s = await startAuthorize(id); // secret mode
    expect((await post(s, as('a@example.com'))).status).toBe(409);
    const a = await start('a@example.com');
    const r = await submit('/mcp', a, { action: 'authorize', admin_secret: ADMIN, ...UPSTREAM_FIELDS }); // back in secret mode
    expect(r.status).toBe(409);
  });
});

describe('configuration and token schema (#8)', () => {
  const key = 'dGVzdC1vbmx5LWtleS1ub3QtZm9yLXByb2R1Y3Rpb24';
  const admin = 'test-admin-secret-0123456789abcdefghijklmnopqrstuv';
  const ns = {} as DurableObjectNamespace<never>;
  const problems = (e: Record<string, string>) => checkConfig({ OAUTH_STATE: ns, ...e } as never).problems;

  it('names the problem without echoing values', () => {
    expect(problems({})).toEqual(['TOKEN_KEY is missing']);
    expect(problems({ TOKEN_KEY: key, ADMIN_SECRET: 'with\r\nbreak' })).toEqual(['ADMIN_SECRET contains a line break, which a browser password field cannot submit']);
    expect(problems({ TOKEN_KEY: 'A'.repeat(43), ADMIN_SECRET: admin })).toEqual(['TOKEN_KEY is invalid']);
    expect(problems({ TOKEN_KEY: key, ADMIN_SECRET: key })).toEqual([]); // discouraged, not refused (README: do not use TOKEN_KEY as the password)
    expect(problems({ TOKEN_KEY: key, AUTH_MODE: 'none' })).toEqual(['AUTH_MODE is invalid']);
    expect(problems({ TOKEN_KEY: key, ADMIN_SECRET: admin, UPSTREAM_HOST_ALLOWLIST: '.com' })).toEqual(['UPSTREAM_HOST_ALLOWLIST is invalid']);
    expect(problems({ TOKEN_KEY: key, ADMIN_SECRET: admin, UPSTREAM_HOST_ALLOWLIST: 'https://api.example.net' })).toEqual(['UPSTREAM_HOST_ALLOWLIST is invalid']);
    expect(problems({ TOKEN_KEY: key, ADMIN_SECRET: admin, UPSTREAM_HOST_ALLOWLIST: 'api.example.net, .tools.example.org' })).toEqual([]);
    for (const p of problems({ TOKEN_KEY: 'x'.repeat(43), ADMIN_SECRET: 'replace-me-please-' })) expect(p).not.toMatch(/xxx|replace/);
  });

  it('shows a setup page and a diagnostic health check while misconfigured', async () => {
    const e = { ...env, TOKEN_KEY: undefined } as unknown as typeof env;
    const ctx = createExecutionContext();
    const health = await worker.fetch(new Request(`${ORIGIN}/healthz`) as Request<unknown, IncomingRequestCfProperties>, e, ctx);
    expect(health.status).toBe(503);
    expect(await health.text()).toBe('misconfigured: TOKEN_KEY is missing');
    const home = await worker.fetch(new Request(`${ORIGIN}/?lang=ja`, { headers: { 'accept-language': 'ja' } }) as Request<unknown, IncomingRequestCfProperties>, e, ctx);
    expect(home.status).toBe(503);
    const html = await home.text();
    expect(html).toContain('Setup required');
    expect(html).toContain('<html lang="en">');
    expect(html).not.toContain(ADMIN);
    const mcp = await worker.fetch(new Request(`${ORIGIN}/mcp`, { method: 'POST' }) as Request<unknown, IncomingRequestCfProperties>, e, ctx);
    expect(mcp.status).toBe(503);
  });

  it('rejects authenticated payloads with a wrong schema, lifetime or key', async () => {
    const c = await connect();
    mockFetch({ 'upstream.example.net': () => new Response('{}', { headers: { 'content-type': 'application/json' } }) });
    const k = await purposeKey(loadConfig(env)!.tokenKey, 'access');
    const t = Math.floor(Date.now() / 1000);
    const good = { iss: ORIGIN, aud: `${ORIGIN}/mcp`, sub: 'admin', cid: 'c', gid: randomToken(16), jti: randomToken(16), scp: ['mcp:access'], iat: t, exp: t + 900, up: { url: 'https://upstream.example.net/mcp', headers: [] } };
    const mcp = async (claims: Record<string, unknown>, key = k) => (await call('/mcp', {
      method: 'POST', body: '{}', headers: { authorization: `Bearer ${await seal(key, 'access', claims)}`, 'content-type': 'application/json' },
    })).status;
    expect(await mcp(good)).toBe(200);
    for (const bad of [
      { gid: 'g' }, { jti: 'short' }, { iat: t + 120 }, { exp: t + 901 }, { exp: t + 0.5 }, { iat: '1' }, { aud: `${ORIGIN}/mcp/x` },
      { sub: '' }, { up: 'https://upstream.example.net/mcp' }, { scp: 'mcp:access' },
    ]) {
      expect(await mcp({ ...good, ...bad }), JSON.stringify(bad)).toBe(401);
    }
    // A rotated TOKEN_KEY invalidates every token minted under the old one.
    const oldKey = await purposeKey(new Uint8Array(32).fill(9), 'access');
    expect(await mcp(good, oldKey)).toBe(401);
    const rk = await purposeKey(new Uint8Array(32).fill(9), 'refresh');
    const oldRefresh = await seal(rk, 'refresh', { ...good, am: 'none', gen: 1, exp: t + 1000 });
    expect((await refresh('/mcp', c.clientId, oldRefresh)).json['error']).toBe('invalid_grant');
  });
});

describe('registration source buckets (#2)', () => {
  it('groups IPv6 by /64 and keeps IPv4 addresses whole', () => {
    expect(sourcePrefix('203.0.113.9')).toBe('203.0.113.9');
    expect(sourcePrefix('2001:db8:1:2:3:4:5:6')).toBe('2001:db8:1:2::/64');
    expect(sourcePrefix('2001:db8:1:2::9')).toBe('2001:db8:1:2::/64');
    expect(sourcePrefix('2001:db8::1')).toBe('2001:db8:0:0::/64');
  });

  it('never stores raw IP addresses', async () => {
    await call('/register/mcp', {
      method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.77' },
      body: JSON.stringify({ redirect_uris: [CALLBACK], token_endpoint_auth_method: 'none' }),
    });
    const dump = await runInDurableObject(stateStub(env), (_i, state) => JSON.stringify(state.storage.sql.exec('SELECT * FROM clients').toArray()));
    expect(dump).not.toContain('198.51.100');
  });
});
