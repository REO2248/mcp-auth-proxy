import { runInDurableObject } from 'cloudflare:test';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { stateStub } from '../src/state';
import {
  ADMIN, CALLBACK, ORIGIN, UPSTREAM, UPSTREAM_FIELDS, authorizeDcr, call, connect, continuationTarget, env, exchange, form, mockFetch,
  pkce, postedCallback, refresh, registerClient, startAuthorize, submit,
} from './helpers';

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

async function dumpState(): Promise<string> {
  return runInDurableObject(stateStub(env), (_i, state) =>
    JSON.stringify(['clients', 'txs', 'codes', 'grants'].map((t) => state.storage.sql.exec(`SELECT * FROM ${t}`).toArray())));
}

describe('discovery', () => {
  it('publishes one issuer per resource with matching endpoints', async () => {
    const prm = await (await call('/.well-known/oauth-protected-resource/mcp/t3')).json();
    expect(prm).toEqual({ resource: `${ORIGIN}/mcp/t3`, authorization_servers: [`${ORIGIN}/oauth/mcp/t3`], bearer_methods_supported: ['header'], scopes_supported: ['mcp:access'] });
    const as = (await (await call('/.well-known/oauth-authorization-server/oauth/mcp/t3')).json()) as Record<string, unknown>;
    expect(as['issuer']).toBe(`${ORIGIN}/oauth/mcp/t3`);
    expect(as['authorization_endpoint']).toBe(`${ORIGIN}/authorize/mcp/t3`);
    expect(as['token_endpoint']).toBe(`${ORIGIN}/token/mcp/t3`);
    expect(as['code_challenge_methods_supported']).toEqual(['S256']);
    expect(as['authorization_response_iss_parameter_supported']).toBe(true);
    expect(as['client_id_metadata_document_supported']).toBe(true);
    const root = (await (await call('/.well-known/oauth-authorization-server')).json()) as Record<string, unknown>;
    expect(root['issuer']).toBe(ORIGIN);
    expect(root['authorization_endpoint']).toBe(`${ORIGIN}/authorize/mcp`);
    expect(((await (await call('/.well-known/oauth-protected-resource')).json()) as Record<string, unknown>)['resource']).toBe(`${ORIGIN}/mcp`);
  });

  it('answers unauthenticated MCP requests with the exact resource metadata URL', async () => {
    const res = await call('/mcp/t3', { method: 'POST', body: '{}' });
    expect(res.status).toBe(401);
    expect(res.headers.get('www-authenticate')).toBe(`Bearer resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/mcp/t3", scope="mcp:access"`);
  });

  it('refuses plain http', async () => {
    expect((await call('http://gw.example.workers.dev/mcp')).status).toBe(421);
  });
});

describe('dynamic client registration', () => {
  it('registers public and confidential clients and stores only a secret digest', async () => {
    const pub = await registerClient();
    expect(pub.res.status).toBe(201);
    expect(pub.json['client_secret']).toBeUndefined();
    const conf = await registerClient('/mcp', { token_endpoint_auth_method: 'client_secret_post' });
    expect(conf.json['client_secret']).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(conf.json['client_secret_expires_at']).toBe(0);
    expect(await dumpState()).not.toContain(conf.json['client_secret']!);
  });

  it('keeps the supported grant subset and rejects malformed requests', async () => {
    const r = await registerClient('/mcp', { grant_types: ['authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:device_code'] });
    expect(r.json['grant_types']).toEqual(['authorization_code', 'refresh_token']);
    expect((await registerClient('/mcp', { redirect_uris: ['http://localhost/cb'] })).res.status).toBe(400);
    expect((await call('/register/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: 'x'.repeat(33 * 1024) })).status).toBe(413);
    expect((await call('/register/mcp', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: '{}' })).status).toBe(400);
  });

  it('never lets a secret expire on its own (client_secret_expires_at = 0)', async () => {
    const conf = await registerClient('/mcp', { token_endpoint_auth_method: 'client_secret_basic' });
    expect(conf.json['client_secret_expires_at']).toBe(0);
  });
});

describe('registration admission (anonymous DCR pool)', () => {
  const ids = (stub: DurableObjectStub<import('../src/state').OAuthState>) =>
    runInDurableObject(stub, (_i, state) => state.storage.sql.exec<{ id: string; status: string }>('SELECT id, status FROM clients ORDER BY id').toArray());
  const fresh = (name: string) => env.OAUTH_STATE.get(env.OAUTH_STATE.idFromName(name));
  const limits = { maxPending: 4, perSource: 3 };

  it('a source over its quota only pushes out its own oldest pending registration', async () => {
    const stub = fresh('admission-source');
    const t = Math.floor(Date.now() / 1000);
    await stub.registerClient('b0', '{}', null, t + 100, t, 'B', limits);
    for (let i = 0; i < 5; i++) await stub.registerClient(`a${i}`, '{}', null, t + 100, t + 1 + i, 'A', limits);
    const left = (await ids(stub)).map((r) => r.id);
    expect(left).toContain('b0');
    expect(left.filter((id) => id.startsWith('a'))).toEqual(['a2', 'a3', 'a4']);
  });

  it('a full pool evicts from the busiest source and never touches approved registrations', async () => {
    const stub = fresh('admission-global');
    const t = Math.floor(Date.now() / 1000);
    await stub.registerClient('ok', '{}', null, t + 100, t, 'A', limits);
    expect(await stub.issueCode('tx1', t + 600, 'idx1', 'bind', 'g1', 'ok', 'payload', t + 120, t, true)).toBe(true); // admin approved
    await stub.registerClient('a1', '{}', null, t + 100, t + 1, 'A', limits);
    await stub.registerClient('a2', '{}', null, t + 100, t + 2, 'A', limits);
    await stub.registerClient('b1', '{}', null, t + 100, t + 3, 'B', limits);
    await stub.registerClient('c1', '{}', null, t + 100, t + 4, 'C', limits);
    // Pool (4 pending) is full: the next registration evicts A's oldest pending one.
    expect(await stub.registerClient('d1', '{}', null, t + 100, t + 5, 'D', limits)).toBe(1);
    const rows = await ids(stub);
    expect(rows.map((r) => r.id)).toEqual(['a2', 'b1', 'c1', 'd1', 'ok']);
    expect(rows.find((r) => r.id === 'ok')!.status).toBe('approved');
    // Many more sources cannot remove the approved registration either.
    for (let i = 0; i < 20; i++) await stub.registerClient(`x${i}`, '{}', null, t + 100, t + 10 + i, `S${i}`, limits);
    expect((await ids(stub)).map((r) => r.id)).toContain('ok');
  });

  it('recovers: expired pending registrations free their space, and a client can register again', async () => {
    const stub = fresh('admission-expiry');
    const t = Math.floor(Date.now() / 1000);
    for (let i = 0; i < 4; i++) await stub.registerClient(`p${i}`, '{}', null, t + 10, t, `S${i}`, limits);
    expect(await stub.registerClient('late', '{}', null, t + 100, t + 20, 'Z', limits)).toBe(0);
    expect((await ids(stub)).map((r) => r.id)).toEqual(['late']);

    const reg = await registerClient();
    const id = reg.json['client_id']!;
    vi.useFakeTimers({ now: Date.now() + 8 * 86400_000, toFake: ['Date'] });
    expect((await startAuthorize(id)).res.status).toBe(400);
    const again = await registerClient();
    expect(again.res.status).toBe(201);
    expect((await startAuthorize(again.json['client_id']!)).res.status).toBe(200);
  });
});

describe('authorization code flow (DCR)', () => {
  it('completes, binds the code to issuer/client/redirect, and keeps upstream secrets out of storage', async () => {
    const reg = await registerClient();
    const id = reg.json['client_id']!;
    const s = await startAuthorize(id);
    expect(s.res.status).toBe(200);
    expect(s.res.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(s.res.headers.get('content-security-policy')).toContain('form-action \'self\' https://client.example.com');
    expect(s.res.headers.get('set-cookie')).toMatch(/Path=\/authorize\/mcp; Max-Age=600; HttpOnly; Secure; SameSite=Lax/);
    expect(s.html).toContain('client.example.com');

    const res = await submit('/mcp', s, { action: 'authorize', admin_secret: ADMIN, ...UPSTREAM_FIELDS });
    expect(res.status).toBe(200);
    expect(res.headers.get('location')).toBeNull();
    expect(res.headers.get('referrer-policy')).toBe('no-referrer');
    expect(res.headers.get('cache-control')).toBe('no-store');
    const page = await res.clone().text();
    expect(page).toContain('<meta name="referrer" content="no-referrer">');
    expect(page).not.toMatch(/<script/i);
    expect(page).not.toMatch(/<form/i);
    expect(page).toContain('&#38;state=');
    expect(page).not.toContain('&state=');
    const csp = res.headers.get('content-security-policy')!;
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("form-action 'none'");
    expect(csp).not.toContain('client.example.com');
    const loc = new URL(continuationTarget(page));
    expect(loc.origin + loc.pathname).toBe(CALLBACK);
    expect(loc.searchParams.get('state')).toBe('st-123');
    expect(loc.searchParams.get('iss')).toBe(ORIGIN);
    const code = loc.searchParams.get('code')!;
    expect(code).toMatch(/^[A-Za-z0-9_-]{43}$/);

    const before = await dumpState();
    for (const secret of [UPSTREAM, 'upstream-secret-token', 'upstream-api-key', code]) expect(before).not.toContain(secret);

    const t = await exchange('/mcp', id, code, s.verifier);
    expect(t.res.status).toBe(200);
    expect(t.res.headers.get('cache-control')).toBe('no-store');
    expect(t.json).toMatchObject({ token_type: 'Bearer', expires_in: 900, scope: 'mcp:access' });
    const after = await dumpState();
    for (const secret of [UPSTREAM, 'upstream-secret-token', 'upstream-api-key', code, String(t.json['access_token']), String(t.json['refresh_token'])]) {
      expect(after).not.toContain(secret);
    }
    expect(after).not.toMatch(/"payload":"ey/); // consumed code payload deleted
  });

  it('rejects wrong verifier, redirect, client, resource and issuer without consuming the code', async () => {
    const reg = await registerClient();
    const id = reg.json['client_id']!;
    const other = (await registerClient()).json['client_id']!;
    const a = await authorizeDcr(id);
    const bad = await exchange('/mcp', id, a.code, `${a.s.verifier.slice(0, -1)}${a.s.verifier.endsWith('A') ? 'B' : 'A'}`);
    expect(bad.json['error']).toBe('invalid_grant');
    expect((await exchange('/mcp', id, a.code, a.s.verifier, { redirect_uri: 'https://client.example.com/other' })).json['error']).toBe('invalid_grant');
    expect((await exchange('/mcp', other, a.code, a.s.verifier)).json['error']).toBe('invalid_grant');
    expect((await exchange('/mcp', id, a.code, a.s.verifier, { resource: `${ORIGIN}/mcp/x` })).json['error']).toBe('invalid_target');
    // Same code at another issuer's token endpoint: the client is not registered there.
    expect((await exchange('/mcp/x', id, a.code, a.s.verifier, { resource: `${ORIGIN}/mcp/x` })).res.status).toBe(401);
    expect((await exchange('/mcp', id, a.code, a.s.verifier)).res.status).toBe(200);
  });

  it('revokes the grant when a consumed code is replayed', async () => {
    const reg = await registerClient();
    const id = reg.json['client_id']!;
    const a = await authorizeDcr(id);
    const first = await exchange('/mcp', id, a.code, a.s.verifier);
    expect(first.res.status).toBe(200);
    expect((await exchange('/mcp', id, a.code, a.s.verifier)).json['error']).toBe('invalid_grant');
    expect((await refresh('/mcp', id, String(first.json['refresh_token']))).json['error']).toBe('invalid_grant');
  });

  it('lets at most one of several concurrent exchanges succeed', async () => {
    const id = (await registerClient()).json['client_id']!;
    const a = await authorizeDcr(id);
    const results = await Promise.all(Array.from({ length: 5 }, () => exchange('/mcp', id, a.code, a.s.verifier)));
    expect(results.filter((r) => r.res.status === 200).length).toBe(1);
  });

  it('expires codes after 120 seconds', async () => {
    const id = (await registerClient()).json['client_id']!;
    const a = await authorizeDcr(id);
    vi.useFakeTimers({ now: Date.now() + 121_000, toFake: ['Date'] });
    expect((await exchange('/mcp', id, a.code, a.s.verifier)).json['error']).toBe('invalid_grant');
  });

  it('issues no refresh token to a client registered without the refresh grant', async () => {
    const id = (await registerClient('/mcp', { grant_types: ['authorization_code'] })).json['client_id']!;
    const a = await authorizeDcr(id);
    const t = await exchange('/mcp', id, a.code, a.s.verifier);
    expect(t.json['refresh_token']).toBeUndefined();
  });
});

describe('authorization request validation and consent protection', () => {
  it('shows local errors (no redirect) for unknown clients and unregistered redirect URIs', async () => {
    expect((await startAuthorize('AAAAAAAAAAAAAAAAAAAAAA')).res.status).toBe(400);
    const id = (await registerClient()).json['client_id']!;
    const r = await startAuthorize(id, '/mcp', { redirect_uri: 'https://evil.example/cb' });
    expect(r.res.status).toBe(400);
    expect(r.res.headers.get('location')).toBeNull();
    // Registered at /mcp, used at the /mcp/t3 issuer: unknown there.
    expect((await startAuthorize(id, '/mcp/t3')).res.status).toBe(400);
  });

  it('redirects protocol errors with state and iss once the client is known', async () => {
    const id = (await registerClient()).json['client_id']!;
    for (const [extra, error] of [
      [{ code_challenge_method: 'plain' }, 'invalid_request'],
      [{ resource: `${ORIGIN}/mcp/other` }, 'invalid_target'],
      [{ scope: 'admin' }, 'invalid_scope'],
      [{ response_type: 'token' }, 'unsupported_response_type'],
    ] as const) {
      const r = await startAuthorize(id, '/mcp', extra);
      expect(r.res.status).toBe(303);
      const loc = new URL(r.res.headers.get('location')!);
      expect(loc.searchParams.get('error')).toBe(error);
      expect(loc.searchParams.get('state')).toBe('st-123');
      expect(loc.searchParams.get('iss')).toBe(ORIGIN);
    }
    const dup = await call(`/authorize/mcp?client_id=${id}&client_id=${id}`);
    expect(dup.status).toBe(400);
  });

  it('accepts a missing resource only as this issuer\'s single resource', async () => {
    const reg = await registerClient('/mcp/t3');
    const id = reg.json['client_id']!;
    const s = await startAuthorize(id, '/mcp/t3', { resource: '' });
    expect(s.res.status).toBe(200);
  });

  it('requires the CSRF cookie, same origin, the admin secret and a fresh transaction', async () => {
    const id = (await registerClient()).json['client_id']!;
    const s = await startAuthorize(id);
    expect((await submit('/mcp', { ...s, cookie: '' }, { action: 'authorize', admin_secret: ADMIN, ...UPSTREAM_FIELDS })).status).toBe(403);
    expect((await submit('/mcp', s, { action: 'authorize', admin_secret: ADMIN, ...UPSTREAM_FIELDS }, { origin: 'https://evil.example' })).status).toBe(403);
    const wrong = await submit('/mcp', s, { action: 'authorize', admin_secret: 'nope', ...UPSTREAM_FIELDS });
    expect(wrong.status).toBe(401);
    expect(await wrong.text()).not.toContain('upstream-secret-token');
    const other = await startAuthorize(id);
    expect((await submit('/mcp', { tx: s.tx, cookie: other.cookie }, { action: 'authorize', admin_secret: ADMIN, ...UPSTREAM_FIELDS })).status).toBe(403);
    expect((await submit('/mcp', { tx: s.tx.slice(0, -2) + 'AA', cookie: s.cookie }, { action: 'authorize', admin_secret: ADMIN })).status).toBe(400);

    const ok = await submit('/mcp', s, { action: 'authorize', admin_secret: ADMIN, ...UPSTREAM_FIELDS });
    expect((await postedCallback(ok)).searchParams.get('code')).toBeTruthy();
    expect(ok.headers.get('set-cookie')).toContain('Max-Age=0');
    expect((await submit('/mcp', s, { action: 'authorize', admin_secret: ADMIN, ...UPSTREAM_FIELDS })).status).toBe(409);

    vi.useFakeTimers({ now: Date.now() + 601_000, toFake: ['Date'] });
    expect((await submit('/mcp', other, { action: 'authorize', admin_secret: ADMIN, ...UPSTREAM_FIELDS })).status).toBe(400);
  });

  it('rejects unsafe upstream input without echoing secrets', async () => {
    const id = (await registerClient()).json['client_id']!;
    const s = await startAuthorize(id);
    const cases: Array<[Record<string, string>, string]> = [
      [{ upstream_url: 'https://127.0.0.1/mcp' }, 'upstream_url'],
      [{ upstream_url: 'http://upstream.example.net/mcp' }, 'upstream_url'],
      [{ upstream_url: `${ORIGIN}/mcp` }, 'upstream_url'],
      [{ upstream_url: UPSTREAM, h1_name: 'Host', h1_value: 'sekrit-1' }, 'h1_name'],
      // auth_type is required and must be known: never silently "none".
      [{ upstream_url: UPSTREAM, bearer_token: 'sekrit-2', basic_user: 'u', basic_pass: 'sekrit-3' }, 'auth_none'],
      [{ upstream_url: UPSTREAM, auth_type: 'oauth', bearer_token: 'sekrit-4' }, 'auth_none'],
      // Credentials are never trimmed: surrounding whitespace is an error, not a silent change.
      [{ upstream_url: UPSTREAM, auth_type: 'bearer', bearer_token: ' sekrit-7' }, 'bearer_token'],
      [{ upstream_url: UPSTREAM, auth_type: 'bearer', bearer_token: 'sekrit-8\n' }, 'bearer_token'],
      [{ upstream_url: UPSTREAM, auth_type: 'none', h1_name: 'x-key', h1_value: 'sekrit-9 ' }, 'h1_name'],
      [{ upstream_url: UPSTREAM, auth_type: 'none', cf_access: '1', cf_client_id: 'id', cf_client_secret: '\tsekrit-10' }, 'cf_client_secret'],
      [{ upstream_url: UPSTREAM, auth_type: 'basic', basic_user: 'u', basic_pass: 'sekrit-11'.repeat(200) }, 'basic_user'],
      // A secret typed into a header-name field is not echoed in the error either.
      [{ upstream_url: UPSTREAM, auth_type: 'none', h1_name: 'sekrit-12', h1_value: 'v', h2_name: 'sekrit-12', h2_value: 'w' }, ''],
      [{ upstream_url: UPSTREAM, auth_type: 'bearer' }, 'bearer_token'],
      [{ upstream_url: UPSTREAM, auth_type: 'basic', basic_user: 'a:b', basic_pass: 'sekrit-5' }, 'basic_user'],
      [{ upstream_url: UPSTREAM, auth_type: 'none', cf_access: '1', cf_client_id: 'sekrit-6' }, 'cf_client_secret'],
      [{ upstream_url: UPSTREAM, auth_type: 'none', h3_name: 'x-a', h3_value: '' }, 'h3_name'],
    ];
    for (const [fields, field] of cases) {
      const r = await submit('/mcp', s, { action: 'authorize', admin_secret: ADMIN, ...fields });
      expect(r.status, JSON.stringify(fields)).toBe(400);
      const html = await r.text();
      expect(html).toContain('Authorize MCP connection');
      expect(html).toContain('role="alert"');
      expect(html).not.toMatch(/sekrit-/);
      if (field) expect(html, field).toMatch(new RegExp(`id="${field}"[^>]*aria-invalid="true"`));
    }
  });

  it('keeps only the auth choice on retry: never a URL, header name or secret', async () => {
    const id = (await registerClient()).json['client_id']!;
    const s = await startAuthorize(id);
    const safe = await submit('/mcp', s, {
      action: 'authorize', admin_secret: ADMIN, upstream_url: 'https://upstream.example.net/sekrit-path', auth_type: 'basic', basic_user: 'user-1', basic_pass: '',
      cf_access: '1', cf_client_id: 'cf-id-sekrit', h1_name: 'X-Sekrit-Name', h1_value: 'sekrit-key',
    });
    const html = await safe.text();
    expect(html).toMatch(/id="auth_basic"[^>]*checked/);
    expect(html).toMatch(/id="cf_access"[^>]*checked/);
    expect(html).not.toContain('user-1');
    expect(html).not.toMatch(/sekrit/i);
    expect(html).toContain('URL, header names and every secret value were cleared');
  });

  it('renders an accessible, script-light page and escapes client-controlled text', async () => {
    const id = (await registerClient('/mcp', { client_name: '<img src=x onerror=alert(1)>"' })).json['client_id']!;
    const s = await startAuthorize(id);
    const html = s.html;
    expect(html).toContain('&#60;img src=x onerror=alert(1)&#62;&#34;');
    expect(html).not.toContain('<img');
    expect(html).toContain('name="viewport"');
    expect(html).toContain('<html lang="en">');
    // Every visible input has a label; reveal buttons start hidden (no-JS users never see dead controls).
    for (const m of html.matchAll(/<input id="([^"]+)"/g)) expect(html, m[1]).toContain(`for="${m[1]}"`);
    expect(html).toMatch(/data-reveal="bearer_token"[^>]*hidden/);
    const csp = s.res.headers.get('content-security-policy')!;
    expect(csp).toMatch(/script-src 'nonce-[A-Za-z0-9_-]+'/);
    expect(csp).toContain("default-src 'none'");
    expect(html).not.toMatch(/<script[^>]*\ssrc=/);
    expect(html).not.toMatch(/<[^>]+\son[a-z]+=/i); // no inline event handlers
  });

  it('stays in English regardless of Accept-Language, and protocol errors keep their identifiers', async () => {
    const id = (await registerClient()).json['client_id']!;
    const { challenge } = await pkce();
    const q = new URLSearchParams({ response_type: 'code', client_id: id, redirect_uri: CALLBACK, code_challenge: challenge, code_challenge_method: 'S256' });
    const ja = await call(`/authorize/mcp?${q}`, { headers: { 'accept-language': 'ja-JP,ja;q=0.9,en;q=0.8' } });
    const html = await ja.text();
    expect(html).toContain('<html lang="en">');
    expect(html).toContain('Authorize MCP connection');
    expect(html).not.toContain('name="lang"');
    const fr = await call(`/authorize/mcp?${q}`, { headers: { 'accept-language': 'fr-FR' } });
    expect(await fr.text()).toContain('<html lang="en">');
    const bad = await call(`/authorize/mcp?${q}&scope=admin`, { headers: { 'accept-language': 'ja' } });
    expect(new URL(bad.headers.get('location')!).searchParams.get('error')).toBe('invalid_scope');
  });

  it('handles worst-case request sizes (8 long redirect URIs, 1 KiB state)', async () => {
    const long = `${CALLBACK}?p=${'a'.repeat(1900)}`;
    const id = (await registerClient('/mcp/t3', { redirect_uris: Array.from({ length: 8 }, (_, i) => `${long}${i}`) })).json['client_id']!;
    const s = await startAuthorize(id, '/mcp/t3', { redirect_uri: `${long}7`, state: 's'.repeat(1024) });
    expect(s.res.status).toBe(200);
    const r = await submit('/mcp/t3', s, { action: 'authorize', admin_secret: ADMIN, ...UPSTREAM_FIELDS });
    expect(r.status).toBe(200);
    expect(continuationTarget(await r.text()).startsWith(`${long}7&code=`)).toBe(true);
  });

  it('cancel returns access_denied to the verified callback', async () => {
    const id = (await registerClient()).json['client_id']!;
    const s = await startAuthorize(id);
    const r = await submit('/mcp', s, { action: 'cancel' });
    const loc = await postedCallback(r);
    expect(loc.searchParams.get('error')).toBe('access_denied');
    expect(loc.searchParams.get('iss')).toBe(ORIGIN);
  });
});

describe('Client ID Metadata Documents', () => {
  const CIMD = 'https://client.example.com/oauth/client.json';
  const doc = {
    client_id: CIMD, client_name: 'Example AI', redirect_uris: [CALLBACK], token_endpoint_auth_method: 'private_key_jwt',
    token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'], grant_types: ['authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:jwt-bearer'], response_types: ['code'],
  };
  const serve = (body: unknown, init: ResponseInit = {}) => mockFetch({
    'client.example.com': () => new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' }, ...init }),
  });

  it('does not fetch before admin authentication, then verifies and completes', async () => {
    const m = serve(doc);
    const s = await startAuthorize(CIMD, '/mcp/t3');
    expect(s.res.status).toBe(200);
    expect(s.html).toContain('Not checked yet');
    expect(s.html).not.toContain('upstream_url');
    expect(s.res.headers.get('content-security-policy')).toContain("form-action 'self';");
    expect(m.seen.length).toBe(0);

    const denied = await submit('/mcp/t3', s, { action: 'verify', admin_secret: 'wrong' });
    expect(denied.status).toBe(401);
    expect(m.seen.length).toBe(0);

    const verified = await submit('/mcp/t3', s, { action: 'verify', admin_secret: ADMIN });
    expect(verified.status).toBe(200);
    const html = await verified.text();
    expect(html).toContain('Metadata checked');
    expect(html).toContain('upstream_url');
    expect(html).not.toContain('admin_secret');
    expect(m.seen.length).toBe(1);
    expect(m.seen[0]!.redirect).toBe('manual');
    expect(m.seen[0]!.headers.get('authorization')).toBeNull();
    expect(m.seen[0]!.headers.get('cookie')).toBeNull();

    const tx2 = /name="tx" value="([^"]+)"/.exec(html)![1]!;
    const done = await submit('/mcp/t3', { tx: tx2, cookie: s.cookie }, { action: 'authorize', ...UPSTREAM_FIELDS });
    const loc = await postedCallback(done);
    expect(loc.searchParams.get('iss')).toBe(`${ORIGIN}/oauth/mcp/t3`);
    const t = await exchange('/mcp/t3', CIMD, loc.searchParams.get('code')!, s.verifier);
    expect(t.res.status).toBe(200);
    // Refresh never refetches the document.
    expect((await refresh('/mcp/t3', CIMD, String(t.json['refresh_token']))).res.status).toBe(200);
    expect(m.seen.length).toBe(1);
  });

  it.each([
    ['client_id mismatch', { ...doc, client_id: `${CIMD}?x` }, {}],
    ['redirect not listed', { ...doc, redirect_uris: ['https://client.example.com/other'] }, {}],
    ['no none method', { ...doc, token_endpoint_auth_methods_supported: ['private_key_jwt'] }, {}],
    ['redirect response', doc, { status: 302, headers: { location: 'https://evil.example/' } }],
    ['html', doc, { headers: { 'content-type': 'text/html' } }],
  ])('refuses %s without redirecting', async (_n, body, init) => {
    serve(body, init as ResponseInit);
    const s = await startAuthorize(CIMD);
    const r = await submit('/mcp', s, { action: 'verify', admin_secret: ADMIN });
    expect(r.status).toBe(400);
    expect(r.headers.get('location')).toBeNull();
  });

  it('refuses oversized documents', async () => {
    serve({ ...doc, pad: 'x'.repeat(40000) });
    const s = await startAuthorize(CIMD);
    expect((await submit('/mcp', s, { action: 'verify', admin_secret: ADMIN })).status).toBe(400);
  });

  it('refuses secrets from a public CIMD client at the token endpoint', async () => {
    const init = form({ grant_type: 'refresh_token', refresh_token: 'x', client_id: CIMD, client_secret: 'abc' });
    expect((await call('/token/mcp', init)).status).toBe(401);
  });
});

describe('client authentication', () => {
  async function confidential(method: 'client_secret_basic' | 'client_secret_post') {
    const reg = await registerClient('/mcp', { token_endpoint_auth_method: method });
    const id = reg.json['client_id']!;
    const secret = reg.json['client_secret']!;
    const a = await authorizeDcr(id);
    return { id, secret, a };
  }
  const basic = (id: string, secret: string) => `Basic ${btoa(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`)}`;

  it('client_secret_basic: only the registered method works', async () => {
    const { id, secret, a } = await confidential('client_secret_basic');
    expect((await exchange('/mcp', id, a.code, a.s.verifier, { client_secret: secret })).res.status).toBe(401);
    expect((await exchange('/mcp', id, a.code, a.s.verifier, {}, { authorization: basic(id, 'wrong') })).res.status).toBe(401);
    expect((await exchange('/mcp', id, a.code, a.s.verifier, { client_secret: secret }, { authorization: basic(id, secret) })).json['error']).toBe('invalid_request');
    const ok = await exchange('/mcp', id, a.code, a.s.verifier, {}, { authorization: basic(id, secret) });
    expect(ok.res.status).toBe(200);
  });

  it('client_secret_post: no downgrade to none', async () => {
    const { id, secret, a } = await confidential('client_secret_post');
    expect((await exchange('/mcp', id, a.code, a.s.verifier)).res.status).toBe(401);
    const ok = await exchange('/mcp', id, a.code, a.s.verifier, { client_secret: secret });
    expect(ok.res.status).toBe(200);
    expect((await refresh('/mcp', id, String(ok.json['refresh_token']))).res.status).toBe(401);
    expect((await refresh('/mcp', id, String(ok.json['refresh_token']), { client_secret: secret })).res.status).toBe(200);
  });

  it('public clients may not present a secret', async () => {
    const id = (await registerClient()).json['client_id']!;
    const a = await authorizeDcr(id);
    expect((await exchange('/mcp', id, a.code, a.s.verifier, { client_secret: 'x' })).res.status).toBe(401);
  });
});

describe('refresh tokens', () => {
  it('rotates for public clients and revokes the family on replay', async () => {
    const c = await connect();
    const r1 = await refresh('/mcp', c.clientId, c.refresh);
    expect(r1.res.status).toBe(200);
    expect(r1.json['refresh_token']).not.toBe(c.refresh);
    const replay = await refresh('/mcp', c.clientId, c.refresh);
    expect(replay.json['error']).toBe('invalid_grant');
    expect((await refresh('/mcp', c.clientId, String(r1.json['refresh_token']))).json['error']).toBe('invalid_grant');
  });

  it('allows one winner among concurrent refreshes', async () => {
    const c = await connect();
    const results = await Promise.all(Array.from({ length: 4 }, () => refresh('/mcp', c.clientId, c.refresh)));
    expect(results.filter((r) => r.res.status === 200).length).toBe(1);
  });

  it('rejects wrong client, wrong issuer, wrong resource and expansion of scope', async () => {
    const c = await connect();
    const other = (await registerClient()).json['client_id']!;
    expect((await refresh('/mcp', other, c.refresh)).json['error']).toBe('invalid_grant');
    expect((await refresh('/mcp', c.clientId, c.refresh, { resource: `${ORIGIN}/mcp/x` })).json['error']).toBe('invalid_target');
    expect((await refresh('/mcp', c.clientId, c.refresh, { scope: 'mcp:access admin' })).json['error']).toBe('invalid_scope');
    const t3 = await registerClient('/mcp/t3');
    expect((await refresh('/mcp/t3', t3.json['client_id']!, c.refresh)).json['error']).toBe('invalid_grant');
    // None of the above revoked the grant.
    expect((await refresh('/mcp', c.clientId, c.refresh)).res.status).toBe(200);
  });

  it('expires after the idle TTL and never outlives the grant', async () => {
    const c = await connect();
    vi.useFakeTimers({ now: Date.now() + 31 * 86400_000, toFake: ['Date'] });
    expect((await refresh('/mcp', c.clientId, c.refresh)).json['error']).toBe('invalid_grant');
  });

  it('keeps the token for confidential clients when rotation is disabled (DO level)', async () => {
    const stub = stateStub(env);
    const now = Math.floor(Date.now() / 1000);
    await runInDurableObject(stub, (_i, state) => {
      state.storage.sql.exec("INSERT INTO grants VALUES ('g1', 'cid', 'active', 1, 'h1', ?, ?)", now + 100, now + 1000);
    });
    expect(await stub.refresh('g1', 'cid', 'h1', 1, null, now + 200, now)).toBe('ok');
    expect(await stub.refresh('g1', 'cid', 'h1', 1, null, now + 200, now)).toBe('ok');
    expect(await stub.refresh('g1', 'other', 'h1', 1, null, now + 200, now)).toBe('invalid');
    expect(await stub.refresh('g1', 'cid', 'h1', 1, 'h2', now + 200, now)).toBe('ok');
    expect(await stub.refresh('g1', 'cid', 'h1', 1, 'h3', now + 200, now)).toBe('replay');
    expect(await stub.refresh('g1', 'cid', 'h2', 2, 'h3', now + 200, now)).toBe('invalid');
  });
});

describe('revocation', () => {
  it('revokes the refresh family; access tokens are unsupported; unknown tokens succeed silently', async () => {
    const c = await connect();
    const other = (await registerClient()).json['client_id']!;
    expect((await call('/revoke/mcp', form({ token: c.refresh, client_id: other }))).status).toBe(200);
    expect((await refresh('/mcp', c.clientId, c.refresh)).res.status).toBe(200);
    const c2 = await connect();
    const acc = await call('/revoke/mcp', form({ token: c2.access, client_id: c2.clientId }));
    expect(((await acc.json()) as Record<string, string>)['error']).toBe('unsupported_token_type');
    expect((await call('/revoke/mcp', form({ token: 'garbage', client_id: c2.clientId }))).status).toBe(200);
    expect((await call('/revoke/mcp', form({ token: c2.refresh, client_id: c2.clientId }))).status).toBe(200);
    expect((await refresh('/mcp', c2.clientId, c2.refresh)).json['error']).toBe('invalid_grant');
    expect((await call('/revoke/mcp', form({ token: c2.refresh }))).status).toBe(401);
  });
});

describe('state lifecycle', () => {
  it('extends a used registration to the grant lifetime and garbage-collects expired rows', async () => {
    const c = await connect();
    const stub = stateStub(env);
    const now = Math.floor(Date.now() / 1000);
    const exp = await runInDurableObject(stub, (_i, state) =>
      state.storage.sql.exec<{ expires_at: number }>('SELECT expires_at FROM clients WHERE id = ?', c.clientId).one().expires_at);
    expect(exp).toBeGreaterThanOrEqual(now + 90 * 86400 - 5);

    const unused = (await registerClient()).json['client_id']!;
    vi.useFakeTimers({ now: Date.now() + 8 * 86400_000, toFake: ['Date'] });
    expect((await startAuthorize(unused)).res.status).toBe(400);
    await runInDurableObject(stub, (instance) => instance.alarm());
    const ids = await runInDurableObject(stub, (_i, state) => state.storage.sql.exec<{ id: string }>('SELECT id FROM clients').toArray().map((r) => r.id));
    expect(ids).toContain(c.clientId);
    expect(ids).not.toContain(unused);
  });
});
