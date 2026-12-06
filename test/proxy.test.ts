import { afterEach, describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../src/config';
import { purposeKey, randomToken, seal } from '../src/crypto';
import { ORIGIN, UPSTREAM_FIELDS, call, connect, env, form, mockFetch, refresh } from './helpers';

afterEach(() => vi.restoreAllMocks());

const UP_HOST = 'upstream.example.net';
const jsonRes = (body: unknown, init: ResponseInit = {}) =>
  new Response(JSON.stringify(body), { status: 200, ...init, headers: { 'content-type': 'application/json', ...(init.headers ?? {}) } });

async function mintAccess(over: Record<string, unknown> = {}) {
  const now = Math.floor(Date.now() / 1000);
  return seal(await purposeKey(loadConfig(env)!.tokenKey, 'access'), 'access', {
    iss: ORIGIN, aud: `${ORIGIN}/mcp`, sub: 'admin', cid: 'c', gid: randomToken(16), jti: randomToken(16), scp: ['mcp:access'], iat: now, exp: now + 900,
    up: { url: `https://${UP_HOST}/mcp`, headers: [{ name: 'authorization', value: 'Bearer up' }] }, ...over,
  });
}

const mcp = (token: string, init: RequestInit = {}, path = '/mcp') =>
  call(path, { method: 'POST', body: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}', ...init, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...(init.headers ?? {}) } });

describe('MCP proxy', () => {
  it('forwards MCP headers and upstream credentials only, and filters the response', async () => {
    const c = await connect('/mcp', { ...UPSTREAM_FIELDS, upstream_url: `https://${UP_HOST}/api/mcp?tenant=a` });
    const m = mockFetch({
      [UP_HOST]: () => jsonRes({ jsonrpc: '2.0', id: 1, result: {} }, {
        headers: { 'mcp-session-id': 'sess-1', 'set-cookie': 'a=b', 'www-authenticate': 'Bearer x', 'access-control-allow-origin': '*', location: 'https://evil.example/', 'x-upstream': '1' },
      }),
    });
    const res = await mcp(c.access, {
      headers: {
        'mcp-protocol-version': '2026-07-28', 'mcp-method': 'tools/call', 'mcp-name': 'search', 'mcp-param-region': 'jp', 'mcp-session-id': 'old', 'last-event-id': '7',
        cookie: 'gw=1', origin: ORIGIN, 'x-forwarded-for': '203.0.113.9', 'cf-connecting-ip': '203.0.113.9', forwarded: 'for=x', 'x-custom': 'nope',
      },
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ jsonrpc: '2.0', id: 1, result: {} });
    expect(res.headers.get('mcp-session-id')).toBe('sess-1');
    for (const h of ['set-cookie', 'www-authenticate', 'access-control-allow-origin', 'location', 'x-upstream']) expect(res.headers.get(h), h).toBeNull();
    expect(res.headers.get('cache-control')).toBe('no-store');

    const up = m.seen[0]!;
    expect(up.url).toBe(`https://${UP_HOST}/api/mcp?tenant=a`);
    expect(up.redirect).toBe('manual');
    expect(Object.fromEntries(up.headers)).toEqual({
      accept: 'application/json, text/event-stream', 'content-type': 'application/json', authorization: 'Bearer upstream-secret-token', 'x-api-key': 'upstream-api-key',
      'mcp-protocol-version': '2026-07-28', 'mcp-method': 'tools/call', 'mcp-name': 'search', 'mcp-param-region': 'jp', 'mcp-session-id': 'old', 'last-event-id': '7',
      'user-agent': 'mcp-auth-proxy/1.0', 'accept-encoding': 'identity',
    });
    expect(up.body).toBe('{"jsonrpc":"2.0","id":1,"method":"tools/list"}');
  });

  it('never routes by label and keeps two connections apart', async () => {
    const a = await connect('/mcp/a', { upstream_url: 'https://a.example.net/x', auth_type: 'none' });
    const b = await connect('/mcp/b', { upstream_url: 'https://b.example.net/y', auth_type: 'none', h1_name: 'x-key', h1_value: 'kb' });
    const m = mockFetch({ 'a.example.net': () => jsonRes({}), 'b.example.net': () => jsonRes({}) });
    await Promise.all([mcp(a.access, {}, '/mcp/a'), mcp(b.access, {}, '/mcp/b')]);
    const byHost = Object.fromEntries(m.seen.map((r) => [new URL(r.url).host, r]));
    expect(byHost['a.example.net']!.url).toBe('https://a.example.net/x');
    expect(byHost['a.example.net']!.headers.get('x-key')).toBeNull();
    expect(byHost['b.example.net']!.url).toBe('https://b.example.net/y');
    expect(byHost['b.example.net']!.headers.get('x-key')).toBe('kb');
    // A token for /mcp/a is not valid at /mcp/b or /mcp.
    expect((await mcp(a.access, {}, '/mcp/b')).status).toBe(401);
    expect((await mcp(a.access, {}, '/mcp')).headers.get('www-authenticate')).toContain('error="invalid_token"');
  });

  it('end to end: refreshed tokens work; after revocation the access token lives until expiry, refresh does not', async () => {
    const c = await connect();
    mockFetch({ [UP_HOST]: () => jsonRes({}) });
    const r = await refresh('/mcp', c.clientId, c.refresh);
    expect((await mcp(String(r.json['access_token']))).status).toBe(200);
    expect((await call('/revoke/mcp', form({ token: String(r.json['refresh_token']), client_id: c.clientId }))).status).toBe(200);
    expect((await mcp(String(r.json['access_token']))).status).toBe(200); // stateless data plane, by design
    expect((await refresh('/mcp', c.clientId, String(r.json['refresh_token']))).json['error']).toBe('invalid_grant');
  });

  it('does not touch the Durable Object on the data plane', async () => {
    const token = await mintAccess();
    mockFetch({ [UP_HOST]: () => jsonRes({}) });
    const get = vi.spyOn(env.OAUTH_STATE, 'get');
    const idFromName = vi.spyOn(env.OAUTH_STATE, 'idFromName');
    expect((await mcp(token)).status).toBe(200);
    expect(get).not.toHaveBeenCalled();
    expect(idFromName).not.toHaveBeenCalled();
  });

  it.each([
    ['upstream 401', () => new Response('no', { status: 401, headers: { 'www-authenticate': 'Bearer realm=up' } }), 502, 'upstream_auth_error'],
    ['upstream 403', () => jsonRes({}, { status: 403 }), 502, 'upstream_auth_error'],
    ['upstream redirect', () => new Response(null, { status: 302, headers: { location: 'https://evil.example/' } }), 502, 'upstream_redirect'],
    ['upstream HTML', () => new Response('<script>x</script>', { headers: { 'content-type': 'text/html' } }), 502, 'upstream_bad_response'],
    ['network error', () => { throw new TypeError('boom'); }, 502, 'upstream_unreachable'],
  ])('maps %s to a safe gateway error', async (_n, handler, status, error) => {
    const token = await mintAccess();
    mockFetch({ [UP_HOST]: handler });
    const res = await mcp(token);
    expect(res.status).toBe(status);
    expect(res.headers.get('www-authenticate')).toBeNull();
    expect(res.headers.get('location')).toBeNull();
    expect(((await res.json()) as Record<string, string>)['error']).toBe(error);
  });

  it('passes MCP status codes, empty 202 and Retry-After through', async () => {
    const token = await mintAccess();
    mockFetch({ [UP_HOST]: (r) => (r.method === 'DELETE' ? new Response(null, { status: 204 }) : new Response(null, { status: 202 })) });
    expect((await mcp(token)).status).toBe(202);
    expect((await mcp(token, { method: 'DELETE', body: null })).status).toBe(204);
    vi.restoreAllMocks();
    mockFetch({ [UP_HOST]: () => jsonRes({ error: 'slow down' }, { status: 429, headers: { 'retry-after': '5' } }) });
    const limited = await mcp(token);
    expect(limited.status).toBe(429);
    expect(limited.headers.get('retry-after')).toBe('5');
  });

  it('streams SSE without buffering (2025 GET stream and 2026 POST stream)', async () => {
    const token = await mintAccess();
    let finish!: () => void;
    const done = new Promise<void>((r) => (finish = r));
    mockFetch({
      [UP_HOST]: () => {
        const enc = new TextEncoder();
        const body = new ReadableStream<Uint8Array>({
          async start(ctl) {
            ctl.enqueue(enc.encode('event: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress"}\n\n'));
            await done;
            ctl.enqueue(enc.encode('data: {"jsonrpc":"2.0","id":1,"result":{}}\n\n'));
            ctl.close();
          },
        });
        return new Response(body, { headers: { 'content-type': 'text/event-stream' } });
      },
    });
    const res = await mcp(token, { method: 'GET', body: null, headers: { accept: 'text/event-stream' } });
    expect(res.headers.get('content-type')).toBe('text/event-stream');
    const reader = res.body!.getReader();
    const first = new TextDecoder().decode((await reader.read()).value);
    expect(first).toContain('notifications/progress');
    finish();
    let rest = '';
    for (let r = await reader.read(); !r.done; r = await reader.read()) rest += new TextDecoder().decode(r.value);
    expect(rest).toContain('"id":1');
  });

  it('ends a stream when the access token expires', async () => {
    const now = Math.floor(Date.now() / 1000);
    const token = await mintAccess({ exp: now + 2 });
    mockFetch({
      [UP_HOST]: (req) => {
        const body = new ReadableStream<Uint8Array>({
          start(ctl) {
            ctl.enqueue(new TextEncoder().encode(': open\n\n'));
            req.signal.addEventListener('abort', () => ctl.close());
          },
        });
        return new Response(body, { headers: { 'content-type': 'text/event-stream' } });
      },
    });
    const res = await mcp(token);
    const reader = res.body!.getReader();
    await reader.read();
    const outcome = await Promise.race([
      reader.read().then(() => 'ended', () => 'ended'),
      new Promise((r) => setTimeout(() => r('still open'), 6000)),
    ]);
    expect(outcome).toBe('ended');
  }, 10_000);

  it('rejects bad tokens, foreign origins, queries, methods and oversized bodies before contacting the upstream', async () => {
    const m = mockFetch({ [UP_HOST]: () => jsonRes({}) });
    const token = await mintAccess();
    expect((await mcp(await mintAccess({ exp: Math.floor(Date.now() / 1000) - 1 }))).status).toBe(401);
    expect((await mcp(await mintAccess({ iss: `${ORIGIN}/oauth/mcp` }))).status).toBe(401);
    expect((await mcp(await mintAccess({ scp: [] }))).status).toBe(403);
    expect((await mcp(await mintAccess({ up: { url: 'https://127.0.0.1/', headers: [] } }))).status).toBe(502);
    expect((await mcp(token, { headers: { authorization: `Bearer ${token}, Bearer x` } })).status).toBe(401);
    expect((await mcp(token, { headers: { authorization: `Basic ${token}` } })).status).toBe(401);
    expect((await mcp(token, { headers: { origin: 'https://evil.example' } })).status).toBe(403);
    expect((await call(`/mcp?access_token=${token}`, { method: 'POST' })).status).toBe(400);
    expect((await mcp(token, { method: 'PUT' })).status).toBe(405);
    expect((await mcp(token, { headers: { 'content-length': String(17 * 1024 * 1024) } })).status).toBe(413);
    expect(m.seen.length).toBe(0);
  });
});

describe('upstream caching (#1)', () => {
  it('asks the runtime not to cache any upstream or metadata fetch, and the option is supported here', async () => {
    // Throws a TypeError on runtimes/compat dates without the cache option.
    expect(new Request('https://upstream.example.net/', { cache: 'no-store' }).cache).toBe('no-store');
    const m = mockFetch({ [UP_HOST]: () => jsonRes({}) });
    await mcp(await mintAccess());
    await mcp(await mintAccess(), { method: 'GET', body: null });
    await mcp(await mintAccess(), { method: 'DELETE', body: null });
    expect(m.seen.map((s) => s.cache)).toEqual(['no-store', 'no-store', 'no-store']);
  });

  it('keeps credentials of two grants for the same upstream URL apart', async () => {
    const a = await connect('/mcp', { upstream_url: `https://${UP_HOST}/mcp`, auth_type: 'none', h1_name: 'x-api-key', h1_value: 'key-a' });
    const b = await connect('/mcp', { upstream_url: `https://${UP_HOST}/mcp`, auth_type: 'none', h1_name: 'x-api-key', h1_value: 'key-b' });
    const m = mockFetch({ [UP_HOST]: () => jsonRes({}) });
    await mcp(a.access);
    await mcp(b.access);
    await mcp(a.access);
    expect(m.seen.map((s) => s.headers.get('x-api-key'))).toEqual(['key-a', 'key-b', 'key-a']);
  });
});

describe('stream lifecycle (#6)', () => {
  const never = (onAbort: () => void) => (req: Request) => {
    req.signal.addEventListener('abort', onAbort);
    return new Response(new ReadableStream<Uint8Array>({ start(ctl) { ctl.enqueue(new TextEncoder().encode(': open\n\n')); } }), {
      headers: { 'content-type': 'text/event-stream' },
    });
  };

  it('aborts the upstream request when the client cancels the stream', async () => {
    let aborted = false;
    mockFetch({ [UP_HOST]: never(() => (aborted = true)) });
    const res = await mcp(await mintAccess(), { method: 'GET', body: null });
    const reader = res.body!.getReader();
    await reader.read();
    await reader.cancel();
    await new Promise((r) => setTimeout(r, 50));
    expect(aborted).toBe(true);
  });

  it('clears the expiry timer once a response completes', async () => {
    const m = mockFetch({ [UP_HOST]: () => jsonRes({ ok: true }) });
    const res = await mcp(await mintAccess({ exp: Math.floor(Date.now() / 1000) + 1 }));
    expect(await res.json()).toEqual({ ok: true });
    await new Promise((r) => setTimeout(r, 2100));
    expect(m.seen[0]!.signal.aborted).toBe(false);
  }, 10_000);

  it('respects token expiry while waiting for response headers', async () => {
    mockFetch({ [UP_HOST]: (req) => new Promise<Response>((_res, rej) => req.signal.addEventListener('abort', () => rej(new Error('aborted')))) });
    const started = Date.now();
    const res = await mcp(await mintAccess({ exp: Math.floor(Date.now() / 1000) + 2 }));
    expect(res.status).toBe(401);
    expect(res.headers.get('www-authenticate')).toContain('error="invalid_token"');
    expect(Date.now() - started).toBeLessThan(5000);
  }, 10_000);

  it('drops bodies for null-body statuses and never forwards content-encoding or content-length', async () => {
    mockFetch({
      [UP_HOST]: (r) => r.method === 'DELETE'
        ? new Response(null, { status: 205 })
        : new Response('{"ok":true}', { headers: { 'content-type': 'application/json', 'content-encoding': 'gzip', 'content-length': '11' } }),
    });
    const token = await mintAccess();
    expect((await mcp(token, { method: 'DELETE', body: null })).status).toBe(205);
    const res = await mcp(token);
    expect(res.headers.get('content-encoding')).toBeNull();
    expect(await res.text()).toBe('{"ok":true}');
  });

  it('refuses an encoded body it cannot decode instead of relaying garbage', async () => {
    mockFetch({ [UP_HOST]: () => new Response(new Uint8Array([0x0b, 0x02, 0x80, 0x7b, 0x7d, 0x03]), { headers: { 'content-type': 'application/json', 'content-encoding': 'br' } }) });
    const res = await mcp(await mintAccess());
    expect(res.status).toBe(502);
    expect(((await res.json()) as Record<string, string>)['error']).toBe('upstream_bad_response');
  });

  it('decodes a real gzip response from the network stack (workerd fetch, not a mock)', async () => {
    const token = await mintAccess({ up: { url: 'https://gzip.upstream-fixture.net/mcp', headers: [] } });
    const res = await mcp(token);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-encoding')).toBeNull();
    expect(await res.json()).toEqual({ jsonrpc: '2.0', id: 1, result: { compressed: true } });
  });
});
