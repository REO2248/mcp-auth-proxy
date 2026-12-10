import { gzipSync, deflateSync, brotliCompressSync } from 'node:zlib';
import { createExecutionContext } from 'cloudflare:test';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { LIMITS, loadConfig } from '../src/config';
import { purposeKey, randomToken, seal } from '../src/crypto';
import worker from '../src/index';
import {
  ADMIN, CALLBACK, ORIGIN, UPSTREAM_FIELDS, call, env, form, mockFetch, pkce, postedCallback, registerClient, startAuthorize, submit,
} from './helpers';

// Regression tests for issues #18-#24 (review of v1.2.0).
afterEach(() => vi.restoreAllMocks());

describe('size limits hold for the largest values each earlier stage accepts (#23)', () => {
  // 253-character host and four 64-character labels: the longest issuer / resource routing allows.
  const host = ['a'.repeat(63), 'b'.repeat(63), 'c'.repeat(63), 'd'.repeat(61)].join('.');
  const origin = `https://${host}`;
  const rp = `/mcp/${['e', 'f', 'g', 'h'].map((x) => x.repeat(64)).join('/')}`;
  const iss = `${origin}/oauth${rp}`;
  const aud = origin + rp;
  const cid = `https://client.example.com/${'a'.repeat(2048 - 27)}`; // CIMD client_id maximum
  const ru = `https://client.example.com/${'"'.repeat(2048 - 27)}`; // '"' doubles in JSON
  const sub = `access:${'\u0001'.repeat(500)}`; // control characters grow 6× in JSON
  const base = { url: 'https://upstream.example.net/', headers: [] as unknown[] };
  const up = { ...base, url: base.url + 'a'.repeat(LIMITS.upstreamJson - JSON.stringify(base).length) };
  const key = new Uint8Array(32).fill(7);
  const t = Math.floor(Date.now() / 1000);

  it('upstream fixture is at its maximum', () => expect(JSON.stringify(up).length).toBe(LIMITS.upstreamJson));

  it('transaction, code and tokens fit the limits they are later checked against', async () => {
    // Transaction from a 16 KB authorization URL (#26): maximal client_id and redirect_uri (each stored
    // twice once the CIMD client is verified) and a state of raw `\` (doubles in JSON) filling the rest.
    const ruPlain = `https://client.example.com/${'a'.repeat(2048 - 27)}`;
    const cc = randomToken(32);
    const prefix = `${origin}/authorize${rp}?response_type=code&client_id=${encodeURIComponent(cid)}&redirect_uri=${encodeURIComponent(ruPlain)}` +
      `&code_challenge=${cc}&code_challenge_method=S256&state=`;
    const st = '\\'.repeat(LIMITS.url - prefix.length);
    const client = { id: cid, kind: 'cimd', issuer: null, redirectUris: [ruPlain], authMethod: 'none', refresh: true, name: '\u0001'.repeat(100) };
    const tx = await seal(key, 'tx', {
      iss, mode: `secret:${'0'.repeat(64)}`, cid, ru: ruPlain, cc, st, tid: randomToken(16), csrf: randomToken(32), iat: t, exp: t + 600, client, sub,
    });
    expect(tx.length).toBeLessThanOrEqual(LIMITS.tx);
    const code = await seal(key, 'code', { iss, aud, cid, am: 'none', kind: 'cimd', rf: true, ru, cc: randomToken(32), sub, gid: randomToken(16), up, iat: t, exp: t + 60 });
    expect(code.length).toBeLessThanOrEqual(LIMITS.code);
    const access = await seal(key, 'access', { iss, aud, sub, cid, gid: randomToken(16), jti: randomToken(16), scp: ['mcp:access'], iat: t, exp: t + 3600, up });
    const refresh = await seal(key, 'refresh', { iss, aud, sub, cid, am: 'client_secret_basic', gid: randomToken(16), jti: randomToken(16), gen: 999999, iat: t, exp: t + 90 * 86400, up });
    for (const tok of [access, refresh]) expect(tok.length).toBeLessThanOrEqual(LIMITS.token);
    // Token and revoke forms: the token plus a fully percent-encoded client_id and the other fields.
    expect(refresh.length + 3 * 2048 + 512).toBeLessThanOrEqual(LIMITS.controlBody);
    // Consent form: the transaction, a 5 KiB ADMIN_SECRET and the upstream fields, all percent-encoded.
    expect(tx.length + 3 * (5 * 1024 + LIMITS.upstreamJson + 2048) + 1024).toBeLessThanOrEqual(LIMITS.consentBody);
  });
});

describe('real browser form posts (#18)', () => {
  it('pages use Referrer-Policy same-origin (no-referrer makes browsers send Origin: null)', async () => {
    const id = (await registerClient()).json['client_id']!;
    const s = await startAuthorize(id);
    expect(s.res.headers.get('referrer-policy')).toBe('same-origin');
    expect(s.html).toContain('<meta name="referrer" content="same-origin">');
    expect(s.html).not.toContain('no-referrer');
  });

  it('refuses Origin: null, foreign origins and cross-site Fetch Metadata; the callback redirect sends no Referer', async () => {
    const id = (await registerClient()).json['client_id']!;
    const s = await startAuthorize(id);
    const fields = { action: 'authorize', admin_secret: ADMIN, ...UPSTREAM_FIELDS };
    for (const h of [
      { origin: 'null' },
      { origin: 'https://evil.example' },
      { origin: 'null', 'sec-fetch-site': 'same-origin' }, // sandboxed same-origin frame
      { 'sec-fetch-site': 'cross-site' },
      { 'sec-fetch-site': 'same-site' },
      { 'sec-fetch-site': 'none' },
    ]) {
      const r = await submit('/mcp', s, fields, h as Record<string, string>);
      expect(r.status, JSON.stringify(h)).toBe(403);
    }
    const ok = await submit('/mcp', s, fields);
    expect((await postedCallback(ok)).searchParams.get('code')).toBeTruthy();
    expect(ok.headers.get('referrer-policy')).toBe('no-referrer');
  });
});

describe('state (#23)', () => {
  it('an empty state is echoed back exactly instead of breaking the flow', async () => {
    const id = (await registerClient()).json['client_id']!;
    const { challenge } = await pkce();
    const q = new URLSearchParams({ response_type: 'code', client_id: id, redirect_uri: CALLBACK, code_challenge: challenge, code_challenge_method: 'S256', state: '' });
    const res = await call(`/authorize/mcp?${q}`);
    expect(res.status).toBe(200);
    const html = await res.text();
    const s = { tx: /name="tx" value="([^"]+)"/.exec(html)![1]!, cookie: res.headers.get('set-cookie')!.split(';')[0]! };
    const r = await submit('/mcp', s, { action: 'authorize', admin_secret: ADMIN, ...UPSTREAM_FIELDS });
    const loc = await postedCallback(r);
    expect(loc.searchParams.get('state')).toBe('');
    expect(loc.searchParams.get('code')).toBeTruthy();
  });

  it('accepts any state that can be echoed exactly (superseded the 1024-character VSCHAR cap, #26)', async () => {
    const id = (await registerClient()).json['client_id']!;
    const { challenge } = await pkce();
    for (const state of ['é', 'a\nb', 'x'.repeat(1025)]) {
      const q = new URLSearchParams({ response_type: 'code', client_id: id, redirect_uri: CALLBACK, code_challenge: challenge, code_challenge_method: 'S256', state });
      expect((await call(`/authorize/mcp?${q}`)).status).toBe(200);
    }
  });
});

describe('Access mode checks the identity on every POST (#23)', () => {
  const accessEnv = { ...env, AUTH_MODE: 'access' } as typeof env;
  const as = (email: string | null) => Object.assign(createExecutionContext(), {
    access: email === null ? undefined : { aud: 'test', getIdentity: async () => ({ email }) },
  }) as ExecutionContext;
  const send = (path: string, init: RequestInit, ctx: ExecutionContext) =>
    worker.fetch(new Request(ORIGIN + path, { redirect: 'manual', ...init }) as Request<unknown, IncomingRequestCfProperties>, accessEnv, ctx);

  it('cancel and an unknown action need the same identity too', async () => {
    const id = (await registerClient()).json['client_id']!;
    const { challenge } = await pkce();
    const q = new URLSearchParams({ response_type: 'code', client_id: id, redirect_uri: CALLBACK, code_challenge: challenge, code_challenge_method: 'S256' });
    const res = await send(`/authorize/mcp?${q}`, {}, as('a@example.com'));
    const html = await res.text();
    const tx = /name="tx" value="([^"]+)"/.exec(html)![1]!;
    const cookie = res.headers.get('set-cookie')!.split(';')[0]!;
    const post = (fields: Record<string, string>, who: string | null) => {
      const init = form({ tx, ...fields });
      return send('/authorize/mcp', { ...init, headers: { ...init.headers, cookie, origin: ORIGIN } }, as(who));
    };
    for (const action of [{ action: 'lang' }, { action: 'cancel' }] as Array<Record<string, string>>) {
      expect((await post(action, null)).status).toBe(403);
      expect((await post(action, 'b@example.com')).status).toBe(403);
    }
    expect((await post({ action: 'lang' }, 'a@example.com')).status).toBe(400);
    expect((await postedCallback(await post({ action: 'cancel' }, 'a@example.com'))).searchParams.get('error')).toBe('access_denied');
  });
});

// ---------------------------------------------------------------- proxy (#22)

const UP_HOST = 'upstream.example.net';
const PAYLOAD = '{"jsonrpc":"2.0","id":1,"result":{"ok":true}}';
async function mintAccess() {
  const now = Math.floor(Date.now() / 1000);
  return seal(await purposeKey(loadConfig(env)!.tokenKey, 'access'), 'access', {
    iss: ORIGIN, aud: `${ORIGIN}/mcp`, sub: 'admin', cid: 'c', gid: randomToken(16), jti: randomToken(16), scp: ['mcp:access'], iat: now, exp: now + 900,
    up: { url: `https://${UP_HOST}/mcp`, headers: [] },
  });
}
const mcp = async (init: RequestInit = {}) =>
  call('/mcp', { method: 'POST', body: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}', ...init, headers: { authorization: `Bearer ${await mintAccess()}`, 'content-type': 'application/json', ...(init.headers ?? {}) } });

/** Upstream body delivered in the given chunks; `state.cancelled` records whether the proxy let go of it. */
function chunked(chunks: Uint8Array[], endless = false) {
  const state = { cancelled: false };
  let i = 0;
  const body = new ReadableStream<Uint8Array>({
    pull(ctl) {
      if (i < chunks.length) ctl.enqueue(chunks[i++]!);
      else if (!endless) ctl.close();
      else return new Promise<void>(() => undefined); // hangs until cancelled
      return undefined;
    },
    cancel() {
      state.cancelled = true;
    },
  }, { highWaterMark: 0 });
  return { body, state };
}
const bytes = (b: Uint8Array | Buffer) => new Uint8Array(b);
const split = (b: Uint8Array, size: number) => Array.from({ length: Math.ceil(b.length / size) }, (_, i) => b.subarray(i * size, (i + 1) * size));
const respond = (body: ReadableStream<Uint8Array> | Uint8Array | string, enc: string | null, ct = 'application/json') =>
  mockFetch({ [UP_HOST]: () => new Response(body, { headers: { 'content-type': ct, ...(enc ? { 'content-encoding': enc } : {}) } }) });

describe('upstream body decoding does not depend on chunk boundaries (#22)', () => {
  const gz = bytes(gzipSync(PAYLOAD));
  it.each([
    ['gzip, one byte per chunk', 'gzip', [new Uint8Array(), ...split(gz, 1)]],
    ['gzip, empty first chunk', 'gzip', [new Uint8Array(), gz]],
    ['x-gzip', 'x-gzip', [gz]],
    ['deflate (zlib)', 'deflate', split(bytes(deflateSync(PAYLOAD)), 3)],
    ['already decoded by the runtime, header kept', 'gzip', split(new TextEncoder().encode(PAYLOAD), 1)],
    ['already decoded br, with a UTF-8 BOM', 'br', [new Uint8Array([0xef, 0xbb]), new Uint8Array([0xbf]), new TextEncoder().encode(PAYLOAD)]],
  ])('%s', async (_name, enc, chunks) => {
    respond(chunked(chunks as Uint8Array[]).body, enc as string);
    const res = await mcp();
    expect(res.status).toBe(200);
    expect((await res.text()).replace(/^﻿/, '')).toBe(PAYLOAD);
  });

  it.each([
    ['brotli bytes', 'br', [bytes(brotliCompressSync(PAYLOAD))]],
    ['printable-looking binary under br', 'br', [new TextEncoder().encode('{"a":1}'), new Uint8Array([0x00, 0xff, 0xfe, 0x01])]],
    ['unknown encoding', 'compress', [new TextEncoder().encode(PAYLOAD)]],
    ['several encodings', 'gzip, br', [new TextEncoder().encode(PAYLOAD)]],
    ['corrupt gzip', 'gzip', [new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])]],
  ])('refuses %s and releases the upstream body', async (_name, enc, chunks) => {
    const c = chunked(chunks as Uint8Array[], true);
    respond(c.body, enc as string);
    const res = await mcp();
    expect(res.status).toBe(502);
    expect(((await res.json()) as Record<string, string>)['error']).toBe('upstream_bad_response');
    expect(c.state.cancelled).toBe(true);
  });

  it('identity SSE streams are relayed without waiting for more data', async () => {
    const c = chunked([new TextEncoder().encode(': hi\n\n')], true);
    respond(c.body, null, 'text/event-stream');
    const res = await mcp();
    expect(res.status).toBe(200);
    const reader = res.body!.getReader();
    expect(new TextDecoder().decode((await reader.read()).value)).toBe(': hi\n\n');
    await reader.cancel();
    await vi.waitFor(() => expect(c.state.cancelled).toBe(true));
  });
});

describe('request body limit is a 413 whatever Content-Length says (#22)', () => {
  const big = () => {
    let sent = 0;
    return new ReadableStream<Uint8Array>({
      pull(ctl) {
        if (sent > LIMITS.mcpBody) return ctl.close();
        const chunk = new Uint8Array(1024 * 1024).fill(0x20);
        sent += chunk.length;
        ctl.enqueue(chunk);
      },
    });
  };
  it('a streamed body without Content-Length', async () => {
    const m = respond(PAYLOAD, null);
    expect((await mcp({ body: big(), duplex: 'half' } as RequestInit)).status).toBe(413);
    expect(m.seen.length).toBe(0);
  });
});
