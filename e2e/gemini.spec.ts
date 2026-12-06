import { type Page, expect, test } from '@playwright/test';
import { ADMIN, type Proxy, api, form, pkce, startProxy } from './harness';

/**
 * #26: the Gemini-shaped flow in real browsers. DCR on a labeled resource (/mcp/devin), a Google-style
 * redirect URI, the RFC 7591 default client authentication (client_secret_basic), and states far beyond
 * the old 1024-character cap. The real Gemini state is unknown; these are synthetic, seeded values.
 */

const CB = 'https://oauth-redirect.googleusercontent.com/r/e2e-connector';
const RP = '/mcp/devin';

function rng(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const CHARS = ['A', 'z', '9', '-', '_', '.', '~', '+', '/', '=', '%', '&', ' ', '"', "'", '<', 'é', '日', '😀'];
const stateOf = (len: number, seed: number) => {
  const r = rng(seed);
  let s = '';
  while (s.length < len) s += CHARS[Math.floor(r() * CHARS.length)]!;
  return s;
};

function catchCallback(page: Page) {
  const hits: URL[] = [];
  page.on('request', (r) => {
    if (r.url().startsWith(CB)) hits.push(new URL(r.url()));
  });
  return hits;
}

async function register(p: Proxy) {
  const r = await api(p, `/register${RP}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: [CB], client_name: 'Gemini-shaped', grant_types: ['authorization_code', 'refresh_token'] }),
  });
  expect(r.json['token_endpoint_auth_method']).toBe('client_secret_basic');
  const id = String(r.json['client_id']);
  return { id, basic: `Basic ${Buffer.from(`${id}:${String(r.json['client_secret'])}`).toString('base64')}` };
}

const authorizeUrl = (p: Proxy, id: string, challenge: string, extra: Record<string, string>) =>
  `${p.origin}/authorize${RP}?${new URLSearchParams({ response_type: 'code', client_id: id, redirect_uri: CB, code_challenge: challenge, code_challenge_method: 'S256', resource: p.origin + RP, scope: 'mcp:access', ...extra })}`;

async function approve(page: Page) {
  await page.fill('#admin_secret', ADMIN);
  await page.fill('#upstream_url', 'https://upstream.example.net/mcp');
  await page.check('#auth_none');
  await page.click('button[value="authorize"]');
}

test.describe('Gemini-shaped DCR on a labeled resource', () => {
  let p: Proxy;
  test.beforeAll(async () => {
    p = await startProxy();
  });
  test.afterAll(async () => p.close());

  test('discovery at the issuer-appended path returns the same issuer', async () => {
    const r = await api(p, `/oauth${RP}/.well-known/oauth-authorization-server`);
    expect(r.status).toBe(200);
    expect(r.json['issuer']).toBe(`${p.origin}/oauth${RP}`);
    expect(r.json['registration_endpoint']).toBe(`${p.origin}/register${RP}`);
  });

  for (const len of [1025, 2048, 4096, 8192]) {
    test(`state of ${len} characters: consent → callback echo → token → tools/list → refresh${len === 4096 ? ' @mobile' : ''}`, async ({ page }) => {
      const hits = catchCallback(page);
      const c = await register(p);
      const { verifier, challenge } = await pkce();
      const state = stateOf(len, len);
      await page.goto(authorizeUrl(p, c.id, challenge, { state }));
      await approve(page);
      await expect.poll(() => hits.length).toBe(1);
      const cb = hits[0]!;
      expect(cb.searchParams.get('state')).toBe(state);
      expect(cb.searchParams.get('iss')).toBe(`${p.origin}/oauth${RP}`);

      const auth = { headers: { authorization: c.basic } };
      const tok = form({ grant_type: 'authorization_code', code: cb.searchParams.get('code')!, redirect_uri: CB, code_verifier: verifier, resource: p.origin + RP });
      const t = await api(p, `/token${RP}`, { ...tok, headers: { ...tok.headers, ...auth.headers } });
      expect(t.status, t.text).toBe(200);
      const list = await api(p, RP, {
        method: 'POST',
        headers: { authorization: `Bearer ${String(t.json['access_token'])}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2025-11-25' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      expect(list.status).toBe(200);
      // Confidential client: the same refresh token comes back every time (Google asks for no rotation).
      for (let i = 0; i < 2; i++) {
        const rf = form({ grant_type: 'refresh_token', refresh_token: String(t.json['refresh_token']) });
        const r = await api(p, `/token${RP}`, { ...rf, headers: { ...rf.headers, ...auth.headers } });
        expect(r.status).toBe(200);
        expect(r.json['refresh_token']).toBe(t.json['refresh_token']);
      }
    });
  }

  test('a state filling a 16 KiB URL (Cloudflare Workers limit) is echoed on cancel', async ({ page }) => {
    const hits = catchCallback(page);
    const c = await register(p);
    const { challenge } = await pkce();
    // Unreserved ASCII so the URL is exactly 16 KiB (16384 bytes) as the browser sends it.
    const base = authorizeUrl(p, c.id, challenge, {});
    const state = 'Ab0-_.~'.repeat(3000).slice(0, 16 * 1024 - base.length - '&state='.length);
    expect(`${base}&state=${state}`.length).toBe(16 * 1024);
    await page.goto(`${base}&state=${state}`);
    await page.click('button[value="cancel"]');
    await expect.poll(() => hits.length).toBe(1);
    expect(hits[0]!.searchParams.get('error')).toBe('access_denied');
    expect(hits[0]!.searchParams.get('state')).toBe(state);
  });

  test('a protocol error after the redirect URI is verified returns the original state', async ({ page }) => {
    const hits = catchCallback(page);
    const c = await register(p);
    const state = stateOf(3000, 7);
    await page.goto(authorizeUrl(p, c.id, 'x', { state }));
    await expect.poll(() => hits.length).toBe(1);
    expect(hits[0]!.searchParams.get('error')).toBe('invalid_request');
    expect(hits[0]!.searchParams.get('state')).toBe(state);
  });

  test('a state that cannot be echoed exactly stays on a local page with only its length', async ({ page }) => {
    const hits = catchCallback(page);
    const c = await register(p);
    const { challenge } = await pkce();
    const res = await page.goto(`${authorizeUrl(p, c.id, challenge, {})}&state=%FF%FEsecret-looking`);
    expect(res!.status()).toBe(400);
    await expect(page.getByText('not valid UTF-8')).toBeVisible();
    expect(await page.content()).not.toContain('secret-looking');
    expect(hits).toHaveLength(0);
  });
});
