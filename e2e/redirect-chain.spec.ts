import { type Page, expect, test } from '@playwright/test';
import { ADMIN, type Proxy, api, form, pkce, startProxy, startRedirect, startSite } from './harness';

/**
 * Chromium applies the consent page's form-action CSP to every hop of a navigation that started as
 * that form's submit. A 303 to the registered callback is allowed, and a 302 from that host to a
 * second origin is not: the consent document stays put (Chrome 158, Gemini custom MCP).
 * Three real HTTPS origins: the proxy, the registered callback (302), and the page the callback
 * redirects to. The final document URL is the assertion. JavaScript is not required.
 */

const LANDED = '<!doctype html><html><head><title>landed</title></head><body><p id="landed">auth complete</p></body></html>';
const STATE = 'keep & <this>';

test.describe('form post then a second redirect', () => {
  test.skip(({ browserName }) => browserName !== 'chromium', 'form-action covers the whole form redirect chain in Chromium');

  let proxy: Proxy;
  let hop: Awaited<ReturnType<typeof startRedirect>>;
  let landed: Awaited<ReturnType<typeof startSite>>;
  let clientId: string;
  let redirectUri: string;

  test.beforeAll(async () => {
    landed = await startSite({ '/done': LANDED });
    hop = await startRedirect(landed.origin);
    proxy = await startProxy();
    expect(new Set([proxy.origin, hop.origin, landed.origin]).size).toBe(3);
    redirectUri = `${hop.origin}/r/connector`;
    const reg = await api(proxy, '/register/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        client_name: 'second-hop',
      }),
    });
    expect(reg.status, reg.text).toBe(201);
    clientId = String(reg.json['client_id']);
  });

  test.afterAll(async () => {
    await proxy?.close();
    await hop?.close();
    await landed?.close();
  });

  async function openConsent(page: Page, challenge: string) {
    const q = new URLSearchParams({
      response_type: 'code', client_id: clientId, redirect_uri: redirectUri, code_challenge: challenge,
      code_challenge_method: 'S256', resource: `${proxy.origin}/mcp`, state: STATE,
    });
    await page.goto(`${proxy.origin}/authorize/mcp?${q}`);
    await page.fill('#admin_secret', ADMIN);
    await page.fill('#upstream_url', 'https://upstream.example.net/mcp');
    await page.check('#auth_none');
  }

  async function finish(page: Page, action: 'authorize' | 'cancel') {
    const posted = page.waitForResponse((r) => r.request().method() === 'POST' && new URL(r.url()).pathname === '/authorize/mcp');
    await page.click(`button[value="${action}"]`);
    const res = await posted;
    expect(res.status()).toBe(200);
    expect(res.headers()['location']).toBeUndefined();
    expect(res.headers()['referrer-policy']).toBe('no-referrer');
    expect(res.headers()['cache-control']).toContain('no-store');
    await page.waitForURL((url) => url.origin === landed.origin && url.pathname === '/done', { timeout: 15_000 });
    await expect(page.locator('#landed')).toHaveText('auth complete');
    await expect(page.locator('button[value="authorize"]')).toHaveCount(0);
    return new URL(page.url());
  }

  test('approval lands on the third origin with code, state and iss', async ({ page }) => {
    const { verifier, challenge } = await pkce();
    await openConsent(page, challenge);
    const url = await finish(page, 'authorize');
    expect(url.origin).toBe(landed.origin);
    expect(url.searchParams.get('state')).toBe(STATE);
    expect(url.searchParams.get('iss')).toBe(proxy.origin);
    const code = url.searchParams.get('code');
    expect(code).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const tok = await api(proxy, '/token/mcp', form({
      grant_type: 'authorization_code', code: code!, redirect_uri: redirectUri, code_verifier: verifier,
      client_id: clientId, resource: `${proxy.origin}/mcp`,
    }));
    expect(tok.status, tok.text).toBe(200);
    expect(tok.json['token_type']).toBe('Bearer');
  });

  test('cancel lands on the third origin with access_denied and the same state', async ({ page }) => {
    const { challenge } = await pkce();
    await openConsent(page, challenge);
    const url = await finish(page, 'cancel');
    expect(url.origin).toBe(landed.origin);
    expect(url.searchParams.get('error')).toBe('access_denied');
    expect(url.searchParams.get('state')).toBe(STATE);
    expect(url.searchParams.get('code')).toBeNull();
  });

  test('approval and cancel reach the third origin with JavaScript disabled', async ({ browser }) => {
    const context = await browser.newContext({ javaScriptEnabled: false, ignoreHTTPSErrors: true });
    const page = await context.newPage();
    try {
      const { challenge } = await pkce();
      await openConsent(page, challenge);
      const approved = await finish(page, 'authorize');
      expect(approved.searchParams.get('code')).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(approved.searchParams.get('state')).toBe(STATE);

      const again = await pkce();
      await openConsent(page, again.challenge);
      const denied = await finish(page, 'cancel');
      expect(denied.searchParams.get('error')).toBe('access_denied');
      expect(denied.searchParams.get('state')).toBe(STATE);
    } finally {
      await context.close();
    }
  });
});
