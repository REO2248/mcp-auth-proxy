import { type Page, expect, test } from '@playwright/test';
import { ADMIN, CALLBACK, CIMD, type Proxy, api, authorizeUrl, form, pkce, registerPublicClient, startProxy, startSite } from './harness';

/**
 * End-to-end flows in real browsers against the real Worker (workerd, local HTTPS). The browser's
 * requests to the proxy are never intercepted or modified; only the third-party callback page is
 * stubbed. Token, MCP and revocation calls are server-to-server, as a real MCP client makes them.
 */

/**
 * Records the browser's navigations to the client's callback. The request itself fails (the host does
 * not exist), which is fine: it proves the continuation page started a new navigation. A callback
 * that redirects again is covered in redirect-chain.spec.ts. (Playwright route handlers do not see
 * redirect targets, so this callback is not stubbed.)
 */
function catchCallback(page: Page) {
  const hits: URL[] = [];
  page.on('request', (r) => {
    if (r.url().startsWith(CALLBACK)) hits.push(new URL(r.url()));
  });
  return hits;
}

/** Status of the next consent-form POST to the proxy. */
const nextPost = (page: Page) => page.waitForResponse((r) => r.request().method() === 'POST' && r.url().includes('/authorize/'));

async function exchange(p: Proxy, clientId: string, code: string, verifier: string) {
  const r = await api(p, '/token/mcp', form({ grant_type: 'authorization_code', code, redirect_uri: CALLBACK, code_verifier: verifier, client_id: clientId, resource: `${p.origin}/mcp` }));
  expect(r.status, r.text).toBe(200);
  return { access: String(r.json['access_token']), refresh: String(r.json['refresh_token'] ?? '') };
}

const rpc = (p: Proxy, token: string, body: unknown, headers: Record<string, string> = {}) =>
  api(p, '/mcp', {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2025-11-25', ...headers },
    body: JSON.stringify(body),
  });

test.describe('password mode (ADMIN_SECRET set)', () => {
  let p: Proxy;
  test.beforeAll(async () => {
    p = await startProxy();
  });
  test.afterAll(async () => p.close());

  test('DCR: consent → code → PKCE exchange → tools/list and tools/call → refresh → revoke @mobile', async ({ page }) => {
    const hits = catchCallback(page);
    const clientId = await registerPublicClient(p);
    const { verifier, challenge } = await pkce();
    await page.goto(authorizeUrl(p, clientId, challenge));
    await expect(page.getByText('Step 1 of 2')).toHaveCount(0); // DCR is a single page
    await page.fill('#admin_secret', ADMIN);
    await page.fill('#upstream_url', 'https://upstream.example.net/mcp');
    await page.check('#auth_bearer');
    await page.fill('#bearer_token', 'up-bearer.token/+=');
    await page.fill('#h1_name', 'X-Api-Key');
    await page.fill('#h1_value', 'k1');
    await page.click('button[value="authorize"]');
    await expect.poll(() => hits.length).toBe(1);
    expect(hits).toHaveLength(1);
    const cb = hits[0]!;
    expect(cb.searchParams.get('state')).toBe('e2e-state');
    expect(cb.searchParams.get('iss')).toBe(p.origin);
    const t = await exchange(p, clientId, cb.searchParams.get('code')!, verifier);

    const before = p.received.length;
    const list = await rpc(p, t.access, { jsonrpc: '2.0', id: 1, method: 'tools/list' }, { 'mcp-session-id': 'sess-1', 'last-event-id': '3' });
    expect(list.status).toBe(200);
    expect(list.json['result']).toEqual({ tools: [{ name: 'echo', inputSchema: { type: 'object' } }] });
    expect(list.headers.get('mcp-session-id')).toBe('sess-1');
    const call = await rpc(p, t.access, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'echo', arguments: {} } });
    expect(call.json['result']).toEqual({ content: [{ type: 'text', text: 'ok' }] });
    const up = p.received.slice(before);
    expect(up).toHaveLength(2);
    expect(up[0]!.headers['authorization']).toBe('Bearer up-bearer.token/+=');
    expect(up[0]!.headers['x-api-key']).toBe('k1');
    expect(up[0]!.headers['mcp-protocol-version']).toBe('2025-11-25');
    expect(up[0]!.headers['mcp-session-id']).toBe('sess-1');
    expect(up[0]!.headers['last-event-id']).toBe('3');
    expect(up[0]!.headers['cookie']).toBeUndefined();

    const r = await api(p, '/token/mcp', form({ grant_type: 'refresh_token', refresh_token: t.refresh, client_id: clientId }));
    expect(r.status).toBe(200);
    const refreshed = String(r.json['refresh_token']);
    expect((await rpc(p, String(r.json['access_token']), { jsonrpc: '2.0', id: 3, method: 'tools/list' })).status).toBe(200);
    expect((await api(p, '/revoke/mcp', form({ token: refreshed, client_id: clientId }))).status).toBe(200);
    expect((await api(p, '/token/mcp', form({ grant_type: 'refresh_token', refresh_token: refreshed, client_id: clientId }))).status).toBe(400);
  });

  test('CIMD: step 1/2 check, then upstream with Basic (UTF-8) and the Access service token', async ({ page }) => {
    const hits = catchCallback(page);
    const { verifier, challenge } = await pkce();
    await page.goto(authorizeUrl(p, CIMD, challenge));
    await expect(page.getByText('Step 1 of 2')).toBeVisible();
    await expect(page.locator('#upstream_url')).toHaveCount(0);
    await page.fill('#admin_secret', ADMIN);
    const post = nextPost(page);
    await page.click('button[value="verify"]');
    expect((await post).status()).toBe(200);
    await expect(page.getByText('Step 2 of 2')).toBeVisible();
    await expect(page.locator('#admin_secret')).toHaveCount(0);
    await page.fill('#upstream_url', 'https://upstream.example.net/mcp');
    await page.check('#auth_basic');
    await page.fill('#basic_user', 'José');
    await page.fill('#basic_pass', ' pass with spaces ');
    await page.check('#cf_access');
    await page.fill('#cf_client_id', 'cf-id.access');
    await page.fill('#cf_client_secret', 'cf-secret-value');
    await page.click('button[value="authorize"]');
    await expect.poll(() => hits.length).toBe(1);
    const t = await exchange(p, CIMD, hits[0]!.searchParams.get('code')!, verifier);
    const before = p.received.length;
    expect((await rpc(p, t.access, { jsonrpc: '2.0', id: 1, method: 'tools/list' })).status).toBe(200);
    const h = p.received[before]!.headers;
    // Basic credentials are sent byte for byte: UTF-8, surrounding spaces of the password kept.
    expect(h['authorization']).toBe(`Basic ${Buffer.from('José: pass with spaces ', 'utf8').toString('base64')}`);
    expect(h['cf-access-client-id']).toBe('cf-id.access');
    expect(h['cf-access-client-secret']).toBe('cf-secret-value');
  });

  test('errors keep only the auth choice, fixing them succeeds', async ({ page }) => {
    const hits = catchCallback(page);
    const clientId = await registerPublicClient(p);
    const { challenge } = await pkce();
    await page.goto(authorizeUrl(p, clientId, challenge, { state: 's'.repeat(1024) }));
    await expect(page.locator('html')).toHaveAttribute('lang', 'en');
    await expect(page.locator('button[name="lang"]')).toHaveCount(0);

    await page.fill('#admin_secret', ADMIN);
    await page.fill('#upstream_url', `https://upstream.example.net/${'p'.repeat(1500)}`);
    await page.check('#auth_bearer');
    await page.fill('#bearer_token', ' leading-space-token');
    await page.fill('#h1_name', 'X-Name-Sekrit');
    await page.fill('#h1_value', 'v');
    const post = nextPost(page);
    await page.click('button[value="authorize"]');
    expect((await post).status()).toBe(400);
    await expect(page.getByRole('alert')).toBeVisible();
    await expect(page.locator('#bearer_token')).toHaveAttribute('aria-invalid', 'true');
    await expect(page.locator('#auth_bearer')).toBeChecked();
    for (const id of ['#upstream_url', '#bearer_token', '#h1_name', '#h1_value']) await expect(page.locator(id)).toHaveValue('');
    expect(await page.content()).not.toContain('Sekrit');
    expect(await page.content()).not.toContain('leading-space-token');

    // The password was accepted on the first try and is not asked again.
    await expect(page.locator('#admin_secret')).toHaveCount(0);
    await page.fill('#upstream_url', `https://upstream.example.net/${'p'.repeat(1500)}`);
    await page.fill('#bearer_token', 'fixed-token');
    await page.click('button[value="authorize"]');
    await expect.poll(() => hits.length).toBe(1);
    expect(hits[0]!.searchParams.get('state')).toBe('s'.repeat(1024));

    expect(hits).toHaveLength(1);
  });

  test('returning to the page clears a stuck Authorizing label', async ({ page }) => {
    const clientId = await registerPublicClient(p);
    const { challenge } = await pkce();
    await page.goto(authorizeUrl(p, clientId, challenge));
    await page.fill('#admin_secret', ADMIN);
    await page.fill('#upstream_url', 'https://10.0.0.1/mcp');
    await page.check('#auth_none');
    await page.click('button[value="authorize"]');
    await expect(page.getByRole('alert')).toBeVisible();
    await page.goBack();
    const btn = page.locator('button[value="authorize"]');
    await expect(btn).toHaveText('Authorize');
    await expect(btn).not.toHaveAttribute('aria-busy', 'true');
    await page.fill('#admin_secret', ADMIN);
    await page.fill('#upstream_url', 'https://upstream.example.net/mcp');
    // WebKit restores the page from its back-forward cache and then does not surface the
    // response of the next POST to Playwright, so the request itself is the check.
    const post = page.waitForRequest((r) => r.method() === 'POST' && r.url().includes('/authorize/'));
    await btn.click();
    expect((await post).method()).toBe('POST');
  });

  test('cancel returns access_denied to the client', async ({ page }) => {
    const hits = catchCallback(page);
    const clientId = await registerPublicClient(p);
    const { challenge } = await pkce();
    await page.goto(authorizeUrl(p, clientId, challenge));
    await page.click('button[value="cancel"]');
    await expect.poll(() => hits.length).toBe(1);
    expect(hits[0]!.searchParams.get('error')).toBe('access_denied');
    expect(hits[0]!.searchParams.get('code')).toBeNull();
  });

  test('another origin or site cannot submit the consent form, not even from a sandboxed (Origin: null) frame', async ({ page }) => {
    const clientId = await registerPublicClient(p);
    const { challenge } = await pkce();
    await page.goto(authorizeUrl(p, clientId, challenge));
    const tx = await page.locator('input[name="tx"]').first().inputValue();
    const action = (await page.locator('form[data-once]').getAttribute('action'))!;
    const attack = `<form method="post" action="${action}"><input name="tx" value="${tx}"><input name="action" value="authorize"><input name="auth_type" value="none"><input name="upstream_url" value="https://upstream.example.net/mcp"><input name="admin_secret" value="x"></form><script>document.forms[0].submit()</script>`;
    const site = await startSite({ '/top': attack, '/frame': `<iframe sandbox="allow-forms allow-scripts" srcdoc='${attack.replace(/'/g, '&#39;')}'></iframe>` });
    try {
      // Different port: cross-origin but same-site. localhost: cross-site.
      for (const url of [`${site.origin}/top`, `${site.origin}/frame`, `${site.origin.replace('127.0.0.1', 'localhost')}/top`]) {
        const post = page.waitForResponse((r) => r.request().method() === 'POST' && r.url() === action);
        await page.goto(url);
        expect((await post).status(), url).toBe(403);
      }
    } finally {
      await site.close();
    }
  });

  test('works with JavaScript disabled', async ({ browser }) => {
    const context = await browser.newContext({ javaScriptEnabled: false, ignoreHTTPSErrors: true });
    const page = await context.newPage();
    const hits = catchCallback(page);
    const clientId = await registerPublicClient(p);
    const { challenge } = await pkce();
    await page.goto(authorizeUrl(p, clientId, challenge));
    await page.fill('#admin_secret', ADMIN);
    await page.fill('#upstream_url', 'https://upstream.example.net/mcp');
    await page.check('#auth_none');
    await page.click('button[value="authorize"]');
    await expect.poll(() => hits.length).toBe(1);
    expect(hits[0]!.searchParams.get('code')).toBeTruthy();
    await context.close();
  });

  test('upstream gzip body is decoded', async ({ page }) => {
    const hits = catchCallback(page);
    const clientId = await registerPublicClient(p);
    const { verifier, challenge } = await pkce();
    await page.goto(authorizeUrl(p, clientId, challenge));
    await page.fill('#admin_secret', ADMIN);
    await page.fill('#upstream_url', 'https://upstream.example.net/gzip');
    await page.check('#auth_none');
    await page.click('button[value="authorize"]');
    await expect.poll(() => hits.length).toBe(1);
    const t = await exchange(p, clientId, hits[0]!.searchParams.get('code')!, verifier);
    const r = await rpc(p, t.access, { jsonrpc: '2.0', id: 9, method: 'tools/list' });
    expect(r.status).toBe(200);
    expect(r.json['id']).toBe(9);
  });
});

test.describe('no-password mode (ADMIN_SECRET empty)', () => {
  let p: Proxy;
  test.beforeAll(async () => {
    p = await startProxy({ ADMIN_SECRET: '' });
  });
  test.afterAll(async () => p.close());

  test('CIMD without a password: wording matches, explicit approval, several custom headers', async ({ page }) => {
    const hits = catchCallback(page);
    const { verifier, challenge } = await pkce();
    await page.goto(authorizeUrl(p, CIMD, challenge));
    await expect(page.locator('#admin_secret')).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Check client and continue' })).toBeVisible();
    await expect(page.getByText('has no admin password')).toBeVisible();
    await page.click('button[value="verify"]');
    await expect(page.getByText('Step 2 of 2')).toBeVisible();
    await page.fill('#upstream_url', 'https://upstream.example.net/mcp');
    await page.check('#auth_none');
    await page.fill('#h1_name', 'X-Api-Key');
    await page.fill('#h1_value', 'k1');
    await page.locator('details summary').click();
    await page.fill('#h2_name', 'X-Tenant');
    await page.fill('#h2_value', 't 2');
    await page.click('button[value="authorize"]');
    await expect.poll(() => hits.length).toBe(1);
    const t = await exchange(p, CIMD, hits[0]!.searchParams.get('code')!, verifier);
    const before = p.received.length;
    expect((await rpc(p, t.access, { jsonrpc: '2.0', id: 1, method: 'tools/list' })).status).toBe(200);
    const h = p.received[before]!.headers;
    expect(h['x-api-key']).toBe('k1');
    expect(h['x-tenant']).toBe('t 2');
    expect(h['authorization']).toBeUndefined();
  });
});

test.describe('Cloudflare Access mode (local Access emulation, not real Access)', () => {
  let p: Proxy;
  test.beforeAll(async () => {
    p = await startProxy({ ADMIN_SECRET: '', AUTH_MODE: 'access' }, { email: 'owner@example.com', user_uuid: 'e2e-user' });
  });
  test.afterAll(async () => p.close());

  test('no password field; verify and approve both pass', async ({ page }) => {
    const hits = catchCallback(page);
    const { challenge } = await pkce();
    await page.goto(authorizeUrl(p, CIMD, challenge));
    await expect(page.locator('#admin_secret')).toHaveCount(0);
    await expect(page.getByText('has no admin password')).toHaveCount(0);
    await expect(page.locator('html')).toHaveAttribute('lang', 'en');
    const post = nextPost(page);
    await page.click('button[value="verify"]');
    expect((await post).status()).toBe(200);
    await page.fill('#upstream_url', 'https://upstream.example.net/mcp');
    await page.check('#auth_none');
    await page.click('button[value="authorize"]');
    await expect.poll(() => hits.length).toBe(1);
    expect(hits[0]!.searchParams.get('code')).toBeTruthy();
  });
});
