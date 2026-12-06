import { expect, test } from '@playwright/test';
import { ADMIN, CALLBACK, type Proxy, authorizeUrl, pkce, registerPublicClient, startProxy } from './harness';

// Reproduction of issue #18: a plain browser form submission on the consent page was refused
// ("Submissions from another site are refused") because Referrer-Policy no-referrer made every
// browser send `Origin: null`.
let p: Proxy;
test.beforeAll(async () => {
  p = await startProxy();
});
test.afterAll(async () => p.close());

test('consent form submitted by a real browser reaches the callback', async ({ page }) => {
  const clientId = await registerPublicClient(p);
  const { challenge } = await pkce();
  // Record only Origin and Fetch Metadata of the form POST (no URLs, cookies, bodies or secrets).
  const seen: Array<Record<string, string | null>> = [];
  page.on('request', (r) => {
    if (r.method() === 'POST') {
      const h = r.headers();
      seen.push({ origin: h['origin'] ?? null, 'sec-fetch-site': h['sec-fetch-site'] ?? null });
    }
  });
  const callback = page.waitForRequest((r) => r.url().startsWith(CALLBACK));
  await page.goto(authorizeUrl(p, clientId, challenge));
  await page.fill('#admin_secret', ADMIN);
  await page.fill('#upstream_url', 'https://upstream.example.net/mcp');
  await page.check('#auth_none');
  await page.click('button[value="authorize"]');
  const code = new URL((await callback).url()).searchParams.get('code');
  console.log('form POST headers:', JSON.stringify(seen));
  expect(seen[0]?.origin).toBe(p.origin);
  expect(code).toBeTruthy();
});
