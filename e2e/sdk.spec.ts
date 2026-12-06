import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { UnauthorizedError, auth, type OAuthClientProvider } from '@modelcontextprotocol/sdk/client/auth.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { OAuthClientInformationMixed, OAuthClientMetadata, OAuthTokens } from '@modelcontextprotocol/sdk/shared/auth.js';
import { type Page, expect, test } from '@playwright/test';
import { ADMIN, CALLBACK, type Proxy, startProxy } from './harness';

/**
 * #26: the official MCP TypeScript SDK client (dev dependency only) runs its own discovery
 * (WWW-Authenticate → protected resource metadata → authorization server metadata), dynamic client
 * registration, PKCE, token exchange, Streamable HTTP and refresh against the real Worker. Only the
 * consent page is driven in the browser, as a person would. Its network calls go through workerd
 * directly (the local certificate is self-signed); nothing is rewritten.
 */

class MemoryProvider implements OAuthClientProvider {
  info: OAuthClientInformationMixed | undefined;
  saved: OAuthTokens | undefined;
  verifier = '';
  authUrl: URL | null = null;
  constructor(private authMethod: string, private stateValue: string) {}
  get redirectUrl() {
    return CALLBACK;
  }
  get clientMetadata(): OAuthClientMetadata {
    return { redirect_uris: [CALLBACK], client_name: 'MCP SDK e2e', grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: this.authMethod };
  }
  state() {
    return this.stateValue;
  }
  clientInformation() {
    return this.info;
  }
  saveClientInformation(i: OAuthClientInformationMixed) {
    this.info = i;
  }
  tokens() {
    return this.saved;
  }
  saveTokens(t: OAuthTokens) {
    this.saved = t;
  }
  redirectToAuthorization(u: URL) {
    this.authUrl = u;
  }
  saveCodeVerifier(v: string) {
    this.verifier = v;
  }
  codeVerifier() {
    return this.verifier;
  }
}

async function consent(page: Page, url: URL) {
  const hits: URL[] = [];
  page.on('request', (r) => {
    if (r.url().startsWith(CALLBACK)) hits.push(new URL(r.url()));
  });
  await page.goto(url.href);
  await page.fill('#admin_secret', ADMIN);
  await page.fill('#upstream_url', 'https://upstream.example.net/mcp');
  await page.check('#auth_none');
  await page.click('button[value="authorize"]');
  await expect.poll(() => hits.length).toBe(1);
  return hits[0]!;
}

test.describe('official MCP SDK client', () => {
  let p: Proxy;
  test.beforeAll(async () => {
    p = await startProxy();
  });
  test.afterAll(async () => p.close());

  for (const [rp, method] of [['/mcp', 'none'], ['/mcp/devin', 'client_secret_basic']] as const) {
    test(`${rp} with ${method}: discovery, DCR, consent, token, initialize, tools, refresh`, async ({ page }) => {
      const fetchFn = ((url: string | URL, init?: RequestInit) => p.mf.dispatchFetch(String(url), init as never)) as unknown as typeof fetch;
      const state = `sdk ${'x+/=%&'.repeat(300)}`;
      const provider = new MemoryProvider(method, state);
      const serverUrl = new URL(p.origin + rp);
      const transport = () => new StreamableHTTPClientTransport(serverUrl, { authProvider: provider, fetch: fetchFn });

      const first = transport();
      await expect(new Client({ name: 'e2e', version: '1.0.0' }).connect(first)).rejects.toBeInstanceOf(UnauthorizedError);
      expect(provider.info?.client_id).toBeTruthy();
      const authUrl = provider.authUrl!;
      expect(authUrl.origin + authUrl.pathname).toBe(`${p.origin}/authorize${rp}`);
      expect(authUrl.searchParams.get('resource')).toBe(p.origin + rp);

      const cb = await consent(page, authUrl);
      expect(cb.searchParams.get('state')).toBe(state);
      expect(cb.searchParams.get('iss')).toBe(rp === '/mcp' ? p.origin : `${p.origin}/oauth${rp}`);
      await first.finishAuth(cb.searchParams.get('code')!);
      const firstRefresh = provider.saved?.refresh_token;
      expect(firstRefresh).toBeTruthy();

      const client = new Client({ name: 'e2e', version: '1.0.0' });
      await client.connect(transport());
      expect((await client.listTools()).tools.map((t) => t.name)).toEqual(['echo']);
      expect(await client.callTool({ name: 'echo', arguments: {} })).toMatchObject({ content: [{ type: 'text', text: 'ok' }] });
      await client.close();

      // Refresh through the SDK: public clients get a rotated token, confidential ones the same one.
      expect(await auth(provider, { serverUrl, fetchFn })).toBe('AUTHORIZED');
      if (method === 'none') expect(provider.saved?.refresh_token).not.toBe(firstRefresh);
      else expect(provider.saved?.refresh_token).toBe(firstRefresh);
      const again = new Client({ name: 'e2e', version: '1.0.0' });
      await again.connect(transport());
      expect((await again.listTools()).tools).toHaveLength(1);
      await again.close();
    });
  }
});
