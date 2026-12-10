/**
 * Real-browser test harness: the built Worker (dist/index.js) runs in workerd through Miniflare with a
 * self-signed HTTPS listener, so cookies, CSP, Referrer-Policy, Origin and Fetch Metadata are the
 * browser's own. Only the Worker's outbound fetches are served locally (fake upstream MCP server and
 * fake Client ID Metadata Document); the browser's requests to the proxy are never intercepted.
 */
import { readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { Miniflare } from 'miniflare';

export const CALLBACK = 'https://client.example.com/oauth/callback';
export const CIMD = 'https://client.example.com/oauth/client.json';
export const UPSTREAM = 'https://upstream.example.net/mcp';
// Fictitious test-only values.
export const TOKEN_KEY = 'ZTJlLW9ubHkta2V5LW5vdC1mb3ItcHJvZHVjdGlvbiE';
export const ADMIN = 'e2e パスワード 🔑 ';

const config = JSON.parse(readFileSync('wrangler.jsonc', 'utf8').replace(/^\s*\/\/.*$/gm, '')) as {
  compatibility_date: string;
  compatibility_flags: string[];
};

export interface Received {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string;
}

export async function startProxy(bindings: Record<string, string> = { ADMIN_SECRET: ADMIN }, accessIdentity?: Record<string, unknown>) {
  const received: Received[] = [];
  const outbound = async (request: Request) => {
      const url = new URL(request.url);
      if (request.url === CIMD) {
        return Response.json({ client_id: CIMD, client_name: 'E2E CIMD client', redirect_uris: [CALLBACK], token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'] });
      }
      if (url.hostname === 'upstream.example.net') {
        const body = await request.text();
        received.push({ url: request.url, method: request.method, headers: Object.fromEntries(request.headers), body });
        // Like a Streamable HTTP server without a GET stream or sessions to delete.
        if (request.method !== 'POST') return new Response('Method Not Allowed', { status: 405, headers: { 'content-type': 'text/plain' } });
        const msg = body ? (JSON.parse(body) as { id?: number; method?: string; params?: { protocolVersion?: string } }) : {};
        if (msg.id === undefined) return new Response(null, { status: 202 }); // notification
        const result = msg.method === 'initialize'
          ? { protocolVersion: msg.params?.protocolVersion ?? '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 'fake-upstream', version: '1.0.0' } }
          : msg.method === 'tools/list' ? { tools: [{ name: 'echo', inputSchema: { type: 'object' } }] } : { content: [{ type: 'text', text: 'ok' }] };
        const payload = JSON.stringify({ jsonrpc: '2.0', id: msg.id ?? null, result });
        if (url.pathname === '/gzip') return new Response(gzipSync(payload), { headers: { 'content-type': 'application/json', 'content-encoding': 'gzip' } });
        return new Response(payload, { headers: { 'content-type': 'application/json', 'mcp-session-id': 'sess-1' } });
      }
      return new Response('no network in tests', { status: 599 });
  };
  const env: Record<string, unknown> = { OAUTH_STATE: { type: 'durable-object', worker: 'mcp-auth-proxy', exportName: 'OAuthState' } };
  for (const [k, v] of Object.entries({ TOKEN_KEY, ...bindings })) env[k] = { type: 'text', value: v };
  const mf = new Miniflare({
    https: true,
    host: '127.0.0.1',
    port: 0,
    workers: [{
      config: {
        name: 'mcp-auth-proxy',
        compatibilityDate: config.compatibility_date,
        compatibilityFlags: config.compatibility_flags,
        manifest: { mainModule: 'index.js', modules: { 'index.js': { type: 'esm', contents: readFileSync('dist/index.js', 'utf8') } } },
        env,
        exports: { OAuthState: { type: 'durable-object', storage: 'sqlite' } },
        ...(accessIdentity ? { access: { dev: { aud: 'e2e-aud', identity: accessIdentity } } } : {}),
      },
      dev: { outboundService: { type: 'fetcher', handler: outbound } },
    }],
  } as never);
  const origin = (await mf.ready).origin;
  return { mf, origin, received, close: () => mf.dispose() };
}

export type Proxy = Awaited<ReturnType<typeof startProxy>>;

/** Server-side calls (client registration, token endpoint, MCP) go through the same workerd. */
export async function api(p: Proxy, path: string, init: RequestInit = {}) {
  const res = await p.mf.dispatchFetch(p.origin + path, init as never);
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    // not JSON
  }
  return { status: res.status, headers: res.headers, text, json };
}

export async function registerPublicClient(p: Proxy): Promise<string> {
  const r = await api(p, '/register/mcp', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: [CALLBACK], token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'], client_name: 'E2E DCR client' }),
  });
  return String(r.json['client_id']);
}

export function b64u(buf: ArrayBuffer | Uint8Array): string {
  return Buffer.from(buf instanceof Uint8Array ? buf : new Uint8Array(buf)).toString('base64url');
}

export async function pkce() {
  const verifier = b64u(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = b64u(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
  return { verifier, challenge };
}

export function authorizeUrl(p: Proxy, clientId: string, challenge: string, extra: Record<string, string> = {}) {
  const q = new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: CALLBACK, code_challenge: challenge, code_challenge_method: 'S256', state: 'e2e-state', resource: `${p.origin}/mcp`, ...extra });
  return `${p.origin}/authorize/mcp?${q}`;
}

export const form = (o: Record<string, string>) => ({ method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(o).toString() });

/**
 * A local HTTPS origin that answers every request with 302 to `toOrigin` + `/done`, keeping the query.
 * Stands in for a callback host that redirects the browser to a third origin.
 */
export async function startRedirect(toOrigin: string) {
  const script = `export default { fetch(request) { const u = new URL(request.url); const dest = new URL('/done' + u.search, ${JSON.stringify(toOrigin)}); return new Response(null, { status: 302, headers: { location: dest.href, 'cache-control': 'no-store' } }); } };`;
  const mf = new Miniflare({
    https: true,
    host: '127.0.0.1',
    port: 0,
    workers: [{
      config: {
        name: 'redirect-hop',
        compatibilityDate: config.compatibility_date,
        manifest: { mainModule: 'index.js', modules: { 'index.js': { type: 'esm', contents: script } } },
      },
    }],
  } as never);
  const origin = (await mf.ready).origin;
  return { origin, close: () => mf.dispose() };
}

/** A second local HTTPS origin serving fixed pages (stands in for another web site). */
export async function startSite(pages: Record<string, string>) {
  const mf = new Miniflare({
    https: true,
    host: '127.0.0.1',
    port: 0,
    workers: [{
      config: {
        name: 'other-site',
        compatibilityDate: config.compatibility_date,
        manifest: {
          mainModule: 'index.js',
          modules: { 'index.js': { type: 'esm', contents: 'export default { fetch(r, env) { const p = JSON.parse(env.PAGES)[new URL(r.url).pathname]; return p ? new Response(p, { headers: { "content-type": "text/html" } }) : new Response("", { status: 404 }); } };' } },
        },
        env: { PAGES: { type: 'text', value: JSON.stringify(pages) } },
      },
    }],
  } as never);
  const origin = (await mf.ready).origin;
  return { origin, close: () => mf.dispose() };
}
