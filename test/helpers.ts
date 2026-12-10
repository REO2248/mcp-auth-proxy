import { env as rawEnv, exports } from 'cloudflare:workers';
import { vi } from 'vitest';
import type { Env } from '../src/config';
import { b64u, sha256 } from '../src/crypto';

export const env = rawEnv as unknown as Env;
export const ORIGIN = 'https://gw.example.workers.dev';
export const ADMIN = 'test-admin-secret-0123456789abcdefghijklmnopqrstuv';
export const CALLBACK = 'https://client.example.com/oauth/callback';
export const UPSTREAM = 'https://upstream.example.net/mcp';

const worker = (exports as unknown as { default: Fetcher }).default;

export function call(path: string, init: RequestInit = {}): Promise<Response> {
  return worker.fetch(new Request(path.startsWith('http') ? path : ORIGIN + path, { redirect: 'manual', ...init }));
}

export const form = (o: Record<string, string>) => ({
  method: 'POST',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams(o).toString(),
});

export async function pkce() {
  const verifier = b64u(crypto.getRandomValues(new Uint8Array(32)));
  return { verifier, challenge: b64u(await sha256(verifier)) };
}

type Handler = (req: Request) => Response | Promise<Response>;
/** Global fetch mock (the worker runs in the test isolate). Unknown hosts fail loudly. */
export function mockFetch(routes: Record<string, Handler>) {
  const seen: Array<{ url: string; method: string; redirect: string; cache: string | undefined; headers: Headers; body: string; signal: AbortSignal }> = [];
  const spy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const req = new Request(input as RequestInfo, init);
    // Read the body here, inside the worker's I/O context.
    const body = req.body ? await req.clone().text() : '';
    seen.push({ url: req.url, method: req.method, redirect: req.redirect, cache: (init as RequestInit | undefined)?.cache ?? req.cache, headers: new Headers(req.headers), body, signal: req.signal });
    const h = routes[new URL(req.url).host];
    if (!h) throw new TypeError(`unmocked fetch to ${req.url}`);
    return h(req);
  });
  return { seen, spy };
}

export async function registerClient(rp = '/mcp', body: Record<string, unknown> = {}) {
  const res = await call(`/register${rp}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: [CALLBACK], token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'], client_name: 'Test', ...body }),
  });
  return { res, json: (await res.json()) as Record<string, string> };
}

export interface Started {
  res: Response;
  html: string;
  tx: string;
  cookie: string;
  challenge: string;
  verifier: string;
}

export async function startAuthorize(clientId: string, rp = '/mcp', extra: Record<string, string> = {}): Promise<Started> {
  const { verifier, challenge } = await pkce();
  const q = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: CALLBACK, code_challenge: challenge,
    code_challenge_method: 'S256', state: 'st-123', resource: ORIGIN + rp, scope: 'mcp:access', ...extra,
  });
  for (const [k, v] of Object.entries(extra)) if (v === '') q.delete(k); // '' = omit the parameter
  const res = await call(`/authorize${rp}?${q}`);
  const html = await res.clone().text();
  const tx = /name="tx" value="([^"]+)"/.exec(html)?.[1] ?? '';
  const cookie = (res.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
  return { res, html, tx, cookie, challenge, verifier };
}

export function submit(rp: string, s: { tx: string; cookie: string }, fields: Record<string, string>, headers: Record<string, string> = {}) {
  const init = form({ tx: s.tx, ...fields });
  return call(`/authorize${rp}`, { ...init, headers: { ...init.headers, cookie: s.cookie, origin: ORIGIN, 'sec-fetch-site': 'same-origin', ...headers } });
}

export const UPSTREAM_FIELDS = { upstream_url: UPSTREAM, auth_type: 'bearer', bearer_token: 'upstream-secret-token', h1_name: 'X-Api-Key', h1_value: 'upstream-api-key' };

const decodeEntities = (s: string) => s.replace(/&#(\d+);/g, (_, n: string) => String.fromCharCode(Number(n)));

/** URL in a POST /authorize continuation page. The link and the meta refresh must be the same value. */
export function continuationTarget(html: string): string {
  const link = /<a href="([^"]*)" rel="noreferrer">/.exec(html)?.[1];
  const meta = /<meta http-equiv="refresh" content="0;url=([^"]*)">/.exec(html)?.[1];
  if (!link || !meta || link !== meta) throw new Error('continuation page is missing a single callback url');
  return decodeEntities(link);
}

/** POST /authorize approval and denial: 200 continuation page, not a 303. */
export async function postedCallback(res: Response): Promise<URL> {
  if (res.status !== 200 || res.headers.get('location')) throw new Error(`expected a 200 continuation, got ${res.status}`);
  return new URL(continuationTarget(await res.clone().text()));
}

/** Runs consent for a DCR client and returns the authorization code. */
export async function authorizeDcr(clientId: string, rp = '/mcp', fields: Record<string, string> = UPSTREAM_FIELDS) {
  const s = await startAuthorize(clientId, rp);
  const res = await submit(rp, s, { action: 'authorize', admin_secret: ADMIN, ...fields });
  const loc = await postedCallback(res);
  return { s, res, loc, code: loc.searchParams.get('code') ?? '' };
}

export async function exchange(rp: string, clientId: string, code: string, verifier: string, extra: Record<string, string> = {}, headers: Record<string, string> = {}) {
  const init = form({ grant_type: 'authorization_code', code, redirect_uri: CALLBACK, code_verifier: verifier, client_id: clientId, resource: ORIGIN + rp, ...extra });
  const res = await call(`/token${rp}`, { ...init, headers: { ...init.headers, ...headers } });
  return { res, json: (await res.json()) as Record<string, string | number> };
}

export async function refresh(rp: string, clientId: string, refreshToken: string, extra: Record<string, string> = {}) {
  const res = await call(`/token${rp}`, form({ grant_type: 'refresh_token', refresh_token: refreshToken, client_id: clientId, ...extra }));
  return { res, json: (await res.json()) as Record<string, string | number> };
}

/** Full happy path for a public DCR client. */
export async function connect(rp = '/mcp', fields: Record<string, string> = UPSTREAM_FIELDS) {
  const reg = await registerClient(rp);
  const clientId = reg.json['client_id']!;
  const a = await authorizeDcr(clientId, rp, fields);
  const t = await exchange(rp, clientId, a.code, a.s.verifier);
  return { clientId, access: String(t.json['access_token']), refresh: String(t.json['refresh_token']), tokenRes: t };
}
