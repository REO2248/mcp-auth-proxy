import { type Config, LIMITS, TTL } from './config';
import { purposeKey, unseal } from './crypto';
import { NO_STORE, json, methodNotAllowed } from './http';
import { USER_AGENT, checkUpstream } from './net';
import { issuerFor, prmUrl, rawTarget } from './resource';

/**
 * Authenticated MCP Streamable HTTP pass-through (2025-03-26 … 2026-07-28 share one code path).
 * The data plane reads no storage: everything needed is in the encrypted access token.
 */

const RESPONSE_HEADERS = new Set(['content-type', 'retry-after']);
const ALLOWED_CT = /^(application\/json|application\/[a-z0-9.+-]+\+json|text\/event-stream)$/;
const PROXY_HEADERS = {
  ...NO_STORE,
  'content-security-policy': "default-src 'none'; frame-ancestors 'none'; sandbox",
};

function proxyError(status: number, error: string, description: string, extra: Record<string, unknown> = {}): Response {
  return json({ error, error_description: description, ...extra }, status, { 'content-security-policy': PROXY_HEADERS['content-security-policy'] });
}

/** Caps a request body stream; the upstream fetch fails if the client sends more. */
function capped(max: number): TransformStream<Uint8Array, Uint8Array> {
  let seen = 0;
  return new TransformStream({
    transform(chunk, ctl) {
      seen += chunk.byteLength;
      if (seen > max) ctl.error(new Error('request body too large'));
      else ctl.enqueue(chunk);
    },
  });
}

export async function handleMcp(request: Request, cfg: Config, origin: string, rp: string): Promise<Response> {
  const method = request.method;
  if (method !== 'POST' && method !== 'GET' && method !== 'DELETE') return methodNotAllowed('POST, GET, DELETE');
  if (rawTarget(request.url).query !== null) return proxyError(400, 'invalid_request', 'query strings are not accepted on the MCP endpoint');
  // MCP Streamable HTTP: servers MUST validate Origin. Server-to-server clients send none.
  const reqOrigin = request.headers.get('origin');
  if (reqOrigin !== null && reqOrigin !== origin) return proxyError(403, 'forbidden_origin', 'cross-origin requests are not allowed');

  const resource = origin + rp;
  const metadata = prmUrl(origin, rp);
  const challenge = (error?: string, status = 401) => {
    const value = `Bearer resource_metadata="${metadata}", scope="mcp:access"${error ? `, error="${error}"` : ''}`;
    return new Response(null, { status, headers: { 'www-authenticate': value, ...PROXY_HEADERS } });
  };

  const authz = request.headers.get('authorization');
  if (authz === null) return challenge();
  const m = /^Bearer ([A-Za-z0-9._-]+)$/i.exec(authz);
  if (!m || m[1]!.length > LIMITS.token) return challenge('invalid_token');
  const claims = await unseal(await purposeKey(cfg.tokenKey, 'access'), 'access', m[1]!, LIMITS.token);
  const now = Math.floor(Date.now() / 1000);
  const exp = claims?.['exp'];
  const iat = claims?.['iat'];
  if (
    !claims || claims['iss'] !== issuerFor(origin, rp) || claims['aud'] !== resource ||
    typeof exp !== 'number' || exp <= now || typeof iat !== 'number' || iat > now + TTL.clockSkew
  ) {
    return challenge('invalid_token');
  }
  if (!Array.isArray(claims['scp']) || !claims['scp'].includes('mcp:access')) return challenge('insufficient_scope', 403);

  const upstream = checkUpstream(claims['up'], new URL(origin).hostname, cfg.upstreamAllowlist);
  if (!upstream) return proxyError(502, 'upstream_rejected', 'the stored upstream no longer passes validation; authorize again');

  // Allowlist: MCP negotiation and protocol headers only. Gateway credentials, cookies, client
  // identity and hop-by-hop headers never reach the upstream.
  const headers = new Headers();
  for (const [name, value] of request.headers) {
    if (name === 'accept' || name === 'content-type' || name === 'last-event-id' || name.startsWith('mcp-')) headers.set(name, value);
  }
  for (const h of upstream.headers) headers.set(h.name, h.value);
  if (!headers.has('user-agent')) headers.set('user-agent', USER_AGENT);

  let body: ReadableStream<Uint8Array> | null = null;
  if (method === 'POST') {
    if (Number(request.headers.get('content-length') ?? '0') > LIMITS.mcpBody) return proxyError(413, 'request_too_large', 'request body is too large');
    body = request.body ? request.body.pipeThrough(capped(LIMITS.mcpBody)) : null;
  }

  // One controller: 30 s to response headers, then the token's expiry bounds the stream.
  const ac = new AbortController();
  let timedOut = false;
  const headerTimer = setTimeout(() => {
    timedOut = true;
    ac.abort();
  }, 30_000);
  let res: Response;
  try {
    res = await fetch(upstream.url, { method, headers, body, redirect: 'manual', signal: ac.signal });
  } catch {
    return timedOut
      ? proxyError(504, 'upstream_timeout', 'the upstream did not respond in time')
      : proxyError(502, 'upstream_unreachable', 'the upstream request failed');
  } finally {
    clearTimeout(headerTimer);
  }
  setTimeout(() => ac.abort(), Math.max(0, exp * 1000 - Date.now()));

  const status = res.status;
  const drop = async (r: Response) => {
    await r.body?.cancel().catch(() => undefined);
    return r;
  };
  if (status >= 300 && status < 400 && status !== 304) {
    await drop(res);
    return proxyError(502, 'upstream_redirect', 'the upstream answered with a redirect, which is not followed', { upstream_status: status });
  }
  if (status === 401 || status === 403) {
    // Never relay the upstream's challenge: clients would mistake it for this gateway's.
    await drop(res);
    return proxyError(502, 'upstream_auth_error', 'the upstream rejected the stored credentials; authorize again with valid upstream headers', { upstream_status: status });
  }

  const out = new Headers(PROXY_HEADERS);
  for (const [name, value] of res.headers) {
    if (RESPONSE_HEADERS.has(name) || name.startsWith('mcp-')) out.set(name, value);
  }
  const ct = (res.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
  const bodyless = status === 202 || status === 204 || status === 304 || method === 'DELETE';
  if (!bodyless && !ALLOWED_CT.test(ct)) {
    await drop(res);
    return proxyError(502, 'upstream_bad_response', 'the upstream answered with a non-MCP content type', { upstream_status: status });
  }
  if (bodyless && ct && !ALLOWED_CT.test(ct)) {
    out.delete('content-type');
    await drop(res);
    return new Response(null, { status, headers: out });
  }
  return new Response(status === 204 || status === 304 ? null : res.body, { status, headers: out });
}
