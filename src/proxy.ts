import { accessClaims } from './claims';
import { type Config, LIMITS } from './config';
import { purposeKey, unseal } from './crypto';
import { NO_STORE, json, methodNotAllowed } from './http';
import { USER_AGENT, checkUpstream, readBytes } from './net';
import { issuerFor, prmUrl, rawTarget } from './resource';

/**
 * Authenticated MCP Streamable HTTP pass-through (2025-03-26 … 2026-07-28 share one code path).
 * The data plane reads no storage: everything needed is in the encrypted access token.
 */

const RESPONSE_HEADERS = new Set(['content-type', 'retry-after']);
const ALLOWED_CT = /^(application\/json|application\/[a-z0-9.+-]+\+json|text\/event-stream)$/;
const HEADER_TIMEOUT_MS = 30_000;
const PROXY_HEADERS = {
  ...NO_STORE,
  'content-security-policy': "default-src 'none'; frame-ancestors 'none'; sandbox",
};

function proxyError(status: number, error: string, description: string, extra: Record<string, unknown> = {}): Response {
  return json({ error, error_description: description, ...extra }, status, { 'content-security-policy': PROXY_HEADERS['content-security-policy'] });
}

/**
 * Pull-through wrapper for the upstream body: no buffering (highWaterMark 0), and every way the
 * stream can end (completion, upstream error, client cancellation) runs `end` exactly once.
 */
function lifecycle(src: ReadableStream<Uint8Array>, end: (cancelled: boolean) => void): ReadableStream<Uint8Array> {
  const reader = src.getReader();
  let ended = false;
  const finish = (cancelled: boolean) => {
    if (!ended) {
      ended = true;
      end(cancelled);
    }
  };
  return new ReadableStream<Uint8Array>(
    {
      async pull(ctl) {
        try {
          const r = await reader.read();
          if (r.done) {
            finish(false);
            ctl.close();
          } else ctl.enqueue(r.value);
        } catch (e) {
          finish(false);
          ctl.error(e);
        }
      },
      async cancel(reason) {
        finish(true);
        await reader.cancel(reason).catch(() => undefined);
      },
    },
    { highWaterMark: 0 },
  );
}

/** Throws unless the bytes fed so far are UTF-8 text without C0 controls other than TAB, LF and CR. */
function textChecker(): (chunk: Uint8Array | null) => void {
  const td = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
  return (chunk) => {
    const s = chunk ? td.decode(chunk, { stream: true }) : td.decode();
    if (/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(s)) throw new TypeError('upstream body is not text');
  };
}

/** Reads until at least `n` bytes or the end, whatever the chunk sizes (empty chunks included). */
async function prefetch(reader: ReadableStreamDefaultReader<Uint8Array>, n: number, check?: (c: Uint8Array | null) => void) {
  const chunks: Uint8Array[] = [];
  let size = 0;
  let done = false;
  while (size < n) {
    const r = await reader.read();
    if (r.done) {
      done = true;
      check?.(null);
      break;
    }
    check?.(r.value);
    if (r.value.byteLength) {
      chunks.push(r.value);
      size += r.value.byteLength;
    }
  }
  const head = new Uint8Array(size);
  let off = 0;
  for (const c of chunks) {
    head.set(c, off);
    off += c.byteLength;
  }
  return { chunks, done, head };
}

/** The prefetched chunks followed by the rest of `reader`; `check` sees every byte; errors cancel the reader. */
function replay(p: { chunks: Uint8Array[]; done: boolean }, reader: ReadableStreamDefaultReader<Uint8Array>, check?: (c: Uint8Array | null) => void) {
  return new ReadableStream<Uint8Array>(
    {
      start(ctl) {
        for (const c of p.chunks) ctl.enqueue(c);
        if (p.done) ctl.close();
      },
      async pull(ctl) {
        try {
          const r = await reader.read();
          if (r.done) {
            check?.(null);
            ctl.close();
          } else {
            check?.(r.value);
            ctl.enqueue(r.value);
          }
        } catch (e) {
          await reader.cancel(e).catch(() => undefined);
          throw e;
        }
      },
      cancel: (reason) => reader.cancel(reason),
    },
    { highWaterMark: 0 },
  );
}

/**
 * Returns a plain (identity) body, or null after cancelling the upstream body. Identity bodies pass
 * untouched (SSE is not delayed). For a declared encoding, whether the runtime already decoded it is
 * not guaranteed (production Workers decode gzip and br; local workerd may not), so: gzip / deflate
 * magic bytes are decompressed here, and every non-identity body must then be UTF-8 text from the first
 * byte to the last. A body that is still compressed (br, zstd, …) fails that check instead of being
 * relayed as text. Decisions never depend on chunk boundaries.
 */
async function decoded(res: Response): Promise<ReadableStream<Uint8Array> | null> {
  const enc = (res.headers.get('content-encoding') ?? '').trim().toLowerCase();
  if (!res.body || enc === '' || enc === 'identity') return res.body;
  const raw = res.body.getReader();
  try {
    if (!/^(gzip|x-gzip|deflate|br|zstd)$/.test(enc)) throw new TypeError('unsupported content encoding');
    const p = await prefetch(raw, 2);
    const h = p.head;
    let src = replay(p, raw);
    if ((enc === 'gzip' || enc === 'x-gzip') && h[0] === 0x1f && h[1] === 0x8b) src = src.pipeThrough(new DecompressionStream('gzip'));
    else if (enc === 'deflate' && h.length >= 2 && (h[0]! & 0x0f) === 8 && ((h[0]! << 8) | h[1]!) % 31 === 0) src = src.pipeThrough(new DecompressionStream('deflate'));
    const reader = src.getReader();
    const check = textChecker();
    // A few bytes are checked before the status is relayed, so a still-compressed body is a clean 502.
    const q = await prefetch(reader, 16, check);
    return replay(q, reader, check);
  } catch {
    await raw.cancel().catch(() => undefined);
    return null;
  }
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
  const claims = accessClaims(await unseal(await purposeKey(cfg.tokenKey, 'access'), 'access', m[1]!, LIMITS.token), {
    iss: issuerFor(origin, rp), aud: resource, now: Math.floor(Date.now() / 1000),
  });
  if (!claims) return challenge('invalid_token');
  if (!claims.scp.includes('mcp:access')) return challenge('insufficient_scope', 403);

  const upstream = checkUpstream(claims.up, new URL(origin).hostname, cfg.upstreamAllowlist);
  if (!upstream) return proxyError(502, 'upstream_rejected', 'the stored upstream no longer passes validation; authorize again');

  // Allowlist: MCP negotiation and protocol headers only. Gateway credentials, cookies, client
  // identity and hop-by-hop headers never reach the upstream.
  const headers = new Headers();
  for (const [name, value] of request.headers) {
    if (name === 'accept' || name === 'content-type' || name === 'last-event-id' || name.startsWith('mcp-')) headers.set(name, value);
  }
  for (const h of upstream.headers) headers.set(h.name, h.value);
  if (!headers.has('user-agent')) headers.set('user-agent', USER_AGENT);
  // Ask for plain bodies; whatever still arrives encoded is handled by `decoded()` below.
  headers.set('accept-encoding', 'identity');

  // JSON-RPC messages are read whole: the limit holds whatever Content-Length says (or omits), and an
  // oversized body is a 413 before anything reaches the upstream.
  let body: Uint8Array | null = null;
  if (method === 'POST') {
    const tooLarge = () => proxyError(413, 'request_too_large', 'request body is too large');
    if (Number(request.headers.get('content-length') ?? '0') > LIMITS.mcpBody) return tooLarge();
    try {
      body = await readBytes(request.body, LIMITS.mcpBody);
    } catch {
      return proxyError(400, 'invalid_request', 'the request body could not be read');
    }
    if (!body) return tooLarge();
  }

  // One controller for the whole exchange. Response headers must arrive within 30 s and before the
  // token expires; after that the token's expiry still bounds the stream.
  const deadline = claims.exp * 1000;
  const ac = new AbortController();
  let expired = false;
  let timedOut = false;
  let timer = setTimeout(() => {
    expired = Date.now() >= deadline;
    timedOut = !expired;
    ac.abort();
  }, Math.max(0, Math.min(HEADER_TIMEOUT_MS, deadline - Date.now())));

  let res: Response;
  try {
    // no-store: credentials live in custom headers, which no cache may treat as part of a shared key.
    res = await fetch(upstream.url, { method, headers, body, redirect: 'manual', cache: 'no-store', signal: ac.signal });
  } catch {
    if (expired) return challenge('invalid_token');
    return timedOut
      ? proxyError(504, 'upstream_timeout', 'the upstream did not respond in time')
      : proxyError(502, 'upstream_unreachable', 'the upstream request failed');
  } finally {
    clearTimeout(timer);
  }

  const status = res.status;
  const drop = async () => {
    await res.body?.cancel().catch(() => undefined);
  };
  if (status >= 300 && status < 400 && status !== 304) {
    await drop();
    return proxyError(502, 'upstream_redirect', 'the upstream answered with a redirect, which is not followed', { upstream_status: status });
  }
  if (status === 401 || status === 403) {
    // Never relay the upstream's challenge: clients would mistake it for this gateway's.
    await drop();
    return proxyError(502, 'upstream_auth_error', 'the upstream rejected the stored credentials; authorize again with valid upstream headers', { upstream_status: status });
  }

  // Content-Encoding / Content-Length are not copied: the runtime hands over a decoded body and
  // frames (and may re-compress) the response itself.
  const out = new Headers(PROXY_HEADERS);
  for (const [name, value] of res.headers) {
    if (RESPONSE_HEADERS.has(name) || name.startsWith('mcp-')) out.set(name, value);
  }
  const ct = (res.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
  const nullBody = status === 204 || status === 205 || status === 304;
  // An HTTP error with a non-MCP body (e.g. `405` text/plain for GET, which Streamable HTTP servers
  // SHOULD send when they offer no stream) keeps its status for the client and loses only the body.
  const bodyless = nullBody || status === 202 || method === 'DELETE' || (status >= 400 && !ALLOWED_CT.test(ct));
  if (!bodyless && !ALLOWED_CT.test(ct)) {
    await drop();
    return proxyError(502, 'upstream_bad_response', 'the upstream answered with a non-MCP content type', { upstream_status: status });
  }
  if (nullBody || !res.body || (bodyless && ct && !ALLOWED_CT.test(ct))) {
    if (bodyless && ct && !ALLOWED_CT.test(ct)) out.delete('content-type');
    await drop();
    return new Response(null, { status, headers: out });
  }

  // An encoded body is inspected before the headers are relayed: bound that wait like the headers.
  timer = setTimeout(() => {
    timedOut = true;
    ac.abort();
  }, Math.max(0, Math.min(HEADER_TIMEOUT_MS, deadline - Date.now())));
  const src = await decoded(res);
  clearTimeout(timer);
  if (!src) {
    ac.abort();
    if (Date.now() >= deadline) return challenge('invalid_token');
    return timedOut
      ? proxyError(504, 'upstream_timeout', 'the upstream did not respond in time')
      : proxyError(502, 'upstream_bad_response', 'the upstream answered with an unsupported or invalid content encoding', { upstream_status: status });
  }
  timer = setTimeout(() => ac.abort(), Math.max(0, deadline - Date.now()));
  const stream = lifecycle(src, (cancelled) => {
    clearTimeout(timer);
    if (cancelled) ac.abort(); // the client went away: stop the upstream request too
  });
  return new Response(stream, { status, headers: out });
}
