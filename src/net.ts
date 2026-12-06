/**
 * Egress safety for upstream MCP URLs and Client ID Metadata Documents.
 * This is a name-level filter. It cannot see the address a public hostname resolves to, so it does
 * not prevent DNS rebinding; Cloudflare's network boundary is what keeps fetch() off private
 * networks, and that boundary is verified separately (README "SSRF").
 */

export type Upstream = { url: string; headers: Array<{ name: string; value: string }> };

// Special-use and common private suffixes (RFC 6761, 6762, 7686, 8375, 9476 and widespread internal conventions).
const BLOCKED_TLDS = new Set(['localhost', 'local', 'localdomain', 'internal', 'intranet', 'private', 'lan', 'home', 'corp', 'arpa', 'test', 'example', 'invalid', 'onion', 'alt']);

/** Accepts only https://<public DNS name>[:443]/... with no userinfo, fragment or ambiguous characters. */
export function checkPublicHttpsUrl(input: string, selfHost: string, allowlist: string[] = []): URL | null {
  if (input.length === 0 || input.length > 2048 || /[\x00-\x20\x7f\\#]/.test(input)) return null;
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.port !== '') return null;
  const host = url.hostname;
  if (!host.includes('.') || host.endsWith('.') || host.startsWith('[') || /^[0-9.]+$/.test(host)) return null;
  if (!/^[a-z0-9.-]+$/.test(host) || host.split('.').some((l) => l.length === 0 || l.length > 63)) return null;
  if (BLOCKED_TLDS.has(host.slice(host.lastIndexOf('.') + 1))) return null;
  if (host === selfHost) return null;
  if (allowlist.length > 0 && !allowlist.some((a) => (a.startsWith('.') ? host.endsWith(a) : host === a))) return null;
  return url;
}

const TOKEN = /^[!#$%&'*+.^_`|~0-9a-z-]{1,64}$/;
// Names the user may not set upstream: transport, routing, identity, cookies and MCP control headers.
const FORBIDDEN = new Set([
  'host', 'content-length', 'content-type', 'content-encoding', 'accept', 'accept-encoding', 'origin', 'referer',
  'connection', 'keep-alive', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'expect', 'via', 'forwarded',
  'cookie', 'set-cookie', 'last-event-id', 'true-client-ip', 'cdn-loop', 'x-real-ip', 'x-http-method-override',
]);
const FORBIDDEN_PREFIXES = ['x-forwarded-', 'proxy-', 'sec-', 'mcp-', 'cf-'];
const ALLOWED_CF = new Set(['cf-access-client-id', 'cf-access-client-secret']);

/** Validates and canonicalises (lower-case names) the user-supplied upstream headers. */
// Messages never include the name or value: a secret pasted into the wrong field must not be echoed.
export function checkHeaders(headers: Array<{ name: string; value: string }>): Upstream['headers'] | string {
  if (headers.length > 8) return 'too many headers (max 8)';
  const seen = new Set<string>();
  const out: Upstream['headers'] = [];
  let total = 0;
  for (const h of headers) {
    const name = h.name.toLowerCase();
    if (!TOKEN.test(name)) return 'invalid header name';
    if (FORBIDDEN.has(name) || (FORBIDDEN_PREFIXES.some((p) => name.startsWith(p)) && !ALLOWED_CF.has(name))) {
      return 'this header name cannot be set';
    }
    if (seen.has(name)) return 'the same header name is used twice';
    seen.add(name);
    if (h.value.length === 0 || h.value.length > 2048 || !/^[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?$/.test(h.value)) {
      return 'invalid header value (visible ASCII, 1-2048 characters)';
    }
    total += name.length + h.value.length;
    out.push({ name, value: h.value });
  }
  return total > 3072 ? 'headers too large' : out;
}

/** Full re-check of a stored upstream, run on every proxied request. */
export function checkUpstream(u: unknown, selfHost: string, allowlist: string[]): Upstream | null {
  if (typeof u !== 'object' || u === null) return null;
  const { url, headers } = u as Record<string, unknown>;
  if (typeof url !== 'string' || !Array.isArray(headers)) return null;
  if (!checkPublicHttpsUrl(url, selfHost, allowlist)) return null;
  const list = headers.map((h) => (typeof h === 'object' && h !== null ? (h as Record<string, unknown>) : {}));
  if (list.some((h) => typeof h['name'] !== 'string' || typeof h['value'] !== 'string')) return null;
  const checked = checkHeaders(list as Upstream['headers']);
  return typeof checked === 'string' ? null : { url, headers: checked };
}

export const USER_AGENT = 'mcp-auth-proxy/1.0';

/** GET a small public JSON document: no redirects, no credentials, 5 s timeout, size-capped stream. */
export async function fetchPublicJson(url: URL, maxBytes = 32 * 1024, timeoutMs = 5000): Promise<unknown> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const res = await fetch(url.href, {
      method: 'GET',
      // identity: a compressed document is not decoded here (the local runtime does not always do it).
      headers: { accept: 'application/json', 'accept-encoding': 'identity', 'user-agent': USER_AGENT },
      redirect: 'manual',
      cache: 'no-store', // the spec's no-cache policy for metadata documents
      signal: ac.signal,
    });
    if (res.status !== 200) {
      await res.body?.cancel();
      throw new Error(`status ${res.status}`);
    }
    const ct = (res.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
    if (ct !== 'application/json' && !/^application\/[a-z0-9.+-]+\+json$/.test(ct)) {
      await res.body?.cancel();
      throw new Error('not JSON');
    }
    const text = await readLimited(res.body, maxBytes);
    if (text === null) throw new Error('too large');
    return JSON.parse(text);
  } finally {
    clearTimeout(timer);
  }
}

/** Reads a body as UTF-8, or returns null once it exceeds maxBytes. */
export async function readLimited(body: ReadableStream<Uint8Array> | null, maxBytes: number): Promise<string | null> {
  const bytes = await readBytes(body, maxBytes);
  return bytes && new TextDecoder().decode(bytes);
}

/** Reads a whole body, or cancels it and returns null once it exceeds maxBytes (whatever Content-Length said). */
export async function readBytes(body: ReadableStream<Uint8Array> | null, maxBytes: number): Promise<Uint8Array | null> {
  if (!body) return new Uint8Array();
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let off = 0;
  for (const c of chunks) {
    all.set(c, off);
    off += c.byteLength;
  }
  return all;
}
