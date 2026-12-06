import { readLimited } from './net';

export const NO_STORE = { 'cache-control': 'no-store', pragma: 'no-cache', 'x-content-type-options': 'nosniff' };

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...NO_STORE, ...headers },
  });
}

export function oauthError(error: string, description: string, status = 400, headers: Record<string, string> = {}): Response {
  return json({ error, error_description: description }, status, headers);
}

export function methodNotAllowed(allow: string): Response {
  return new Response(null, { status: 405, headers: { allow, ...NO_STORE } });
}

/** Strips the body for HEAD while keeping status and headers. */
export function headOf(res: Response, method: string): Response {
  return method === 'HEAD' ? new Response(null, res) : res;
}

/** Media type without parameters, lower-cased. */
export function mediaType(req: Request): string {
  return (req.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
}

/** Reads a control-plane body (16 KiB cap). Returns null when too large. */
export async function readBody(req: Request, max: number): Promise<string | null> {
  const len = Number(req.headers.get('content-length') ?? '0');
  if (len > max) return null;
  return readLimited(req.body, max);
}

/**
 * Parses application/x-www-form-urlencoded: the first value of each name, and the names that repeat.
 * RFC 6749 §3.1 forbids repeating a parameter, but unrecognized ones MUST be ignored (OAuth 2.1 §3.1),
 * so callers decide which repeats are errors.
 */
export function parseParams(text: string): { params: Map<string, string>; repeated: Set<string> } {
  const params = new Map<string, string>();
  const repeated = new Set<string>();
  for (const [k, v] of new URLSearchParams(text)) {
    if (params.has(k)) repeated.add(k);
    else params.set(k, v);
  }
  return { params, repeated };
}

/** Our own forms: any repeated field is refused. */
export function parseForm(text: string): Map<string, string> | null {
  const { params, repeated } = parseParams(text);
  return repeated.size ? null : params;
}

/**
 * Raw (still encoded) value of `name` in a query, or undefined. Used where a value must be echoed
 * exactly: URLSearchParams turns invalid UTF-8 into U+FFFD, so the decoded value alone cannot tell.
 */
export function rawParam(query: string, name: string): string | undefined {
  for (const pair of query.split('&')) {
    const i = pair.indexOf('=');
    if (new URLSearchParams(`${i < 0 ? pair : pair.slice(0, i)}=`).keys().next().value === name) return i < 0 ? '' : pair.slice(i + 1);
  }
  return undefined;
}

/** WHATWG form decoding (`+` is space, a `%` not followed by two hex digits is literal), but null for invalid UTF-8. */
export function strictFormDecode(raw: string): string | null {
  try {
    return decodeURIComponent(raw.replace(/\+/g, '%20').replace(/%(?![0-9A-Fa-f]{2})/g, '%25'));
  } catch {
    return null;
  }
}

export function getCookie(req: Request, name: string): string | null {
  for (const part of (req.headers.get('cookie') ?? '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}
