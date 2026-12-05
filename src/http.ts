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

/** Parses application/x-www-form-urlencoded. Repeated parameters are refused (RFC 6749 §3.1). */
export function parseForm(text: string): Map<string, string> | null {
  const out = new Map<string, string>();
  for (const [k, v] of new URLSearchParams(text)) {
    if (out.has(k)) return null;
    out.set(k, v);
  }
  return out;
}

export function getCookie(req: Request, name: string): string | null {
  for (const part of (req.headers.get('cookie') ?? '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}
