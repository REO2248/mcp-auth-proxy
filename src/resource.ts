/**
 * Canonical resource identity. A resource path is `/mcp` or `/mcp/<label>` with up to four labels
 * of [A-Za-z0-9_-]{1,64}. The alphabet admits no dot segment, percent-encoding, backslash or empty
 * segment, so every accepted path is already canonical and is compared byte for byte.
 * Labels are opaque: they never select an upstream.
 */
const SEG = '[A-Za-z0-9_-]{1,64}';
const RP = `/mcp(?:/${SEG}){0,4}`;
const RESOURCE_PATH = new RegExp(`^${RP}$`);
const LABELED = `/mcp(?:/${SEG}){1,4}`;

export type Endpoint = 'authorize' | 'token' | 'register' | 'revoke';

export type Route =
  | { kind: 'home' | 'health' }
  | { kind: 'mcp' | 'prm' | 'asm'; rp: string }
  | { kind: 'oauth'; endpoint: Endpoint; rp: string }
  | { kind: 'none' };

/** Path and query exactly as they appear in request.url, before any WHATWG URL normalisation. */
export function rawTarget(requestUrl: string): { path: string; query: string | null } {
  const m = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*([^?#]*)(?:\?([^#]*))?/.exec(requestUrl);
  return { path: m?.[1] || '/', query: m?.[2] ?? null };
}

export function parseRoute(path: string): Route {
  if (path === '/') return { kind: 'home' };
  if (path === '/healthz') return { kind: 'health' };
  let m: RegExpExecArray | null;
  if ((m = new RegExp(`^(${RP})$`).exec(path))) return { kind: 'mcp', rp: m[1]! };
  if ((m = new RegExp(`^/(authorize|token|register|revoke)(${RP})$`).exec(path))) {
    return { kind: 'oauth', endpoint: m[1] as Endpoint, rp: m[2]! };
  }
  if (path === '/.well-known/oauth-protected-resource') return { kind: 'prm', rp: '/mcp' };
  if ((m = new RegExp(`^/\\.well-known/oauth-protected-resource(${RP})$`).exec(path))) return { kind: 'prm', rp: m[1]! };
  if (path === '/.well-known/oauth-authorization-server') return { kind: 'asm', rp: '/mcp' };
  if ((m = new RegExp(`^/\\.well-known/oauth-authorization-server/oauth(${LABELED})$`).exec(path))) return { kind: 'asm', rp: m[1]! };
  // Same document (same issuer) where Gemini looks: the suffix appended to the issuer path. Google's
  // MCP OAuth guide lists only this form and does not try others after a 404. No OIDC discovery.
  if ((m = new RegExp(`^/oauth(${LABELED})/\\.well-known/oauth-authorization-server$`).exec(path))) return { kind: 'asm', rp: m[1]! };
  return { kind: 'none' };
}

export function isResourcePath(rp: string): boolean {
  return RESOURCE_PATH.test(rp);
}

/** One issuer per resource: `/mcp` belongs to the bare origin, `/mcp/x` to `<origin>/oauth/mcp/x`. */
export function issuerFor(origin: string, rp: string): string {
  return rp === '/mcp' ? origin : `${origin}/oauth${rp}`;
}

export function endpointUrl(origin: string, endpoint: Endpoint, rp: string): string {
  return `${origin}/${endpoint}${rp}`;
}

export function prmUrl(origin: string, rp: string): string {
  return `${origin}/.well-known/oauth-protected-resource${rp}`;
}

/**
 * RFC 8707 resource indicator check. Scheme and host compare case-insensitively (RFC 3986 §6.2.2.1);
 * the path must equal the canonical resource path byte for byte; port, userinfo, query and fragment
 * are refused.
 */
export function resourceMatches(value: string, origin: string, rp: string): boolean {
  const m = /^(https):\/\/([A-Za-z0-9.-]+(?::[0-9]{1,5})?)(\/[^?#]*)$/i.exec(value);
  return !!m && `https://${m[2]!.toLowerCase()}` === origin && m[3] === rp;
}
