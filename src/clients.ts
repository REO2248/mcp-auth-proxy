import { checkPublicHttpsUrl, fetchPublicJson } from './net';

export type AuthMethod = 'none' | 'client_secret_basic' | 'client_secret_post';
const METHODS: readonly AuthMethod[] = ['none', 'client_secret_basic', 'client_secret_post'];

/** What the authorization flow needs to know about a client. Display fields are self-asserted. */
export interface ClientInfo {
  id: string;
  kind: 'cimd' | 'dcr';
  /** DCR registrations belong to one issuer. CIMD clients are global URLs. */
  issuer: string | null;
  redirectUris: string[];
  authMethod: AuthMethod;
  refresh: boolean;
  name: string | null;
}

export type Result<T> = { ok: true; value: T } | { ok: false; error: string; description: string };
const fail = (error: string, description: string) => ({ ok: false as const, error, description });

const OAUTH_RESPONSE_PARAMS = ['code', 'state', 'iss', 'error', 'error_description', 'error_uri'];

/** Web callbacks only: https, no userinfo, no fragment, no OAuth response parameters already in the query. */
export function isValidRedirectUri(s: unknown): s is string {
  if (typeof s !== 'string' || s.length > 2048 || !/^https:\/\/[\x21-\x7e]+$/i.test(s) || /[#\\]/.test(s)) return false;
  try {
    const u = new URL(s);
    return u.protocol === 'https:' && !u.username && !u.password && !!u.hostname && !OAUTH_RESPONSE_PARAMS.some((p) => u.searchParams.has(p));
  } catch {
    return false;
  }
}

/**
 * A Client ID Metadata Document URL (draft-ietf-oauth-client-id-metadata-document-03 §3): https, a
 * path other than `/`, no userinfo, dot segments or fragment; a port and a query are allowed. The
 * string is the identity and is never normalized: the document must repeat it exactly.
 */
export function isCimdClientId(id: string): boolean {
  if (!/^https:\/\//i.test(id) || id.length > 2048 || /[#\\\s]/.test(id)) return false;
  const path = /^https:\/\/[^/?]*(\/[^?]*)?/i.exec(id)?.[1] ?? '';
  // %2e counts too: URL parsers resolve it like a literal dot.
  if (path === '' || path === '/' || /\/(\.|%2e){1,2}(\/|$)/i.test(path)) return false;
  try {
    const u = new URL(id);
    return !u.username && !u.password;
  } catch {
    return false;
  }
}

// Shared-secret methods must not appear in a public document (CIMD §5).
const SHARED_SECRET = new Set<unknown>(['client_secret_basic', 'client_secret_post', 'client_secret_jwt']);

/**
 * CIMD §5: `none` only when neither auth property is present or the client declares it. The plural
 * is authoritative; a singular must be one of its values. A client that declared only methods this
 * server lacks (e.g. private_key_jwt) is refused, never downgraded to a public client.
 */
function cimdAuthError(d: Record<string, unknown>): string | null {
  const one = d['token_endpoint_auth_method'];
  const many = d['token_endpoint_auth_methods_supported'];
  if ('client_secret' in d || 'client_secret_expires_at' in d) return 'the metadata document contains a client secret';
  if (one === undefined && many === undefined) return null;
  const list = many === undefined ? [one] : many;
  if (!Array.isArray(list) || list.length === 0 || list.some((m) => typeof m !== 'string')) return 'token_endpoint_auth_methods_supported is malformed';
  if (one !== undefined && !list.includes(one)) return 'token_endpoint_auth_method is not one of token_endpoint_auth_methods_supported';
  if (list.some((m) => SHARED_SECRET.has(m))) return 'a metadata document must not declare shared-secret authentication';
  return list.includes('none') ? null : 'the client requires an authentication method this server does not support (only none)';
}

/** RFC 7591 §3.2.1 lets the server replace requested values: keep the supported subset, require the code grant. */
function grantSubset(v: unknown): Result<boolean> {
  const list = v === undefined ? ['authorization_code'] : v;
  if (!Array.isArray(list) || list.some((g) => typeof g !== 'string')) return fail('invalid_client_metadata', 'grant_types must be an array of strings');
  if (!list.includes('authorization_code')) return fail('invalid_client_metadata', 'authorization_code grant is required');
  return { ok: true, value: list.includes('refresh_token') };
}

function responseTypesOk(v: unknown): boolean {
  return v === undefined || (Array.isArray(v) && v.includes('code') && v.every((t) => typeof t === 'string'));
}

function displayName(v: unknown): string | null {
  return typeof v === 'string' && v.length > 0 ? v.slice(0, 100) : null;
}

export interface DcrRequest {
  redirectUris: string[];
  authMethod: AuthMethod;
  refresh: boolean;
  name: string | null;
}

/** RFC 7591 registration request validation. */
export function parseDcrRequest(body: unknown): Result<DcrRequest> {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) return fail('invalid_client_metadata', 'body must be a JSON object');
  const b = body as Record<string, unknown>;
  const uris = b['redirect_uris'];
  if (!Array.isArray(uris) || uris.length < 1 || uris.length > 8) return fail('invalid_redirect_uri', 'redirect_uris must list 1 to 8 URIs');
  if (!uris.every(isValidRedirectUri)) return fail('invalid_redirect_uri', 'redirect URIs must be https URLs without userinfo, fragment or OAuth response parameters');
  // RFC 7591 §2: the default is client_secret_basic.
  const method = b['token_endpoint_auth_method'] ?? 'client_secret_basic';
  if (!METHODS.includes(method as AuthMethod)) return fail('invalid_client_metadata', 'token_endpoint_auth_method must be none, client_secret_basic or client_secret_post');
  const grants = grantSubset(b['grant_types']);
  if (!grants.ok) return grants;
  if (!responseTypesOk(b['response_types'])) return fail('invalid_client_metadata', 'response_types must include code');
  return { ok: true, value: { redirectUris: uris as string[], authMethod: method as AuthMethod, refresh: grants.value, name: displayName(b['client_name']) } };
}

/**
 * Validates a fetched Client ID Metadata Document. Only public clients are supported: `none` is
 * chosen when the document offers it (ChatGPT lists none and private_key_jwt).
 */
export function parseCimdDocument(clientId: string, doc: unknown): Result<ClientInfo> {
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) return fail('invalid_client', 'metadata document is not a JSON object');
  const d = doc as Record<string, unknown>;
  if (d['client_id'] !== clientId) return fail('invalid_client', 'metadata client_id does not match the document URL');
  const uris = d['redirect_uris'];
  if (!Array.isArray(uris) || uris.length < 1 || uris.length > 32 || uris.some((u) => typeof u !== 'string')) {
    return fail('invalid_client', 'metadata redirect_uris is missing or invalid');
  }
  const authError = cimdAuthError(d);
  if (authError) return fail('invalid_client', authError);
  const grants = grantSubset(d['grant_types']);
  if (!grants.ok) return fail('invalid_client', grants.description);
  if (!responseTypesOk(d['response_types'])) return fail('invalid_client', 'metadata response_types must include code');
  return {
    ok: true,
    value: {
      id: clientId,
      kind: 'cimd',
      issuer: null,
      redirectUris: (uris as string[]).filter(isValidRedirectUri),
      authMethod: 'none',
      refresh: grants.value,
      name: displayName(d['client_name']),
    },
  };
}

/** Fetch (only after admin authentication) and validate a CIMD client for one redirect URI. */
export async function resolveCimdClient(clientId: string, redirectUri: string, selfHost: string): Promise<Result<ClientInfo>> {
  const url = checkPublicHttpsUrl(clientId, selfHost);
  if (!url) return fail('invalid_client', 'client_id is not a public https URL');
  let doc: unknown;
  try {
    doc = await fetchPublicJson(url);
  } catch {
    return fail('invalid_client', 'could not fetch the client metadata document');
  }
  const parsed = parseCimdDocument(clientId, doc);
  if (!parsed.ok) return parsed;
  if (!parsed.value.redirectUris.includes(redirectUri)) return fail('invalid_client', 'redirect_uri is not listed in the client metadata document');
  return parsed;
}
