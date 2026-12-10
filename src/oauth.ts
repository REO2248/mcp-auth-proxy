import { type Tx, accessClaims, codeClaims, refreshClaims, txClaims } from './claims';
import { type ClientInfo, type AuthMethod, isCimdClientId, isValidRedirectUri, parseDcrRequest, resolveCimdClient } from './clients';
import { type Config, type Env, LIMITS, ROTATE_CONFIDENTIAL_REFRESH, TTL } from './config';
import { b64u, codePayloadKey, hmacHex, purposeKey, randomToken, seal, secretEquals, sha256, sha256Hex, timingSafeEqual, unseal } from './crypto';
import { NO_STORE, getCookie, json, mediaType, oauthError, parseForm, parseParams, rawParam, readBody, strictFormDecode } from './http';
import { type Msg, t } from './i18n';
import { type Upstream, checkHeaders, checkPublicHttpsUrl } from './net';
import { endpointUrl, issuerFor, rawTarget, resourceMatches } from './resource';
import { stateStub } from './state';
import { type AuthType, CUSTOM_ROWS, type FieldError, type Retained, consentPage, continuePage, messagePage } from './ui';

/** Everything a handler needs about the request and the resource/issuer pair it addresses. */
export interface Ctx {
  request: Request;
  env: Env;
  exec: ExecutionContext;
  cfg: Config;
  origin: string;
  rp: string;
  issuer: string;
  resource: string;
}

export function makeCtx(request: Request, env: Env, exec: ExecutionContext, cfg: Config, origin: string, rp: string): Ctx {
  return { request, env, exec, cfg, origin, rp, issuer: issuerFor(origin, rp), resource: origin + rp };
}

const now = () => Math.floor(Date.now() / 1000);
const SCOPES = new Set(['mcp:access', 'offline_access']);

/** Unknown scopes are refused; offline_access is accepted and ignored (refresh follows the client's grant types). */
function scopeOk(scope: string | undefined): boolean {
  return scope === undefined || scope === '' || scope.split(' ').every((s) => SCOPES.has(s));
}

// ---------------------------------------------------------------- discovery

export function protectedResourceMetadata(c: Ctx): Response {
  return json({
    resource: c.resource,
    authorization_servers: [c.issuer],
    bearer_methods_supported: ['header'],
    scopes_supported: ['mcp:access'],
  });
}

export function authorizationServerMetadata(c: Ctx): Response {
  const methods = ['none', 'client_secret_basic', 'client_secret_post'];
  return json({
    issuer: c.issuer,
    authorization_endpoint: endpointUrl(c.origin, 'authorize', c.rp),
    token_endpoint: endpointUrl(c.origin, 'token', c.rp),
    registration_endpoint: endpointUrl(c.origin, 'register', c.rp),
    revocation_endpoint: endpointUrl(c.origin, 'revoke', c.rp),
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: methods,
    revocation_endpoint_auth_methods_supported: methods,
    scopes_supported: ['mcp:access', 'offline_access'],
    client_id_metadata_document_supported: true,
    authorization_response_iss_parameter_supported: true,
  });
}

// ---------------------------------------------------------------- shared helpers

const clientIp = (c: Ctx) => c.request.headers.get('cf-connecting-ip') ?? 'unknown';

/** Optional Workers Rate Limiting binding: approximate, per Cloudflare location, keyed by HMAC(IP). */
async function rateLimited(c: Ctx, purpose: string): Promise<boolean> {
  if (!c.env.RATE_LIMITER) return false;
  const key = await hmacHex(c.cfg.tokenKey, 'rate', `${purpose}|${clientIp(c)}`);
  return !(await c.env.RATE_LIMITER.limit({ key })).success;
}

/** IPv4 address or IPv6 /64, the unit one subscriber typically controls. */
export function sourcePrefix(ip: string): string {
  if (!ip.includes(':')) return ip;
  const [head = '', tail = ''] = ip.split('::');
  const h = head ? head.split(':') : [];
  const tl = tail ? tail.split(':') : [];
  const groups = ip.includes('::') ? [...h, ...Array<string>(Math.max(0, 8 - h.length - tl.length)).fill('0'), ...tl] : h;
  return `${groups.slice(0, 4).map((g) => (parseInt(g, 16) || 0).toString(16)).join(':')}::/64`;
}

/** Appends response parameters without re-serialising the registered redirect URI. */
function callbackLocation(redirectUri: string, params: Record<string, string | null>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== null) q.set(k, v);
  return `${redirectUri}${redirectUri.includes('?') ? '&' : '?'}${q}`;
}

/**
 * GET error responses. The browser got here by a normal navigation, not a form submit, so
 * Chromium does not apply the consent page's form-action to this redirect or to hops after it.
 * The callback URL carries the code or the error: never send the consent page URL as a Referer.
 */
function callback(redirectUri: string, params: Record<string, string | null>): Response {
  const location = callbackLocation(redirectUri, params);
  return new Response(null, { status: 303, headers: { location, 'referrer-policy': 'no-referrer', ...NO_STORE } });
}

/**
 * POST approval and denial. A 303 would keep the navigation inside the form submit, and Chromium
 * then checks form-action on every later hop. The registered callback is allowed; a second origin
 * (the callback host's own 302) is not, and the consent document stays in place. A 200 page ends
 * that navigation. Refresh and the link start a new one, which form-action does not govern.
 * form-action on the consent page stays 'self' plus the verified callback origin.
 */
function callbackNavigation(redirectUri: string, params: Record<string, string | null>): Response {
  const location = callbackLocation(redirectUri, params);
  // The redirect URI was already validated. URLSearchParams emits ASCII. Refuse anything else.
  if (!/^https:\/\/[\x21-\x7e]+$/.test(location)) return messagePage('cannot.title', t('err.badRedirect'), 400);
  return continuePage(location);
}

async function loadDcrClient(c: Ctx, clientId: string): Promise<{ info: ClientInfo; secretHash: string | null } | null> {
  if (!/^[A-Za-z0-9_-]{22}$/.test(clientId)) return null;
  const row = await stateStub(c.env).getClient(clientId, now());
  if (!row) return null;
  const info = JSON.parse(row.record) as ClientInfo;
  return info.issuer === c.issuer ? { info, secretHash: row.secretHash } : null;
}

/** Identity verified by Cloudflare Access for this request (`ctx.access` is undefined otherwise). */
export async function accessSubject(exec: ExecutionContext): Promise<string | null> {
  const id = await exec.access?.getIdentity().catch(() => undefined);
  const s = id?.user_uuid ?? id?.email;
  return typeof s === 'string' && s.length > 0 && s.length <= 500 ? `access:${s}` : null;
}

/**
 * What a consent transaction is bound to: the effective auth mode and, in secret mode, a keyed digest
 * of ADMIN_SECRET. Turning auth on, switching modes or changing the secret voids every open
 * transaction, including ones already past the admin check.
 */
async function authBinding(c: Ctx): Promise<string> {
  const m = c.cfg.authMode;
  return m === 'secret' ? `secret:${await hmacHex(c.cfg.tokenKey, 'auth-config', c.cfg.adminSecret!)}` : m;
}

/** Keyed digest of the context a code was issued for: issuer, client, redirect URI and PKCE challenge. */
function codeBinding(c: Ctx, clientId: string, redirectUri: string, challenge: string): Promise<string> {
  return hmacHex(c.cfg.tokenKey, 'code-bind', JSON.stringify([c.issuer, clientId, redirectUri, challenge]));
}

// ---------------------------------------------------------------- authorization transaction

async function sealTx(c: Ctx, tx: Tx): Promise<string> {
  return seal(await purposeKey(c.cfg.tokenKey, 'tx'), 'tx', { ...tx });
}

async function openTx(c: Ctx, token: string | undefined): Promise<Tx | null> {
  if (!token) return null;
  return txClaims(await unseal(await purposeKey(c.cfg.tokenKey, 'tx'), 'tx', token, LIMITS.tx), { iss: c.issuer, now: now() });
}

const cookieName = (tx: Tx) => `mcpap_tx_${tx.tid}`;
const cookiePath = (c: Ctx) => new URL(endpointUrl(c.origin, 'authorize', c.rp)).pathname;
const setCookie = (c: Ctx, tx: Tx) => `${cookieName(tx)}=${tx.csrf}; Path=${cookiePath(c)}; Max-Age=${TTL.tx}; HttpOnly; Secure; SameSite=Lax`;
const clearCookie = (c: Ctx, tx: Tx) => `${cookieName(tx)}=; Path=${cookiePath(c)}; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;

function local(key: Msg, status = 400, restart = false, vars: Record<string, string> = {}): Response {
  const text = t(key, vars) + (restart ? ` ${t('restart')}` : '');
  return messagePage('cannot.title', text, status);
}

async function renderConsent(c: Ctx, tx: Tx, extra: { errors?: FieldError[]; retained?: Retained; status?: number } = {}): Promise<Response> {
  const sealed = await sealTx(c, tx);
  // Measured, not estimated: a transaction openTx would refuse is never handed out (and no state is lost).
  if (sealed.length > LIMITS.tx) return local('err.txTooLarge', 400, false, { n: String(tx.st?.length ?? 0) });
  return consentPage({
    tx: sealed,
    action: endpointUrl(c.origin, 'authorize', c.rp),
    resource: c.resource,
    clientId: tx.cid,
    clientName: tx.client?.name ?? null,
    kind: isCimdClientId(tx.cid) ? 'cimd' : 'dcr',
    checked: tx.client !== null,
    redirectUri: tx.ru,
    askSecret: tx.mode.startsWith('secret:') && tx.sub === null,
    noAuth: tx.mode === 'none',
    askUpstream: tx.client !== null,
    ...extra,
  });
}

/** GET /authorize: syntax and registration checks only. Unknown CIMD documents are fetched after admin auth. */
export async function authorizeGet(c: Ctx): Promise<Response> {
  const query = rawTarget(c.request.url).query ?? '';
  const { params, repeated } = parseParams(query);
  if (repeated.has('client_id') || repeated.has('redirect_uri')) return local('err.dupParams');
  // RFC 6749 §3.1: a parameter sent without a value is treated as omitted (state is the exception below).
  const get = (k: string) => params.get(k) || undefined;
  const clientId = get('client_id') ?? '';
  const redirectUri = get('redirect_uri') ?? '';
  if (!clientId || clientId.length > 2048) return local('err.noClientId');
  if (!isValidRedirectUri(redirectUri)) return local('err.badRedirect');

  let client: ClientInfo | null = null;
  if (!isCimdClientId(clientId)) {
    const reg = await loadDcrClient(c, clientId);
    if (!reg) return local('err.unknownClient');
    if (!reg.info.redirectUris.includes(redirectUri)) return local('err.redirectMismatch');
    client = { ...reg.info, redirectUris: [redirectUri] }; // the tx carries only the verified URI
  }

  // state is opaque (RFC 6749 §4.1.1) and goes back exactly as decoded (§4.1.2), whatever its length or
  // characters (URLSearchParams re-encodes it, so the Location header stays plain ASCII). An empty value
  // is echoed too. A value that cannot be returned exactly is a local error: a callback without it is worse.
  const rawState = rawParam(query, 'state');
  const state = rawState === undefined ? null : strictFormDecode(rawState);
  const badState = (reason: string) => local('err.state', 400, false, { n: String(rawState?.length ?? 0), reason });
  if (repeated.has('state')) return badState('sent more than once');
  if (rawState !== undefined && state === null) return badState('not valid UTF-8');
  // Errors go back to the client only once its redirect URI is known to be registered for it.
  const fail = (error: string, description: string) =>
    client ? callback(redirectUri, { error, error_description: description, state, iss: c.issuer }) : messagePage('cannot.title', description, 400);

  // RFC 8707 lets resource repeat; this server issues tokens for exactly one resource.
  if (repeated.has('resource')) return fail('invalid_target', `this authorization server only issues tokens for ${c.resource}`);
  const dup = ['response_type', 'response_mode', 'code_challenge', 'code_challenge_method', 'scope'].find((k) => repeated.has(k));
  if (dup) return fail('invalid_request', `${dup} must not be repeated`);
  if (get('response_type') !== 'code') return fail('unsupported_response_type', 'response_type must be code');
  const mode = get('response_mode');
  if (mode !== undefined && mode !== 'query') return fail('invalid_request', 'only response_mode=query is supported');
  if (get('code_challenge_method') !== 'S256') return fail('invalid_request', 'PKCE with code_challenge_method=S256 is required');
  const challenge = get('code_challenge') ?? '';
  if (!/^[A-Za-z0-9_-]{43}$/.test(challenge)) return fail('invalid_request', 'code_challenge must be a base64url SHA-256 value');
  const resource = get('resource');
  if (resource !== undefined && !resourceMatches(resource, c.origin, c.rp)) return fail('invalid_target', `this authorization server only issues tokens for ${c.resource}`);
  if (!scopeOk(get('scope'))) return fail('invalid_scope', 'supported scopes: mcp:access offline_access');

  // Access mode: the page itself sits behind Access, so the identity must already be present.
  let sub: string | null = null;
  if (c.cfg.authMode === 'access') {
    sub = await accessSubject(c.exec);
    if (!sub) return local('err.accessRequired', 403);
  }
  const t0 = now();
  const tx: Tx = {
    iss: c.issuer, mode: await authBinding(c), cid: clientId, ru: redirectUri, cc: challenge, st: state, tid: randomToken(16), csrf: randomToken(32),
    iat: t0, exp: t0 + TTL.tx, client, sub,
  };
  const res = await renderConsent(c, tx);
  if (res.status === 200) res.headers.append('set-cookie', setCookie(c, tx));
  return res;
}

/**
 * Builds the upstream from the consent form. Exactly one Authorization scheme (none / Bearer / Basic);
 * the Access service token and custom headers may be added. Credentials are used byte for byte as typed:
 * a value HTTP would alter (leading/trailing whitespace) is an error, never silently changed. On failure
 * only the auth choice and the Access checkbox are shown again: no URL, header name or secret.
 */
function upstreamFromForm(form: Map<string, string>, c: Ctx): Upstream | { errors: FieldError[]; retained: Retained } {
  const v = (k: string) => form.get(k) ?? '';
  const L = (k: Msg, vars: Record<string, string> = {}) => t(k, vars);
  const errors: FieldError[] = [];
  const headers: Upstream['headers'] = [];
  const edge = /^\s|\s$/;
  const add = (field: string, name: string, value: string, raw = value) => {
    if (edge.test(raw)) return void errors.push({ field, message: L('err.edgeSpace') });
    const bad = checkHeaders([{ name, value }]);
    if (typeof bad === 'string') errors.push({ field, message: L('err.header', { detail: bad }) });
    else headers.push(...bad);
  };

  // The URL parser drops surrounding whitespace anyway; trimming it changes nothing that is sent.
  const rawUrl = v('upstream_url').trim();
  const selfHost = new URL(c.origin).hostname;
  const url = checkPublicHttpsUrl(rawUrl, selfHost, c.cfg.upstreamAllowlist);
  if (!url) {
    errors.push({ field: 'upstream_url', message: checkPublicHttpsUrl(rawUrl, selfHost) ? L('err.allowlist') : L('err.url') });
  }

  const requested = form.get('auth_type');
  const authType: AuthType | null = requested === 'none' || requested === 'bearer' || requested === 'basic' ? requested : null;
  if (authType === null) errors.push({ field: 'auth_none', message: L('err.authType') });
  if (authType === 'bearer') {
    if (v('bearer_token')) add('bearer_token', 'authorization', `Bearer ${v('bearer_token')}`, v('bearer_token'));
    else errors.push({ field: 'bearer_token', message: L('err.bearerEmpty') });
  }
  if (authType === 'basic') {
    const user = v('basic_user');
    const pass = v('basic_pass');
    const bytes = new TextEncoder().encode(`${user}:${pass}`);
    if (user.includes(':')) errors.push({ field: 'basic_user', message: L('err.basicColon') });
    else if (!user && !pass) errors.push({ field: 'basic_user', message: L('err.basicEmpty') });
    // Base64 grows by 4/3: this keeps the header within checkHeaders' 2048 characters.
    else if (bytes.length > 1500) errors.push({ field: 'basic_user', message: L('err.basicTooLong') });
    else {
      let s = '';
      for (const b of bytes) s += String.fromCharCode(b);
      add('basic_user', 'authorization', `Basic ${btoa(s)}`);
    }
  }
  const cf = v('cf_access') === '1';
  if (cf) {
    if (!v('cf_client_id') || !v('cf_client_secret')) errors.push({ field: v('cf_client_id') ? 'cf_client_secret' : 'cf_client_id', message: L('err.cfBoth') });
    else {
      add('cf_client_id', 'cf-access-client-id', v('cf_client_id'));
      add('cf_client_secret', 'cf-access-client-secret', v('cf_client_secret'));
    }
  }
  for (let i = 1; i <= CUSTOM_ROWS; i++) {
    const name = v(`h${i}_name`);
    const value = v(`h${i}_value`);
    if (!name && !value) continue;
    if (!name || !value) errors.push({ field: `h${i}`, message: L('err.headerBoth', { n: String(i) }) });
    else add(`h${i}`, name, value);
  }

  if (errors.length === 0) {
    const all = checkHeaders(headers);
    if (typeof all === 'string') errors.push({ field: null, message: L('err.header', { detail: all }) });
    else if (url) {
      const up = { url: url.href, headers: all };
      if (JSON.stringify(up).length <= LIMITS.upstreamJson) return up;
      errors.push({ field: null, message: L('err.tooLarge') });
    }
  }
  return { errors, retained: { authType: authType ?? 'none', cf } };
}

/** POST /authorize: cancel, verify (CIMD, after admin auth) or authorize (issue code). */
export async function authorizePost(c: Ctx): Promise<Response> {
  // Browsers send Origin on every form POST (our pages use Referrer-Policy: same-origin, so it is never
  // `null` for our own forms). `null` and foreign origins are refused; Fetch Metadata, when present, must agree.
  // A request with neither header is not from a browser, so it carries no victim's cookie to forge with.
  const origin = c.request.headers.get('origin');
  const site = c.request.headers.get('sec-fetch-site');
  if ((origin !== null && origin !== c.origin) || (site !== null && site !== 'same-origin')) return local('err.crossSite', 403);
  if (mediaType(c.request) !== 'application/x-www-form-urlencoded') return local('err.formOnly', 415);
  if (await rateLimited(c, 'authorize')) return local('err.tooMany', 429);
  const text = await readBody(c.request, LIMITS.consentBody);
  const form = text === null ? null : parseForm(text);
  if (!form) return local('err.badForm');
  const tx = await openTx(c, form.get('tx'));
  if (!tx) return local('err.txExpired', 400, true);
  const cookie = getCookie(c.request, cookieName(tx));
  if (!cookie || !(await secretEquals(cookie, tx.csrf))) return local('err.noCookie', 403, true);
  if (tx.mode !== (await authBinding(c))) return local('err.modeChanged', 409, true);

  // Access: every POST (cancel included) must come from the identity bound at GET.
  if (c.cfg.authMode === 'access') {
    const current = await accessSubject(c.exec);
    if (!current) return local('err.accessRequired', 403);
    if (current !== tx.sub) return local('err.accessChanged', 403, true);
  }

  const action = form.get('action');
  if (action === 'cancel') {
    const res = tx.client
      ? callbackNavigation(tx.ru, { error: 'access_denied', error_description: 'the user denied the request', state: tx.st, iss: c.issuer })
      : messagePage('cancelled.title', t('cancelled.body'), 200);
    res.headers.append('set-cookie', clearCookie(c, tx));
    return res;
  }

  let sub = tx.sub;
  if (c.cfg.authMode === 'none') {
    // No admin check by configuration; the explicit approval below (CSRF cookie, origin, button) still applies.
    sub = 'anonymous';
  } else if (c.cfg.authMode === 'secret' && sub === null) {
    // Compared byte for byte as UTF-8: no trimming or Unicode normalization on either side.
    if (!(await secretEquals(form.get('admin_secret') ?? '', c.cfg.adminSecret!))) {
      return renderConsent(c, tx, { errors: [{ field: 'admin_secret', message: t('err.admin') }], status: 401 });
    }
    sub = 'admin';
  }

  if (action === 'verify' && tx.client === null) {
    const r = await resolveCimdClient(tx.cid, tx.ru, new URL(c.origin).hostname);
    // No redirect: the callback is not trusted until the document vouches for it.
    if (!r.ok) return local('err.cimd', 400, false, { reason: r.description });
    return renderConsent(c, { ...tx, client: { ...r.value, redirectUris: [tx.ru] }, sub });
  }
  if (action !== 'authorize' || tx.client === null) return local('err.badAction');

  const up = upstreamFromForm(form, c);
  if ('errors' in up) return renderConsent(c, { ...tx, sub }, up);

  const t0 = now();
  const code = randomToken(32);
  const grantId = randomToken(16);
  const payload = {
    iss: c.issuer, aud: c.resource, cid: tx.cid, am: tx.client.authMethod, kind: tx.client.kind, rf: tx.client.refresh,
    ru: tx.ru, cc: tx.cc, sub, gid: grantId, up, iat: t0, exp: t0 + TTL.code,
  };
  const sealed = await seal(await codePayloadKey(c.cfg.tokenKey, code), 'code', payload);
  const idx = await hmacHex(c.cfg.tokenKey, 'code-index', code);
  const bind = await codeBinding(c, tx.cid, tx.ru, tx.cc);
  if (!(await stateStub(c.env).issueCode(tx.tid, tx.exp, idx, bind, grantId, tx.cid, sealed, t0 + TTL.code, t0, tx.client.kind === 'dcr'))) {
    return local('err.txUsed', 409, true);
  }
  const res = callbackNavigation(tx.ru, { code, state: tx.st, iss: c.issuer });
  res.headers.append('set-cookie', clearCookie(c, tx));
  return res;
}

// ---------------------------------------------------------------- client authentication

interface ClientAuth {
  clientId: string;
  method: AuthMethod;
  kind: 'cimd' | 'dcr';
}

function formDecode(s: string): string | null {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    return null;
  }
}

/**
 * RFC 6749 §2.3: exactly one method, the one fixed at registration. CIMD clients are public (`none`).
 * Empty client_secret counts as absent (RFC 6749 §3.2).
 */
async function authenticateClient(c: Ctx, form: Map<string, string>): Promise<ClientAuth | Response> {
  const header = c.request.headers.get('authorization');
  const invalid = (d: string) =>
    oauthError('invalid_client', d, 401, header ? { 'www-authenticate': 'Basic realm="mcp-auth-proxy"' } : {});
  let basic: { id: string; secret: string } | null = null;
  if (header !== null) {
    const m = /^Basic ([A-Za-z0-9+/]+={0,2})$/i.exec(header);
    let decoded = '';
    try {
      decoded = m ? atob(m[1]!) : '';
    } catch {
      decoded = '';
    }
    const i = decoded.indexOf(':');
    const id = i > 0 ? formDecode(decoded.slice(0, i)) : null;
    const secret = i > 0 ? formDecode(decoded.slice(i + 1)) : null;
    if (id === null || secret === null) return invalid('malformed Basic credentials');
    basic = { id, secret };
  }
  const bodySecret = form.get('client_secret') || null;
  const bodyId = form.get('client_id') || null;
  if (basic && bodySecret) return oauthError('invalid_request', 'use exactly one client authentication method');
  if (basic && bodyId && bodyId !== basic.id) return invalid('client_id mismatch');
  const clientId = basic?.id ?? bodyId;
  if (!clientId) return invalid('client authentication required');

  if (isCimdClientId(clientId)) {
    if (basic || bodySecret) return invalid('this client is public and must not send a secret');
    return { clientId, method: 'none', kind: 'cimd' };
  }
  const reg = await loadDcrClient(c, clientId);
  if (!reg) return invalid('unknown or expired client; register again');
  const method = reg.info.authMethod;
  const presented = method === 'client_secret_basic' ? basic?.secret : method === 'client_secret_post' && !basic ? bodySecret : null;
  if (method === 'none') {
    if (basic || bodySecret) return invalid('this client is public and must not send a secret');
  } else if (!presented || !reg.secretHash ||
    !timingSafeEqual(new TextEncoder().encode(await sha256Hex(presented)), new TextEncoder().encode(reg.secretHash))) {
    return invalid(`client authentication failed (registered method: ${method})`);
  }
  return { clientId, method, kind: 'dcr' };
}

// ---------------------------------------------------------------- token endpoint

interface GrantBase {
  aud: string;
  sub: string;
  cid: string;
  am: AuthMethod;
  gid: string;
  up: Upstream;
}

async function accessToken(c: Ctx, g: GrantBase, grantExp: number): Promise<{ token: string; expiresIn: number }> {
  const t0 = now();
  const exp = Math.min(t0 + TTL.access, grantExp);
  const token = await seal(await purposeKey(c.cfg.tokenKey, 'access'), 'access', {
    iss: c.issuer, aud: g.aud, sub: g.sub, cid: g.cid, gid: g.gid, jti: randomToken(16), scp: ['mcp:access'], iat: t0, exp, up: g.up,
  });
  return { token, expiresIn: exp - t0 };
}

async function refreshToken(c: Ctx, g: GrantBase, gen: number, grantExp: number): Promise<string> {
  return seal(await purposeKey(c.cfg.tokenKey, 'refresh'), 'refresh', {
    iss: c.issuer, aud: g.aud, sub: g.sub, cid: g.cid, am: g.am, gid: g.gid, jti: randomToken(16), gen, iat: now(), exp: grantExp, up: g.up,
  });
}

function tokenResponse(access: { token: string; expiresIn: number }, refresh: string | null): Response {
  return json({
    access_token: access.token,
    token_type: 'Bearer',
    expires_in: access.expiresIn,
    ...(refresh ? { refresh_token: refresh } : {}),
    scope: 'mcp:access',
  });
}

const invalidGrant = (d = 'the grant is invalid, expired or revoked') => oauthError('invalid_grant', d);

/** Token/revoke body: repeating a parameter this endpoint reads is an error, unknown ones are ignored (OAuth 2.1 §3.2). */
function controlForm(c: Ctx, text: string | null, known: string[]): Map<string, string> | Response {
  if (text === null) return oauthError('invalid_request', 'the request body is too large');
  const { params, repeated } = parseParams(text);
  // RFC 8707 lets resource repeat; this issuer serves exactly one resource.
  if (repeated.has('resource')) return oauthError('invalid_target', `this issuer only serves ${c.resource}`);
  const dup = known.find((k) => repeated.has(k));
  return dup ? oauthError('invalid_request', `${dup} must not be repeated`) : params;
}

export async function token(c: Ctx): Promise<Response> {
  if (mediaType(c.request) !== 'application/x-www-form-urlencoded') return oauthError('invalid_request', 'use application/x-www-form-urlencoded');
  if (await rateLimited(c, 'token')) return oauthError('temporarily_unavailable', 'too many requests', 429);
  const form = controlForm(c, await readBody(c.request, LIMITS.controlBody), ['grant_type', 'code', 'code_verifier', 'redirect_uri', 'refresh_token', 'scope', 'client_id', 'client_secret']);
  if (form instanceof Response) return form;
  const auth = await authenticateClient(c, form);
  if (auth instanceof Response) return auth;
  const resource = form.get('resource') || undefined;
  if (resource !== undefined && !resourceMatches(resource, c.origin, c.rp)) return oauthError('invalid_target', `this issuer only serves ${c.resource}`);

  const grantType = form.get('grant_type');
  if (grantType === 'authorization_code') return exchangeCode(c, form, auth);
  if (grantType === 'refresh_token') return refreshGrant(c, form, auth);
  return oauthError('unsupported_grant_type', 'supported: authorization_code, refresh_token');
}

async function exchangeCode(c: Ctx, form: Map<string, string>, auth: ClientAuth): Promise<Response> {
  const code = form.get('code') ?? '';
  const verifier = form.get('code_verifier') ?? '';
  const redirectUri = form.get('redirect_uri') ?? '';
  if (!/^[A-Za-z0-9_-]{43}$/.test(code)) return invalidGrant();
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return oauthError('invalid_request', 'code_verifier must be 43-128 unreserved characters');
  const t0 = now();
  const stub = stateStub(c.env);
  const idx = await hmacHex(c.cfg.tokenKey, 'code-index', code);
  // Everything the presenter claims (issuer, client, redirect URI, PKCE) must match the issuing context
  // before the code is read, consumed or used to revoke anything.
  const bind = await codeBinding(c, auth.clientId, redirectUri, b64u(await sha256(verifier)));
  const row = await stub.getCode(idx, t0);
  if (!row || row.bind === null || !timingSafeEqual(new TextEncoder().encode(row.bind), new TextEncoder().encode(bind))) return invalidGrant();
  if (row.payload === null) {
    // A matching second presentation of a consumed code: revoke what the first one produced.
    await stub.consumeCode(idx, auth.clientId, bind, t0, null, null);
    return invalidGrant();
  }
  const p = codeClaims(await unseal(await codePayloadKey(c.cfg.tokenKey, code), 'code', row.payload, LIMITS.code), { iss: c.issuer, aud: c.resource, now: t0 });
  if (!p || p.cid !== auth.clientId || p.am !== auth.method || p.ru !== redirectUri) return invalidGrant();

  const g: GrantBase = { aud: c.resource, sub: p.sub, cid: p.cid, am: p.am, gid: p.gid, up: p.up };
  const grantExp = t0 + TTL.grant;
  const access = await accessToken(c, g, grantExp);
  const refresh = p.rf ? await refreshToken(c, g, 1, grantExp) : null;
  const result = await stub.consumeCode(idx, auth.clientId, bind, t0,
    { id: g.gid, refreshHash: refresh ? await sha256Hex(refresh) : null, refreshExp: t0 + TTL.refreshIdle, grantExp },
    auth.kind === 'dcr' ? grantExp : null);
  return result === 'ok' ? tokenResponse(access, refresh) : invalidGrant();
}

async function refreshGrant(c: Ctx, form: Map<string, string>, auth: ClientAuth): Promise<Response> {
  const presented = form.get('refresh_token') ?? '';
  const t0 = now();
  const r = refreshClaims(await unseal(await purposeKey(c.cfg.tokenKey, 'refresh'), 'refresh', presented, LIMITS.token), { iss: c.issuer, aud: c.resource, now: t0 });
  if (!r || r.cid !== auth.clientId || r.am !== auth.method) return invalidGrant();
  const scope = form.get('scope') || undefined;
  if (scope !== undefined && (!scopeOk(scope) || !scope.split(' ').includes('mcp:access'))) return oauthError('invalid_scope', 'scope may only repeat mcp:access');

  const g: GrantBase = { aud: c.resource, sub: r.sub, cid: r.cid, am: r.am, gid: r.gid, up: r.up };
  // RFC 9700 §4.14.2: public clients always rotate; no grace window for a superseded token.
  const rotate = auth.method === 'none' || ROTATE_CONFIDENTIAL_REFRESH;
  const next = rotate ? await refreshToken(c, g, r.gen + 1, r.exp) : presented;
  const result = await stateStub(c.env).refresh(g.gid, g.cid, await sha256Hex(presented), r.gen, rotate ? await sha256Hex(next) : null, t0 + TTL.refreshIdle, t0);
  if (result !== 'ok') return invalidGrant(result === 'replay' ? 'refresh token reuse detected; the grant was revoked' : undefined);
  return tokenResponse(await accessToken(c, g, r.exp), next);
}

// ---------------------------------------------------------------- revocation (RFC 7009)

export async function revoke(c: Ctx): Promise<Response> {
  if (mediaType(c.request) !== 'application/x-www-form-urlencoded') return oauthError('invalid_request', 'use application/x-www-form-urlencoded');
  if (await rateLimited(c, 'revoke')) return oauthError('temporarily_unavailable', 'too many requests', 429);
  const form = controlForm(c, await readBody(c.request, LIMITS.controlBody), ['token', 'token_type_hint', 'client_id', 'client_secret']);
  if (form instanceof Response) return form;
  const auth = await authenticateClient(c, form);
  if (auth instanceof Response) return auth;
  const tok = form.get('token');
  if (!tok) return oauthError('invalid_request', 'token is required');

  const e = { iss: c.issuer, aud: c.resource, now: now() };
  const r = refreshClaims(await unseal(await purposeKey(c.cfg.tokenKey, 'refresh'), 'refresh', tok, LIMITS.token), e);
  if (r && r.cid === auth.clientId) {
    await stateStub(c.env).revokeGrant(r.gid, auth.clientId);
    return new Response(null, { status: 200, headers: NO_STORE });
  }
  const a = accessClaims(await unseal(await purposeKey(c.cfg.tokenKey, 'access'), 'access', tok, LIMITS.token), e);
  if (a && a.cid === auth.clientId) {
    // Access tokens are stateless and expire within TTL.access; RFC 7009 §2.2.1.
    return oauthError('unsupported_token_type', 'access tokens cannot be revoked individually; revoke the refresh token');
  }
  // Unknown, expired or someone else's token: same answer as success, so nothing leaks.
  return new Response(null, { status: 200, headers: NO_STORE });
}

// ---------------------------------------------------------------- dynamic client registration (RFC 7591)

export async function register(c: Ctx): Promise<Response> {
  if (mediaType(c.request) !== 'application/json') return oauthError('invalid_client_metadata', 'use application/json');
  if (await rateLimited(c, 'register')) return oauthError('temporarily_unavailable', 'too many requests', 429);
  const text = await readBody(c.request, LIMITS.controlBody);
  if (text === null) return oauthError('invalid_client_metadata', 'request too large', 413);
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return oauthError('invalid_client_metadata', 'invalid JSON');
  }
  const req = parseDcrRequest(body);
  if (!req.ok) return oauthError(req.error, req.description);
  const { redirectUris, authMethod, refresh, name } = req.value;

  const t0 = now();
  const id = randomToken(16);
  const secret = authMethod === 'none' ? null : randomToken(32);
  const info: ClientInfo = { id, kind: 'dcr', issuer: c.issuer, redirectUris, authMethod, refresh, name };
  const source = (await hmacHex(c.cfg.tokenKey, 'source', sourcePrefix(clientIp(c)))).slice(0, 32);
  await stateStub(c.env).registerClient(id, JSON.stringify(info), secret ? await sha256Hex(secret) : null, t0 + TTL.dcrUnused, t0, source, LIMITS.pending);
  return json(
    {
      client_id: id,
      client_id_issued_at: t0,
      // The secret itself never expires (RFC 7591 §3.2.1: 0). The registration is deleted if it stays
      // unused; then the client must register again (see README).
      ...(secret ? { client_secret: secret, client_secret_expires_at: 0 } : {}),
      redirect_uris: redirectUris,
      token_endpoint_auth_method: authMethod,
      grant_types: refresh ? ['authorization_code', 'refresh_token'] : ['authorization_code'],
      response_types: ['code'],
      ...(name ? { client_name: name } : {}),
    },
    201,
  );
}
