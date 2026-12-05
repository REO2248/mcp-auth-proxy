import { type ClientInfo, type AuthMethod, isCimdClientId, isValidRedirectUri, parseDcrRequest, resolveCimdClient } from './clients';
import { type Config, type Env, LIMITS, ROTATE_CONFIDENTIAL_REFRESH, TTL } from './config';
import { codePayloadKey, hmacHex, pkceMatches, purposeKey, randomToken, seal, secretEquals, sha256Hex, timingSafeEqual, unseal } from './crypto';
import { NO_STORE, getCookie, json, mediaType, oauthError, parseForm, readBody } from './http';
import { type Upstream, checkHeaders, checkPublicHttpsUrl } from './net';
import { endpointUrl, issuerFor, rawTarget, resourceMatches } from './resource';
import { stateStub } from './state';
import { consentPage, messagePage } from './ui';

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

/** Optional Workers Rate Limiting binding: approximate, per Cloudflare location, keyed by HMAC(IP). */
async function rateLimited(c: Ctx, purpose: string): Promise<boolean> {
  if (!c.env.RATE_LIMITER) return false;
  const ip = c.request.headers.get('cf-connecting-ip') ?? 'unknown';
  const key = await hmacHex(c.cfg.tokenKey, 'rate', `${purpose}|${ip}`);
  return !(await c.env.RATE_LIMITER.limit({ key })).success;
}

const str = (o: Record<string, unknown>, k: string): string | null => (typeof o[k] === 'string' ? (o[k] as string) : null);
const num = (o: Record<string, unknown>, k: string): number | null => (Number.isSafeInteger(o[k]) ? (o[k] as number) : null);

/** Appends response parameters without re-serialising the registered redirect URI. */
function callback(redirectUri: string, params: Record<string, string | null>): Response {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== null) q.set(k, v);
  const location = `${redirectUri}${redirectUri.includes('?') ? '&' : '?'}${q}`;
  return new Response(null, { status: 303, headers: { location, ...NO_STORE } });
}

async function loadDcrClient(c: Ctx, clientId: string): Promise<{ info: ClientInfo; secretHash: string | null } | null> {
  if (!/^[A-Za-z0-9_-]{22}$/.test(clientId)) return null;
  const row = await stateStub(c.env).getClient(clientId, now());
  if (!row) return null;
  const info = JSON.parse(row.record) as ClientInfo;
  return info.issuer === c.issuer ? { info, secretHash: row.secretHash } : null;
}

export async function accessSubject(exec: ExecutionContext): Promise<string | null> {
  const id = await exec.access?.getIdentity().catch(() => undefined);
  const s = id?.user_uuid ?? id?.email;
  return typeof s === 'string' && s.length > 0 ? `access:${s}` : null;
}

// ---------------------------------------------------------------- authorization transaction

/** Short-lived, encrypted and authenticated consent transaction, bound to a per-transaction CSRF cookie. */
interface Tx {
  iss: string;
  cid: string;
  ru: string;
  cc: string;
  st: string | null;
  tid: string;
  csrf: string;
  exp: number;
  client: ClientInfo | null;
  sub: string | null;
}

async function sealTx(c: Ctx, tx: Tx): Promise<string> {
  return seal(await purposeKey(c.cfg.tokenKey, 'tx'), 'tx', { ...tx });
}

async function openTx(c: Ctx, token: string | undefined): Promise<Tx | null> {
  if (!token) return null;
  const t = await unseal(await purposeKey(c.cfg.tokenKey, 'tx'), 'tx', token, LIMITS.tx);
  if (!t) return null;
  const exp = num(t, 'exp');
  if (str(t, 'iss') !== c.issuer || exp === null || exp <= now()) return null;
  return t as unknown as Tx;
}

const cookieName = (tx: Tx) => `mcpap_tx_${tx.tid}`;
const cookiePath = (c: Ctx) => new URL(endpointUrl(c.origin, 'authorize', c.rp)).pathname;
const setCookie = (c: Ctx, tx: Tx) => `${cookieName(tx)}=${tx.csrf}; Path=${cookiePath(c)}; Max-Age=${TTL.tx}; HttpOnly; Secure; SameSite=Lax`;
const clearCookie = (c: Ctx, tx: Tx) => `${cookieName(tx)}=; Path=${cookiePath(c)}; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;

function local(message: string, status = 400): Response {
  return messagePage('認可できません', message, status);
}

async function renderConsent(c: Ctx, tx: Tx, error?: string, status = 200): Promise<Response> {
  const res = consentPage({
    tx: await sealTx(c, tx),
    action: endpointUrl(c.origin, 'authorize', c.rp),
    resource: c.resource,
    clientId: tx.cid,
    clientName: tx.client?.name ?? null,
    verified: tx.client !== null,
    redirectUri: tx.ru,
    askSecret: c.cfg.authMode === 'secret' && tx.sub === null,
    askUpstream: tx.client !== null,
    ...(error ? { error } : {}),
  });
  return status === 200 ? res : new Response(res.body, { status, headers: res.headers });
}

/** GET /authorize: syntax and registration checks only. Unknown CIMD documents are fetched after admin auth. */
export async function authorizeGet(c: Ctx): Promise<Response> {
  const params = parseForm(rawTarget(c.request.url).query ?? '');
  if (!params) return local('同じパラメーターが複数回指定されています。');
  const clientId = params.get('client_id') ?? '';
  const redirectUri = params.get('redirect_uri') ?? '';
  if (!clientId || clientId.length > 2048) return local('client_id がありません。');
  if (!isValidRedirectUri(redirectUri)) return local('redirect_uri がないか、https のリダイレクト URI として不正です。');

  let client: ClientInfo | null = null;
  if (!isCimdClientId(clientId)) {
    const reg = await loadDcrClient(c, clientId);
    if (!reg) return local('このクライアントはこの認可サーバーに登録されていないか、登録の期限が切れています。クライアントから接続をやり直してください。');
    if (!reg.info.redirectUris.includes(redirectUri)) return local('redirect_uri が登録内容と一致しません。');
    client = { ...reg.info, redirectUris: [redirectUri] }; // the tx carries only the verified URI
  }

  const rawState = params.get('state') ?? null;
  const state = rawState !== null && rawState.length <= 1024 ? rawState : null;
  // Errors go back to the client only once its redirect URI is known to be registered for it.
  const fail = (error: string, description: string) =>
    client ? callback(redirectUri, { error, error_description: description, state, iss: c.issuer }) : local(description);

  if (rawState !== null && state === null) return fail('invalid_request', 'state is too long');
  if (params.get('response_type') !== 'code') return fail('unsupported_response_type', 'response_type must be code');
  const mode = params.get('response_mode');
  if (mode !== undefined && mode !== 'query') return fail('invalid_request', 'only response_mode=query is supported');
  if (params.get('code_challenge_method') !== 'S256') return fail('invalid_request', 'PKCE with code_challenge_method=S256 is required');
  const challenge = params.get('code_challenge') ?? '';
  if (!/^[A-Za-z0-9_-]{43}$/.test(challenge)) return fail('invalid_request', 'code_challenge must be a base64url SHA-256 value');
  const resource = params.get('resource');
  if (resource !== undefined && !resourceMatches(resource, c.origin, c.rp)) return fail('invalid_target', `this authorization server only issues tokens for ${c.resource}`);
  if (!scopeOk(params.get('scope'))) return fail('invalid_scope', 'supported scopes: mcp:access offline_access');

  const tx: Tx = { iss: c.issuer, cid: clientId, ru: redirectUri, cc: challenge, st: state, tid: randomToken(16), csrf: randomToken(32), exp: now() + TTL.tx, client, sub: null };
  const res = await renderConsent(c, tx);
  res.headers.append('set-cookie', setCookie(c, tx));
  return res;
}

/** Builds the upstream from the consent form. Values are never echoed back into HTML. */
function upstreamFromForm(form: Map<string, string>, c: Ctx): Upstream | string {
  const v = (k: string) => (form.get(k) ?? '').trim();
  const url = checkPublicHttpsUrl(v('upstream_url'), new URL(c.origin).hostname, c.cfg.upstreamAllowlist);
  if (!url) return '上流 URL は、公開 DNS 名を持つ https://（ポート 443）の URL を指定してください。IP アドレス、localhost、内部用ドメイン、このプロキシ自身は指定できません。';
  const headers: Upstream['headers'] = [];
  if (v('bearer_token')) headers.push({ name: 'authorization', value: `Bearer ${v('bearer_token')}` });
  if (v('basic_user') || v('basic_pass')) {
    if (v('basic_user').includes(':')) return 'Basic 認証のユーザー名に「:」は使えません。';
    const bytes = new TextEncoder().encode(`${v('basic_user')}:${v('basic_pass')}`);
    headers.push({ name: 'authorization', value: `Basic ${btoa(String.fromCharCode(...bytes))}` });
  }
  if (!!v('cf_client_id') !== !!v('cf_client_secret')) return 'CF-Access-Client-Id と CF-Access-Client-Secret は両方入力してください。';
  if (v('cf_client_id')) {
    headers.push({ name: 'cf-access-client-id', value: v('cf_client_id') }, { name: 'cf-access-client-secret', value: v('cf_client_secret') });
  }
  for (let i = 1; i <= 4; i++) {
    const name = v(`h${i}_name`);
    const value = v(`h${i}_value`);
    if (!name && !value) continue;
    if (!name || !value) return `カスタムヘッダー ${i} の名前と値を両方入力してください。`;
    headers.push({ name, value });
  }
  const checked = checkHeaders(headers);
  if (typeof checked === 'string') return `上流ヘッダーが不正です: ${checked}`;
  const up = { url: url.href, headers: checked };
  return JSON.stringify(up).length > LIMITS.upstreamJson ? '上流 URL とヘッダーの合計が大きすぎます。' : up;
}

/** POST /authorize: verify (CIMD, after admin auth), authorize (issue code) or cancel. */
export async function authorizePost(c: Ctx): Promise<Response> {
  const origin = c.request.headers.get('origin');
  if (origin !== null && origin !== c.origin) return local('別のサイトからの送信は受け付けません。', 403);
  if (mediaType(c.request) !== 'application/x-www-form-urlencoded') return local('フォーム以外の送信は受け付けません。', 415);
  if (await rateLimited(c, 'authorize')) return local('試行回数が多すぎます。しばらく待ってから再度お試しください。', 429);
  const text = await readBody(c.request, LIMITS.consentBody);
  const form = text === null ? null : parseForm(text);
  if (!form) return local('送信内容が不正です。');
  const tx = await openTx(c, form.get('tx'));
  if (!tx) return local('認可要求の期限が切れたか、不正です。クライアントから接続をやり直してください。');
  const cookie = getCookie(c.request, cookieName(tx));
  if (!cookie || !(await secretEquals(cookie, tx.csrf))) return local('このブラウザで開始した認可要求ではありません（Cookie を確認してください）。', 403);

  const action = form.get('action');
  if (action === 'cancel') {
    const res = tx.client
      ? callback(tx.ru, { error: 'access_denied', error_description: 'the user denied the request', state: tx.st, iss: c.issuer })
      : messagePage('キャンセルしました', '認可要求をキャンセルしました。このページを閉じてください。', 200);
    res.headers.append('set-cookie', clearCookie(c, tx));
    return res;
  }

  let sub = tx.sub;
  if (c.cfg.authMode === 'access') {
    sub = await accessSubject(c.exec);
    if (!sub) return local('Cloudflare Access による認証が必要です。', 403);
  } else if (sub === null) {
    if (!(await secretEquals(form.get('admin_secret') ?? '', c.cfg.adminSecret!))) {
      return renderConsent(c, tx, '管理用シークレットが違います。', 401);
    }
    sub = 'admin';
  }

  if (action === 'verify' && tx.client === null) {
    const r = await resolveCimdClient(tx.cid, tx.ru, new URL(c.origin).hostname);
    // No redirect: the callback is not trusted until the document vouches for it.
    if (!r.ok) return local(`クライアントを検証できませんでした: ${r.description}`);
    return renderConsent(c, { ...tx, client: { ...r.value, redirectUris: [tx.ru] }, sub });
  }
  if (action !== 'authorize' || tx.client === null) return local('不正な操作です。');

  const up = upstreamFromForm(form, c);
  if (typeof up === 'string') return renderConsent(c, { ...tx, sub }, up, 400);

  const t = now();
  const code = randomToken(32);
  const grantId = randomToken(16);
  const payload = {
    iss: c.issuer, aud: c.resource, cid: tx.cid, am: tx.client.authMethod, kind: tx.client.kind, rf: tx.client.refresh,
    ru: tx.ru, cc: tx.cc, sub, gid: grantId, up, exp: t + TTL.code,
  };
  const sealed = await seal(await codePayloadKey(c.cfg.tokenKey, code), 'code', payload);
  const idx = await hmacHex(c.cfg.tokenKey, 'code-index', code);
  if (!(await stateStub(c.env).issueCode(tx.tid, tx.exp, idx, grantId, tx.cid, sealed, t + TTL.code, t))) {
    return local('この認可要求は既に使用されています。', 409);
  }
  const res = callback(tx.ru, { code, state: tx.st, iss: c.issuer });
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
  if (!reg) return invalid('unknown or expired client');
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
  const t = now();
  const exp = Math.min(t + TTL.access, grantExp);
  const token = await seal(await purposeKey(c.cfg.tokenKey, 'access'), 'access', {
    iss: c.issuer, aud: g.aud, sub: g.sub, cid: g.cid, gid: g.gid, jti: randomToken(16), scp: ['mcp:access'], iat: t, exp, up: g.up,
  });
  return { token, expiresIn: exp - t };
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

function grantBase(o: Record<string, unknown>): GrantBase | null {
  const aud = str(o, 'aud'), sub = str(o, 'sub'), cid = str(o, 'cid'), am = str(o, 'am'), gid = str(o, 'gid');
  const up = o['up'] as Upstream | undefined;
  if (!aud || !sub || !cid || !am || !gid || typeof up !== 'object' || up === null) return null;
  return { aud, sub, cid, am: am as AuthMethod, gid, up };
}

export async function token(c: Ctx): Promise<Response> {
  if (mediaType(c.request) !== 'application/x-www-form-urlencoded') return oauthError('invalid_request', 'use application/x-www-form-urlencoded');
  if (await rateLimited(c, 'token')) return oauthError('temporarily_unavailable', 'too many requests', 429);
  const text = await readBody(c.request, LIMITS.controlBody);
  const form = text === null ? null : parseForm(text);
  if (!form) return oauthError('invalid_request', 'malformed, oversized or repeated parameters');
  const auth = await authenticateClient(c, form);
  if (auth instanceof Response) return auth;
  const resource = form.get('resource');
  if (resource !== undefined && !resourceMatches(resource, c.origin, c.rp)) return oauthError('invalid_target', `this issuer only serves ${c.resource}`);

  const grantType = form.get('grant_type');
  if (grantType === 'authorization_code') return exchangeCode(c, form, auth);
  if (grantType === 'refresh_token') return refreshGrant(c, form, auth);
  return oauthError('unsupported_grant_type', 'supported: authorization_code, refresh_token');
}

async function exchangeCode(c: Ctx, form: Map<string, string>, auth: ClientAuth): Promise<Response> {
  const code = form.get('code') ?? '';
  const verifier = form.get('code_verifier') ?? '';
  const redirectUri = form.get('redirect_uri');
  if (!/^[A-Za-z0-9_-]{43}$/.test(code)) return invalidGrant();
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return oauthError('invalid_request', 'code_verifier must be 43-128 unreserved characters');
  const t = now();
  const stub = stateStub(c.env);
  const idx = await hmacHex(c.cfg.tokenKey, 'code-index', code);
  const row = await stub.getCode(idx, t);
  if (!row) return invalidGrant();
  if (row.payload === null) {
    // Second presentation of a consumed code: revoke what the first one produced.
    await stub.consumeCode(idx, auth.clientId, t, null, null);
    return invalidGrant();
  }
  const p = await unseal(await codePayloadKey(c.cfg.tokenKey, code), 'code', row.payload, 16384);
  const g = p && grantBase(p);
  if (!p || !g || str(p, 'iss') !== c.issuer || g.aud !== c.resource || g.cid !== auth.clientId || g.am !== auth.method) return invalidGrant();
  if (str(p, 'ru') !== redirectUri || (num(p, 'exp') ?? 0) <= t) return invalidGrant();
  if (!(await pkceMatches(verifier, str(p, 'cc') ?? ''))) return invalidGrant('PKCE verification failed');

  const grantExp = t + TTL.grant;
  const access = await accessToken(c, g, grantExp);
  const refresh = p['rf'] === true ? await refreshToken(c, g, 1, grantExp) : null;
  const result = await stub.consumeCode(idx, auth.clientId, t,
    { id: g.gid, refreshHash: refresh ? await sha256Hex(refresh) : null, refreshExp: t + TTL.refreshIdle, grantExp },
    auth.kind === 'dcr' ? grantExp : null);
  return result === 'ok' ? tokenResponse(access, refresh) : invalidGrant();
}

async function refreshGrant(c: Ctx, form: Map<string, string>, auth: ClientAuth): Promise<Response> {
  const presented = form.get('refresh_token') ?? '';
  const r = await unseal(await purposeKey(c.cfg.tokenKey, 'refresh'), 'refresh', presented, LIMITS.token);
  const g = r && grantBase(r);
  const gen = r && num(r, 'gen');
  const grantExp = r && num(r, 'exp');
  const t = now();
  if (!r || !g || gen === null || grantExp === null || str(r, 'iss') !== c.issuer || g.aud !== c.resource) return invalidGrant();
  if (g.cid !== auth.clientId || g.am !== auth.method || grantExp <= t) return invalidGrant();
  const scope = form.get('scope');
  if (scope !== undefined && (!scopeOk(scope) || !scope.split(' ').includes('mcp:access'))) return oauthError('invalid_scope', 'scope may only repeat mcp:access');

  // RFC 9700 §4.14.2: public clients always rotate; no grace window for a superseded token.
  const rotate = auth.method === 'none' || ROTATE_CONFIDENTIAL_REFRESH;
  const next = rotate ? await refreshToken(c, g, gen + 1, grantExp) : presented;
  const result = await stateStub(c.env).refresh(g.gid, g.cid, await sha256Hex(presented), gen, rotate ? await sha256Hex(next) : null, t + TTL.refreshIdle, t);
  if (result !== 'ok') return invalidGrant(result === 'replay' ? 'refresh token reuse detected; the grant was revoked' : undefined);
  return tokenResponse(await accessToken(c, g, grantExp), next);
}

// ---------------------------------------------------------------- revocation (RFC 7009)

export async function revoke(c: Ctx): Promise<Response> {
  if (mediaType(c.request) !== 'application/x-www-form-urlencoded') return oauthError('invalid_request', 'use application/x-www-form-urlencoded');
  if (await rateLimited(c, 'revoke')) return oauthError('temporarily_unavailable', 'too many requests', 429);
  const text = await readBody(c.request, LIMITS.controlBody);
  const form = text === null ? null : parseForm(text);
  if (!form) return oauthError('invalid_request', 'malformed, oversized or repeated parameters');
  const auth = await authenticateClient(c, form);
  if (auth instanceof Response) return auth;
  const tok = form.get('token');
  if (!tok) return oauthError('invalid_request', 'token is required');

  const r = await unseal(await purposeKey(c.cfg.tokenKey, 'refresh'), 'refresh', tok, LIMITS.token);
  if (r && str(r, 'iss') === c.issuer && str(r, 'cid') === auth.clientId) {
    await stateStub(c.env).revokeGrant(str(r, 'gid') ?? '', auth.clientId);
    return new Response(null, { status: 200, headers: NO_STORE });
  }
  const a = await unseal(await purposeKey(c.cfg.tokenKey, 'access'), 'access', tok, LIMITS.token);
  if (a && str(a, 'iss') === c.issuer && str(a, 'cid') === auth.clientId) {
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

  const t = now();
  const id = randomToken(16);
  const secret = authMethod === 'none' ? null : randomToken(32);
  const expiresAt = t + TTL.dcrUnused;
  const info: ClientInfo = { id, kind: 'dcr', issuer: c.issuer, redirectUris, authMethod, refresh, name };
  const ok = await stateStub(c.env).registerClient(id, JSON.stringify(info), secret ? await sha256Hex(secret) : null, expiresAt, t, LIMITS.maxClients);
  if (!ok) return oauthError('temporarily_unavailable', 'registration capacity reached; try again later', 503);
  return json(
    {
      client_id: id,
      client_id_issued_at: t,
      ...(secret ? { client_secret: secret, client_secret_expires_at: expiresAt } : {}),
      redirect_uris: redirectUris,
      token_endpoint_auth_method: authMethod,
      grant_types: refresh ? ['authorization_code', 'refresh_token'] : ['authorization_code'],
      response_types: ['code'],
      ...(name ? { client_name: name } : {}),
    },
    201,
  );
}

