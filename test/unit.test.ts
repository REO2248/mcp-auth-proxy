import { CompactEncrypt } from 'jose';
import { describe, expect, it } from 'vitest';
import { isCimdClientId, isValidRedirectUri, parseCimdDocument, parseDcrRequest } from '../src/clients';
import { loadConfig } from '../src/config';
import { pkceMatches, purposeKey, seal, unseal } from '../src/crypto';
import { checkHeaders, checkPublicHttpsUrl } from '../src/net';
import { issuerFor, parseRoute, rawTarget, resourceMatches } from '../src/resource';
import { accessSubject } from '../src/oauth';

const O = 'https://gw.example.workers.dev';

describe('routing and canonical resources', () => {
  it('maps resources one-to-one to issuers and endpoints', () => {
    expect(parseRoute('/mcp')).toEqual({ kind: 'mcp', rp: '/mcp' });
    expect(parseRoute('/mcp/t3')).toEqual({ kind: 'mcp', rp: '/mcp/t3' });
    expect(parseRoute('/mcp/a/b/c/d')).toEqual({ kind: 'mcp', rp: '/mcp/a/b/c/d' });
    expect(parseRoute('/authorize/mcp/t3')).toEqual({ kind: 'oauth', endpoint: 'authorize', rp: '/mcp/t3' });
    expect(parseRoute('/token/mcp')).toEqual({ kind: 'oauth', endpoint: 'token', rp: '/mcp' });
    expect(parseRoute('/.well-known/oauth-protected-resource/mcp/t3')).toEqual({ kind: 'prm', rp: '/mcp/t3' });
    expect(parseRoute('/.well-known/oauth-protected-resource')).toEqual({ kind: 'prm', rp: '/mcp' });
    expect(parseRoute('/.well-known/oauth-authorization-server')).toEqual({ kind: 'asm', rp: '/mcp' });
    expect(parseRoute('/.well-known/oauth-authorization-server/oauth/mcp/t3')).toEqual({ kind: 'asm', rp: '/mcp/t3' });
    expect(issuerFor(O, '/mcp')).toBe(O);
    expect(issuerFor(O, '/mcp/t3')).toBe(`${O}/oauth/mcp/t3`);
  });

  it.each([
    '/mcpfoo', '/mcp/', '/mcp//x', '/mcp/../x', '/mcp/./x', '/mcp/%2e%2e', '/mcp/a%2Fb', '/mcp/a%252Fb', '/mcp\\x', '/MCP',
    '/mcp/a/b/c/d/e', `/mcp/${'a'.repeat(65)}`, '/mcp/a.b', '/authorize', '/authorize/mcp/', '/oauth/mcp/t3/authorize',
    '/.well-known/oauth-authorization-server/oauth/mcp', '/.well-known/oauth-authorization-server/mcp', '/.well-known/openid-configuration',
  ])('rejects ambiguous or unknown path %s', (p) => {
    expect(parseRoute(p).kind).toBe('none');
  });

  it('reads the raw path before URL normalisation', () => {
    expect(rawTarget('https://h/mcp/../x?a=1')).toEqual({ path: '/mcp/../x', query: 'a=1' });
    expect(rawTarget('https://h')).toEqual({ path: '/', query: null });
  });

  it('matches resource indicators exactly (scheme/host case-folded only)', () => {
    expect(resourceMatches(`${O}/mcp/t3`, O, '/mcp/t3')).toBe(true);
    expect(resourceMatches('HTTPS://GW.example.workers.dev/mcp/t3', O, '/mcp/t3')).toBe(true);
    expect(resourceMatches('https://127.0.0.1:8799/mcp', 'https://127.0.0.1:8799', '/mcp')).toBe(true); // wrangler dev
    expect(resourceMatches('https://127.0.0.1/mcp', 'https://127.0.0.1:8799', '/mcp')).toBe(false);
    for (const bad of [`${O}/mcp/T3`, `${O}/mcp/t3/`, `${O}/mcp`, `${O}:443/mcp/t3`, `${O}/mcp/t3?x=1`, `${O}/mcp/t3#f`, `http://gw.example.workers.dev/mcp/t3`, `https://u@gw.example.workers.dev/mcp/t3`, 'https://other.example/mcp/t3']) {
      expect(resourceMatches(bad, O, '/mcp/t3'), bad).toBe(false);
    }
  });
});

describe('egress URL and header validation', () => {
  it('accepts public https names only', () => {
    expect(checkPublicHttpsUrl('https://api.example.net/mcp?team=a', 'gw.example.workers.dev')?.href).toBe('https://api.example.net/mcp?team=a');
    for (const bad of [
      'http://api.example.net/mcp', 'https://127.0.0.1/', 'https://0x7f000001/', 'https://2130706433/', 'https://[::1]/', 'https://localhost/',
      'https://a.localhost/', 'https://printer.local/', 'https://svc.internal/', 'https://x.home.arpa/', 'https://intranet/', 'https://api.example.net:8443/',
      'https://user:pw@api.example.net/', 'https://api.example.net/#x', 'https://api.example.net/a\\b', 'https://api.example.net./',
      'https://gw.example.workers.dev/mcp', 'https://1.1.1.1/', 'https://169.254.169.254/latest', ' https://api.example.net/',
    ]) {
      expect(checkPublicHttpsUrl(bad, 'gw.example.workers.dev'), bad).toBeNull();
    }
  });

  it('applies the optional host allowlist on DNS label boundaries', () => {
    expect(checkPublicHttpsUrl('https://a.example.net/', 'gw', ['.example.net'])).not.toBeNull();
    expect(checkPublicHttpsUrl('https://example.net/', 'gw', ['example.net'])).not.toBeNull();
    expect(checkPublicHttpsUrl('https://evilexample.net/', 'gw', ['example.net', '.example.net'])).toBeNull();
  });

  it('validates upstream headers', () => {
    expect(checkHeaders([{ name: 'Authorization', value: 'Bearer x' }, { name: 'CF-Access-Client-Id', value: 'id' }])).toEqual([
      { name: 'authorization', value: 'Bearer x' }, { name: 'cf-access-client-id', value: 'id' },
    ]);
    const bad: Array<[string, string]> = [
      ['host', 'x'], ['Cookie', 'a=b'], ['content-type', 'x'], ['mcp-session-id', 'x'], ['x-forwarded-for', 'x'], ['cf-connecting-ip', 'x'],
      ['sec-fetch-site', 'x'], ['proxy-authorization', 'x'], ['transfer-encoding', 'x'], ['bad name', 'x'], ['x-a', 'a\r\nb'], ['x-a', ' lead'], ['x-a', ''], ['x-a', 'ü'],
    ];
    for (const [name, value] of bad) expect(typeof checkHeaders([{ name, value }]), `${name}`).toBe('string');
    expect(typeof checkHeaders([{ name: 'X-A', value: '1' }, { name: 'x-a', value: '2' }])).toBe('string');
    expect(typeof checkHeaders(Array.from({ length: 9 }, (_, i) => ({ name: `x-${i}`, value: 'v' })))).toBe('string');
  });
});

describe('tokens and PKCE', () => {
  const master = new Uint8Array(32).fill(7);

  it('RFC 7636 appendix B vector', async () => {
    expect(await pkceMatches('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk', 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')).toBe(true);
    expect(await pkceMatches('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl', 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')).toBe(false);
  });

  it('round-trips and rejects tampering, wrong purpose, wrong key and foreign headers', async () => {
    const k = await purposeKey(master, 'access');
    const t = await seal(k, 'access', { a: 1 });
    expect((await unseal(k, 'access', t, 12288))?.['a']).toBe(1);
    const parts = t.split('.');
    const flip = (s: string) => (s[5] === 'A' ? `${s.slice(0, 5)}B${s.slice(6)}` : `${s.slice(0, 5)}A${s.slice(6)}`);
    expect(await unseal(k, 'access', [parts[0], '', parts[2], flip(parts[3]!), parts[4]].join('.'), 12288)).toBeNull();
    expect(await unseal(await purposeKey(master, 'refresh'), 'refresh', t, 12288)).toBeNull();
    expect(await unseal(k, 'refresh', t, 12288)).toBeNull();
    expect(await unseal(await purposeKey(new Uint8Array(32).fill(8), 'access'), 'access', t, 12288)).toBeNull();
    expect(await unseal(k, 'access', t, 10)).toBeNull();
    const withKid = await new CompactEncrypt(new TextEncoder().encode(JSON.stringify({ v: 1, p: 'access' })))
      .setProtectedHeader({ alg: 'dir', enc: 'A256GCM', typ: 'mcpap-access+jwe', kid: 'x' }).encrypt(k);
    expect(await unseal(k, 'access', withKid, 12288)).toBeNull();
    const wrongPurposeClaim = await new CompactEncrypt(new TextEncoder().encode(JSON.stringify({ v: 1, p: 'refresh' })))
      .setProtectedHeader({ alg: 'dir', enc: 'A256GCM', typ: 'mcpap-access+jwe' }).encrypt(k);
    expect(await unseal(k, 'access', wrongPurposeClaim, 12288)).toBeNull();
  });

  it('derives distinct keys per purpose', async () => {
    expect(await purposeKey(master, 'access')).not.toEqual(await purposeKey(master, 'refresh'));
  });
});

describe('client metadata', () => {
  it('validates redirect URIs for web clients', () => {
    expect(isValidRedirectUri('https://chatgpt.com/connector_platform_oauth_redirect')).toBe(true);
    expect(isValidRedirectUri('https://oauth-redirect.googleusercontent.com/r/project-id')).toBe(true);
    for (const bad of ['http://localhost:3000/cb', 'http://127.0.0.1/cb', 'com.example:/cb', 'https://a.example/cb#f', 'https://u:p@a.example/cb', 'https://a.example/cb?code=1', 'https://a.example/cb?state=x']) {
      expect(isValidRedirectUri(bad), bad).toBe(false);
    }
  });

  it('accepts DCR requests with the supported subset and refuses bad ones', () => {
    const ok = parseDcrRequest({ redirect_uris: ['https://a.example/cb'], grant_types: ['authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:device_code'] });
    expect(ok.ok && ok.value).toEqual({ redirectUris: ['https://a.example/cb'], authMethod: 'client_secret_basic', refresh: true, name: null });
    expect(parseDcrRequest({ redirect_uris: ['https://a.example/cb'], grant_types: ['refresh_token'] }).ok).toBe(false);
    expect(parseDcrRequest({ redirect_uris: ['https://a.example/cb'], grant_types: [] }).ok).toBe(false);
    expect(parseDcrRequest({ redirect_uris: ['https://a.example/cb'], token_endpoint_auth_method: 'private_key_jwt' }).ok).toBe(false);
    expect(parseDcrRequest({ redirect_uris: ['http://localhost/cb'] }).ok).toBe(false);
    expect(parseDcrRequest({ redirect_uris: [] }).ok).toBe(false);
    expect(parseDcrRequest({ redirect_uris: ['https://a.example/cb'], response_types: ['token'] }).ok).toBe(false);
  });

  it('accepts a ChatGPT-shaped CIMD document as a public client', () => {
    const id = 'https://chatgpt.com/oauth/client.json';
    const r = parseCimdDocument(id, {
      client_id: id, redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect'], token_endpoint_auth_method: 'private_key_jwt',
      token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'], grant_types: ['authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:jwt-bearer'],
      response_types: ['code'], client_name: 'ChatGPT', logo_uri: 'https://example.net/logo.png',
    });
    expect(r.ok && r.value).toMatchObject({ authMethod: 'none', refresh: true, kind: 'cimd', name: 'ChatGPT' });
    expect(parseCimdDocument(id, { client_id: `${id}x`, redirect_uris: ['https://a.example/cb'] }).ok).toBe(false);
    expect(parseCimdDocument(id, { client_id: id, redirect_uris: ['https://a.example/cb'], token_endpoint_auth_method: 'private_key_jwt' }).ok).toBe(false);
    expect(parseCimdDocument(id, { client_id: id, redirect_uris: ['https://a.example/cb'], token_endpoint_auth_method: 'client_secret_post' }).ok).toBe(false);
    expect(isCimdClientId(id)).toBe(true);
    for (const bad of ['https://chatgpt.com', 'https://chatgpt.com/', 'https://u@chatgpt.com/x', 'https://chatgpt.com/a/../b', 'https://chatgpt.com/x#f', 'http://chatgpt.com/x']) {
      expect(isCimdClientId(bad), bad).toBe(false);
    }
  });
});

describe('configuration fails closed', () => {
  const key = 'dGVzdC1vbmx5LWtleS1ub3QtZm9yLXByb2R1Y3Rpb24';
  const admin = 'test-admin-secret-0123456789abcdefghijklmnopqrstuv';
  const ns = {} as DurableObjectNamespace<never>;
  it.each([
    [{}],
    [{ TOKEN_KEY: key, ADMIN_SECRET: 'line\nbreak' }],
    [{ TOKEN_KEY: key, ADMIN_SECRET: 'trailing newline\n' }],
    [{ TOKEN_KEY: key, AUTH_MODE: 'Access' }],
    [{ TOKEN_KEY: 'replace-with-43-char-base64url-random-value', ADMIN_SECRET: admin }],
    [{ TOKEN_KEY: key, ADMIN_SECRET: admin, AUTH_MODE: 'none' }],
    [{ TOKEN_KEY: key, ADMIN_SECRET: admin, PUBLIC_ORIGIN: 'http://x.example' }],
  ])('rejects %j', (e) => {
    expect(loadConfig({ OAUTH_STATE: ns, ...e } as never)).toBeNull();
  });
  it('accepts valid secrets and access mode without ADMIN_SECRET', () => {
    expect(loadConfig({ OAUTH_STATE: ns, TOKEN_KEY: key, ADMIN_SECRET: admin } as never)?.authMode).toBe('secret');
    expect(loadConfig({ OAUTH_STATE: ns, TOKEN_KEY: key, AUTH_MODE: 'access' } as never)?.adminSecret).toBeNull();
  });
  it('takes any ADMIN_SECRET exactly as written; empty or unset means no admin password', () => {
    const cfg = (e: Record<string, string>) => loadConfig({ OAUTH_STATE: ns, TOKEN_KEY: key, ...e } as never);
    for (const s of ['x', ' ', ' \t', 'パスワード 🔑 ', 'é', 'é', 'replace-me', key, 'a'.repeat(5000)]) {
      expect(cfg({ ADMIN_SECRET: s })).toMatchObject({ authMode: 'secret', adminSecret: s });
    }
    expect(cfg({})).toMatchObject({ authMode: 'none', adminSecret: null });
    expect(cfg({ ADMIN_SECRET: '' })).toMatchObject({ authMode: 'none', adminSecret: null });
    expect(cfg({ ADMIN_SECRET: '', AUTH_MODE: 'secret' })?.authMode).toBe('none');
    // Access never falls back to no-auth, with or without ADMIN_SECRET.
    expect(cfg({ AUTH_MODE: 'access', ADMIN_SECRET: '' })?.authMode).toBe('access');
  });
});

describe('Cloudflare Access identity', () => {
  it('requires a verified identity from ctx.access', async () => {
    const ctx = (access: unknown) => ({ access }) as unknown as ExecutionContext;
    expect(await accessSubject(ctx(undefined))).toBeNull();
    expect(await accessSubject(ctx({ getIdentity: async () => undefined }))).toBeNull();
    expect(await accessSubject(ctx({ getIdentity: async () => { throw new Error('x'); } }))).toBeNull();
    expect(await accessSubject(ctx({ getIdentity: async () => ({ email: 'a@example.com' }) }))).toBe('access:a@example.com');
  });
});
