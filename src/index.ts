import { type Env, gatewayOrigin, loadConfig } from './config';
import { headOf, json, methodNotAllowed, NO_STORE } from './http';
import { authorizationServerMetadata, authorizeGet, authorizePost, makeCtx, protectedResourceMetadata, register, revoke, token } from './oauth';
import { handleMcp } from './proxy';
import { parseRoute, rawTarget } from './resource';
import { homePage } from './ui';

export { OAuthState } from './state';

const notFound = () => new Response('Not Found', { status: 404, headers: { 'content-type': 'text/plain', ...NO_STORE } });

async function route(request: Request, env: Env, exec: ExecutionContext): Promise<Response> {
  const { path, query } = rawTarget(request.url);
  const r = parseRoute(path);
  const method = request.method;
  const cfg = loadConfig(env);

  if (r.kind === 'health') {
    if (method !== 'GET' && method !== 'HEAD') return methodNotAllowed('GET, HEAD');
    return headOf(new Response(cfg ? 'ok' : 'misconfigured', { status: cfg ? 200 : 503, headers: { 'content-type': 'text/plain', ...NO_STORE } }), method);
  }
  if (r.kind === 'none') return notFound();
  // Fail closed: without valid secrets nothing but the health check answers.
  if (!cfg) return json({ error: 'server_misconfigured', error_description: 'TOKEN_KEY / ADMIN_SECRET are missing or invalid' }, 503);
  const origin = gatewayOrigin(request, cfg);
  if (!origin) return new Response('Misdirected Request', { status: 421, headers: NO_STORE });

  switch (r.kind) {
    case 'home':
      if (method !== 'GET' && method !== 'HEAD') return methodNotAllowed('GET, HEAD');
      return headOf(homePage(origin), method);
    case 'mcp':
      return handleMcp(request, cfg, origin, r.rp);
    case 'prm':
    case 'asm': {
      if (method !== 'GET' && method !== 'HEAD') return methodNotAllowed('GET, HEAD');
      if (query !== null) return notFound();
      const c = makeCtx(request, env, exec, cfg, origin, r.rp);
      return headOf(r.kind === 'prm' ? protectedResourceMetadata(c) : authorizationServerMetadata(c), method);
    }
    case 'oauth': {
      const c = makeCtx(request, env, exec, cfg, origin, r.rp);
      if (r.endpoint === 'authorize') {
        if (method === 'GET') return authorizeGet(c);
        if (method === 'POST' && query === null) return authorizePost(c);
        return methodNotAllowed('GET, POST');
      }
      if (method !== 'POST') return methodNotAllowed('POST');
      if (query !== null) return json({ error: 'invalid_request', error_description: 'parameters must be sent in the body' }, 400);
      if (r.endpoint === 'token') return token(c);
      if (r.endpoint === 'register') return register(c);
      return revoke(c);
    }
  }
}

export default {
  async fetch(request: Request, env: Env, exec: ExecutionContext): Promise<Response> {
    try {
      return await route(request, env, exec);
    } catch {
      // No details: exception messages may contain URLs or credentials.
      return json({ error: 'server_error', error_description: 'internal error' }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
