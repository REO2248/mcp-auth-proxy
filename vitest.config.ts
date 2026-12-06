import { gzipSync } from 'node:zlib';
import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: './wrangler.jsonc' },
      miniflare: {
        // Fictitious test-only values.
        bindings: {
          TOKEN_KEY: 'dGVzdC1vbmx5LWtleS1ub3QtZm9yLXByb2R1Y3Rpb24',
          ADMIN_SECRET: 'test-admin-secret-0123456789abcdefghijklmnopqrstuv',
        },
        // Unmocked fetches land here instead of the Internet. Only a fixed gzip fixture is served, so
        // the real workerd fetch path (header parsing, content decoding) is exercised offline.
        outboundService: (request: Request) => {
          if (new URL(request.url).hostname === 'gzip.upstream-fixture.net') {
            const body = gzipSync(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { compressed: true } }));
            return new Response(body, { headers: { 'content-type': 'application/json', 'content-encoding': 'gzip' } });
          }
          return new Response('no network in tests', { status: 599 });
        },
      },
    }),
  ],
  test: { include: ['test/**/*.test.ts'] },
});
