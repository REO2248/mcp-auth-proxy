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
          ADMIN_SECRET: 'test-admin-secret-0123456789abcdefghijkl',
        },
      },
    }),
  ],
  test: { include: ['test/**/*.test.ts'] },
});
