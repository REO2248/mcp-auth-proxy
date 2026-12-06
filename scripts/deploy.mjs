// @ts-check
/**
 * `npm run deploy` (also what the Deploy button and Workers Builds run): `wrangler deploy` that creates
 * TOKEN_KEY on the Worker's first provisioning only.
 *
 * - It asks `wrangler secret list` (names only, never values) about the exact Worker that the deploy
 *   targets. The Workers Builds name override is passed to both commands as `--name`, because
 *   `secret list` ignores WRANGLER_CI_OVERRIDE_NAME while `deploy` honours it.
 * - TOKEN_KEY present: a plain deploy, which keeps every existing secret. The value is never read.
 * - Worker not found, or a Worker that has never been provisioned (no TOKEN_KEY and no marker): 32 bytes
 *   from the CSPRNG go to `wrangler deploy --secrets-file` through a private temporary file that is
 *   deleted afterwards. The value never appears in arguments, logs, the repository or build output.
 * - TOKEN_KEY missing but the TOKEN_KEY_PROVISIONED marker present: the key was lost. Stop and print
 *   recovery steps; a silent new key would sign everyone out.
 * - Anything else (not signed in, no permission, network error, unexpected output, extra flags or a
 *   named environment): stop without deploying. Never treated as "not set".
 */
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const KEY = 'TOKEN_KEY';
export const MARKER = 'TOKEN_KEY_PROVISIONED';

/**
 * @typedef {{ kind: 'names', names: string[] } | { kind: 'missing-worker' } | { kind: 'unclear' }} ListResult
 * @typedef {{ action: 'deploy' | 'mark' | 'generate' } | { action: 'refuse', reason: 'lost' | 'unclear' }} Decision
 */

/** @param {ListResult} list @returns {Decision} */
export function decide(list) {
  if (list.kind === 'missing-worker') return { action: 'generate' };
  if (list.kind !== 'names') return { action: 'refuse', reason: 'unclear' };
  const has = (/** @type {string} */ n) => list.names.includes(n);
  if (has(KEY)) return { action: has(MARKER) ? 'deploy' : 'mark' };
  return has(MARKER) ? { action: 'refuse', reason: 'lost' } : { action: 'generate' };
}

/**
 * Reads `wrangler secret list --format json`. Only two answers count: a well-formed list, or wrangler's
 * own "Worker not found" error (API codes 10007/10090), read from its structured output file.
 * @param {number | null} status @param {string} stdout @param {string} outputFile @returns {ListResult}
 */
export function parseList(status, stdout, outputFile) {
  if (status === 0) {
    try {
      const v = JSON.parse(stdout);
      if (Array.isArray(v) && v.every((s) => s && typeof s === 'object' && typeof s.name === 'string')) return { kind: 'names', names: v.map((s) => s.name) };
    } catch {
      // unclear
    }
    return { kind: 'unclear' };
  }
  let entries = [];
  try {
    entries = readFileSync(outputFile, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
  } catch {
    return { kind: 'unclear' };
  }
  const failed = entries.filter((e) => e && e.type === 'command-failed');
  // Exactly wrangler's message for a missing Worker without a named environment.
  if (failed.length === 1 && /^Worker "[^"]+" not found\.\n/.test(String(failed[0].message))) return { kind: 'missing-worker' };
  return { kind: 'unclear' };
}

/** Mirrors the format checks in src/config.ts so a generated key can never be refused there. */
export function newKey() {
  for (;;) {
    const k = randomBytes(32).toString('base64url');
    if (new Set(k).size >= 16 && !/placeholder|change[-_ ]?me|example|replace|your[-_ ]/i.test(k)) return k;
  }
}

const LOST = `TOKEN_KEY is missing on this Worker, but it was provisioned before (the ${MARKER} secret exists).
Nothing was deployed and no new key was created, because a new key signs every client out.
Recover in one of these ways:
  1. Restore the original value if you still have it:  npx wrangler secret put TOKEN_KEY
  2. Or start over with a new key (every client must reconnect):
       npx wrangler secret delete ${MARKER}
     then run the deploy again; it will generate a new TOKEN_KEY.`;

const UNCLEAR = `Could not tell whether TOKEN_KEY already exists on the target Worker (see wrangler's message above).
Nothing was deployed and no key was created. Check that you are signed in to the right account
(npx wrangler whoami) with permission to edit Workers, then run the deploy again.
To manage TOKEN_KEY yourself instead, see the README section "Setting TOKEN_KEY by hand".`;

/**
 * @typedef {{ status: number | null, stdout: string }} RunResult
 * @typedef {{
 *   args: string[], env: Record<string, string | undefined>,
 *   run: (args: string[], o: { capture: boolean, env: Record<string, string | undefined> }) => RunResult,
 *   newKey: () => string, log: (m: string) => void, tmp: () => string,
 * }} Deps
 * @param {Deps} d @returns {number} exit code
 */
export function main(d) {
  if (d.args.length > 0 || d.env.CLOUDFLARE_ENV) {
    d.log('npm run deploy takes no flags and no named environment (CLOUDFLARE_ENV). For other setups run wrangler directly; see the README section "Setting TOKEN_KEY by hand".');
    return 1;
  }
  const override = d.env.WRANGLER_CI_OVERRIDE_NAME;
  const name = override ? ['--name', override] : [];
  const dir = d.tmp();
  try {
    const outputFile = join(dir, 'wrangler-output.ndjson');
    const listed = d.run(['secret', 'list', '--format', 'json', ...name], { capture: true, env: { ...d.env, WRANGLER_OUTPUT_FILE_PATH: outputFile } });
    const decision = decide(parseList(listed.status, listed.stdout, outputFile));
    if (decision.action === 'refuse') {
      d.log(decision.reason === 'lost' ? LOST : UNCLEAR);
      return 1;
    }
    /** @type {Record<string, string>} */
    const secrets = {};
    if (decision.action === 'generate') {
      secrets[KEY] = d.newKey();
      secrets[MARKER] = '1';
      d.log('TOKEN_KEY: first provisioning of this Worker; generating a new random key (the value is not shown).');
    } else if (decision.action === 'mark') {
      secrets[MARKER] = '1';
      d.log('TOKEN_KEY: existing secret kept (value not read); recording that it is provisioned.');
    } else {
      d.log('TOKEN_KEY: existing secret kept (value not read).');
    }
    const extra = [];
    if (Object.keys(secrets).length > 0) {
      const file = join(dir, 'secrets.json');
      // shortcut: mode is ignored on Windows, where the per-user %TEMP% ACL protects the file instead.
      writeFileSync(file, JSON.stringify(secrets), { flag: 'wx', mode: 0o600 });
      extra.push('--secrets-file', file);
    }
    return d.run(['deploy', ...name, ...extra], { capture: false, env: d.env }).status ?? 1;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const wrangler = join(dirname(fileURLToPath(import.meta.url)), '..', 'node_modules', 'wrangler', 'bin', 'wrangler.js');
  let dir = '';
  const cleanup = () => dir && rmSync(dir, { recursive: true, force: true });
  for (const sig of /** @type {const} */ (['SIGINT', 'SIGTERM'])) process.on(sig, () => { cleanup(); process.exit(130); });
  process.exitCode = main({
    args: process.argv.slice(2),
    env: process.env,
    run: (args, o) => {
      const r = spawnSync(process.execPath, [wrangler, ...args], { stdio: [o.capture ? 'ignore' : 'inherit', o.capture ? 'pipe' : 'inherit', 'inherit'], env: o.env, encoding: 'utf8' });
      return { status: r.status, stdout: r.stdout ?? '' };
    },
    newKey,
    log: (m) => console.error(m),
    tmp: () => (dir = mkdtempSync(join(tmpdir(), 'mcp-auth-proxy-deploy-'))),
  });
}
