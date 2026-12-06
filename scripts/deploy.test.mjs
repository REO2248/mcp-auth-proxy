// Offline tests for scripts/deploy.mjs: wrangler is replaced by a fake, nothing reaches Cloudflare.
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { KEY, MARKER, main, newKey, parseList } from './deploy.mjs';

const FAKE_KEY = 'fake-key-for-tests-only';
const notFound = (name) => JSON.stringify({ type: 'command-failed', version: 1, message: `Worker "${name}" not found.\n\nIf this is a new Worker, run \`wrangler deploy\` first to create it.` });

/**
 * Runs main() against a fake wrangler. `list` describes the `secret list` answer: an array of secret
 * names, 'missing' (Worker not found), or { status, stdout, output } for raw failures.
 */
function run({ list, env = {}, args = [], deployStatus = 0 }) {
  const calls = [];
  const logs = [];
  let dir = '';
  let secretsSeen = null;
  const code = main({
    args,
    env,
    log: (m) => logs.push(m),
    newKey: () => FAKE_KEY,
    tmp: () => (dir = mkdtempSync(join(tmpdir(), 'deploy-test-'))),
    run: (a, o) => {
      calls.push(a);
      if (a[0] === 'secret') {
        assert.equal(o.capture, true);
        const out = o.env.WRANGLER_OUTPUT_FILE_PATH;
        if (Array.isArray(list)) return { status: 0, stdout: JSON.stringify(list.map((name) => ({ name, type: 'secret_text' }))) };
        if (list === 'missing') {
          writeFileSync(out, `${notFound(env.WRANGLER_CI_OVERRIDE_NAME ?? 'mcp-auth-proxy')}\n`);
          return { status: 1, stdout: '' };
        }
        if (list.output) writeFileSync(out, list.output);
        return { status: list.status, stdout: list.stdout ?? '' };
      }
      assert.equal(a[0], 'deploy');
      assert.equal(o.env.WRANGLER_OUTPUT_FILE_PATH, env.WRANGLER_OUTPUT_FILE_PATH, 'deploy keeps the caller\'s output settings');
      const i = a.indexOf('--secrets-file');
      if (i >= 0) {
        const file = a[i + 1];
        secretsSeen = JSON.parse(readFileSync(file, 'utf8'));
      }
      return { status: deployStatus, stdout: '' };
    },
  });
  return { code, calls, logs, secretsSeen, dirLeft: existsSync(dir) };
}

const deploys = (calls) => calls.filter((a) => a[0] === 'deploy');

test('first deploy: Worker not found → generated key and marker via a temporary secrets file', () => {
  const r = run({ list: 'missing' });
  assert.equal(r.code, 0);
  assert.deepEqual(r.secretsSeen, { [KEY]: FAKE_KEY, [MARKER]: '1' });
  assert.equal(deploys(r.calls).length, 1);
  assert.ok(!r.calls.flat().includes(FAKE_KEY), 'key never on a command line');
  assert.ok(!r.logs.join('\n').includes(FAKE_KEY), 'key never logged');
  assert.equal(r.dirLeft, false, 'temporary directory removed');
});

test('Worker created before the first build (no TOKEN_KEY, no marker) → generated', () => {
  const r = run({ list: ['ADMIN_SECRET'] });
  assert.equal(r.code, 0);
  assert.deepEqual(r.secretsSeen, { [KEY]: FAKE_KEY, [MARKER]: '1' });
});

test('redeploy with an existing key → plain deploy, nothing uploaded, value never read', () => {
  const r = run({ list: [KEY, MARKER, 'ADMIN_SECRET'] });
  assert.equal(r.code, 0);
  assert.equal(r.secretsSeen, null);
  assert.deepEqual(deploys(r.calls), [['deploy']]);
});

test('existing deployment from before auto-generation (key, no marker) → key kept, marker added', () => {
  const r = run({ list: [KEY, 'ADMIN_SECRET'] });
  assert.equal(r.code, 0);
  assert.deepEqual(r.secretsSeen, { [MARKER]: '1' });
});

test('key lost on a provisioned Worker → no deploy, no new key, recovery steps', () => {
  const r = run({ list: [MARKER, 'ADMIN_SECRET'] });
  assert.equal(r.code, 1);
  assert.equal(deploys(r.calls).length, 0);
  assert.match(r.logs.join('\n'), /secret put TOKEN_KEY/);
  assert.equal(r.dirLeft, false);
});

test('unclear answers are never read as "not set"', () => {
  const cases = [
    { status: 1, output: `${JSON.stringify({ type: 'command-failed', message: 'Authentication error [code: 10000]' })}\n` }, // not signed in / no permission
    { status: 1, output: `${JSON.stringify({ type: 'command-failed', message: 'fetch failed' })}\n` }, // network
    { status: 1 }, // no structured output at all
    { status: 1, output: `${JSON.stringify({ type: 'command-failed', message: 'Worker "x" (env: staging) not found.\n' })}\n` }, // other target
    { status: 0, stdout: 'not json' },
    { status: 0, stdout: '{"name":"TOKEN_KEY"}' },
    { status: null },
  ];
  for (const list of cases) {
    const r = run({ list });
    assert.equal(r.code, 1, JSON.stringify(list));
    assert.equal(deploys(r.calls).length, 0, JSON.stringify(list));
  }
});

test('Workers Builds name override is used for both the check and the deploy', () => {
  const env = { WRANGLER_CI_OVERRIDE_NAME: 'my-proxy' };
  const r = run({ list: 'missing', env });
  assert.deepEqual(r.calls[0].slice(-2), ['--name', 'my-proxy']);
  assert.deepEqual(deploys(r.calls)[0].slice(0, 3), ['deploy', '--name', 'my-proxy']);
  const again = run({ list: [KEY, MARKER], env });
  assert.deepEqual(deploys(again.calls), [['deploy', '--name', 'my-proxy']]);
});

test('flags and named environments are refused rather than guessed', () => {
  assert.equal(run({ list: [KEY, MARKER], args: ['--env', 'staging'] }).calls.length, 0);
  assert.equal(run({ list: [KEY, MARKER], env: { CLOUDFLARE_ENV: 'staging' } }).calls.length, 0);
});

test('a failed deploy is reported and still cleans up the secrets file', () => {
  const r = run({ list: 'missing', deployStatus: 7 });
  assert.equal(r.code, 7);
  assert.equal(r.dirLeft, false);
});

test('sequential deploys generate only once', () => {
  // Second run sees what the first created. (Two first deploys racing in parallel are not covered: see SPEC.)
  assert.ok(run({ list: 'missing' }).secretsSeen[KEY]);
  assert.equal(run({ list: [KEY, MARKER] }).secretsSeen, null);
});

test('parseList needs wrangler\'s exact not-found error', () => {
  const dir = mkdtempSync(join(tmpdir(), 'deploy-test-'));
  const f = join(dir, 'o');
  writeFileSync(f, `${notFound('a')}\n${notFound('b')}\n`);
  assert.deepEqual(parseList(1, '', f), { kind: 'unclear' }, 'ambiguous: two failures');
  writeFileSync(f, `${notFound('a')}\n`);
  assert.deepEqual(parseList(1, '', f), { kind: 'missing-worker' });
});

test('generated keys pass the Worker format check', () => {
  for (let i = 0; i < 200; i++) {
    const k = newKey();
    assert.match(k, /^[A-Za-z0-9_-]{43}$/);
    assert.ok(new Set(k).size >= 16);
  }
});

test('the installed wrangler still behaves as this script assumes', () => {
  // A wrangler upgrade that changes any of these must be reviewed against scripts/deploy.mjs.
  const cli = readFileSync(new URL('../node_modules/wrangler/wrangler-dist/cli.js', import.meta.url), 'utf8');
  for (const needle of [
    'throw new UserError$1(`Worker "${scriptName}"${args.env ? ` (env: ${args.env})` : ""} not found.\\n\\nIf this is a new Worker', // secret list, missing Worker
    '(error.code === 10007 || error.code === 10090)', // ...only for these API codes
    'return args.name && args.env ? `${args.name}-${args.env}` : args.name ?? config.name;', // secret list: no CI override
    'variableName: "WRANGLER_OUTPUT_FILE_PATH"',
    'if (outputFilePathFromEnv) return outputFilePathFromEnv;', // our path beats a builder's WRANGLER_OUTPUT_FILE_DIRECTORY
    'Secrets already provided (e.g. via --secrets-file)',
  ]) assert.ok(cli.includes(needle), needle);
});

// #19: a deploy (Git push, Deploy button rebuild or npm run deploy) must never change or drop the
// operator's dashboard variables, e.g. turn AUTH_MODE=access into the password-less default.
test('wrangler.jsonc keeps dashboard variables across deploys', () => {
  const raw = readFileSync(new URL('../wrangler.jsonc', import.meta.url), 'utf8');
  const config = JSON.parse(raw.replace(/^\s*\/\/.*$/gm, ''));
  assert.equal(config.keep_vars, true);
  assert.equal(config.vars, undefined, 'vars in the config override dashboard values on every deploy');
  for (const env of Object.values(config.env ?? {})) assert.equal(env.vars, undefined);
  // What keep_vars means in the installed Wrangler: plain-text and JSON variables are kept.
  const cli = readFileSync(new URL('../node_modules/wrangler/wrangler-dist/cli.js', import.meta.url), 'utf8');
  assert.ok(cli.includes('keepVars: Boolean(args.keepVars || config.keep_vars)'));
  assert.ok(cli.includes('keep_bindings.push("plain_text", "json")'));
});
