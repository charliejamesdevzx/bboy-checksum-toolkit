import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('../bin/cli.js', import.meta.url));
const ABC = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';

/** @param {import('node:test').TestContext} t */
function setup(t) {
  const cwd = mkdtempSync(join(tmpdir(), 'bboy-checksum-cli-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  mkdirSync(join(cwd, 'sub'));
  writeFileSync(join(cwd, 'abc'), 'abc');
  writeFileSync(join(cwd, 'sub', 'empty'), '');
  /** @param {string[]} args @param {string} [input] */
  const run = (args, input = '') =>
    spawnSync(process.execPath, [CLI, ...args], { cwd, input, encoding: 'utf8', timeout: 10_000 });
  return { cwd, run };
}

test('create, verify and strict verify', (t) => {
  const { cwd, run } = setup(t);
  const created = run(['create', '.', '--output', 'SUMS']);
  assert.equal(created.status, 0, created.stderr);
  assert.match(readFileSync(join(cwd, 'SUMS'), 'utf8'), new RegExp(`^${ABC} {2}abc\\n`));
  // The manifest is neither listed in itself nor counted as an extra file.
  const verified = run(['verify', 'SUMS', '--strict']);
  assert.equal(verified.status, 0, verified.stdout);
  assert.equal(verified.stdout, 'ok: abc\nok: sub/empty\n');
  assert.equal(run(['verify', '-', '--quiet'], readFileSync(join(cwd, 'SUMS'), 'utf8')).stdout, '');

  writeFileSync(join(cwd, 'sub', 'empty'), 'x');
  writeFileSync(join(cwd, 'sub', 'new'), 'x');
  const failed = run(['verify', 'SUMS', '--strict', '-q']);
  assert.equal(failed.status, 1);
  assert.equal(failed.stdout, 'changed: sub/empty\nextra: sub/new\n');
  assert.match(failed.stderr, /1 of 2 files ok, 1 extra/);
});

test('never overwrites an existing output file', (t) => {
  const { cwd, run } = setup(t);
  assert.equal(run(['create', 'sub', '-o', 'abc']).status, 2);
  assert.equal(readFileSync(join(cwd, 'abc'), 'utf8'), 'abc');
});

test('compare', (t) => {
  const { run } = setup(t);
  assert.equal(run(['compare', 'abc', ABC]).status, 0);
  assert.equal(run(['compare', 'sub/empty', ABC]).status, 1);
  assert.equal(run(['compare', 'abc', 'abc123']).status, 2);
  assert.equal(run(['compare', 'absent', ABC]).status, 2);
});

test('weak algorithms warn when verifying and cannot create', (t) => {
  const { run } = setup(t);
  const checked = run(['compare', 'abc', '900150983cd24fb0d6963f7d28e17f72', '-a', 'MD5']);
  assert.equal(checked.status, 0);
  assert.match(checked.stderr, /Warning: md5 is broken/);
  const created = run(['create', 'abc', '-a', 'sha1']);
  assert.equal(created.status, 2);
  assert.equal(created.stdout, '');
  assert.doesNotMatch(run(['compare', 'abc', ABC]).stderr, /Warning/);
});

test('unsafe and malformed manifests are errors', (t) => {
  const { run } = setup(t);
  for (const path of ['/etc/passwd', '../abc', 'sub/../../abc']) {
    const result = run(['verify', '-'], `${ABC}  ${path}\n`);
    assert.equal(result.status, 2);
    assert.equal(result.stdout, '');
  }
  assert.equal(run(['verify', '-'], '').status, 2);
});

test('escape sequences in names never reach the output', {
  skip: process.platform === 'win32',
}, (t) => {
  const { cwd, run } = setup(t);
  const verified = run(['verify', '-'], `${ABC}  \x1b[2Jgone\n`);
  assert.equal(verified.status, 1);
  assert.equal(verified.stdout, 'missing: \\x1b[2Jgone\n');
  symlinkSync('abc', join(cwd, 'l\x1b[2J'));
  assert.equal(run(['create', '.']).stderr, 'Skipped symbolic link: l\\x1b[2J\n');
  assert.doesNotMatch(run(['create', 'no\x1b[2J']).stderr, /\p{Cc}(?!$)/u);
});

test('usage errors', (t) => {
  const { run } = setup(t);
  assert.equal(run(['--help']).status, 0);
  for (const args of [
    [],
    ['create'],
    ['verify'],
    ['explode'],
    ['compare', 'abc'],
    ['create', 'abc', '--bogus'],
    ['create', 'abc', '-a', 'crc32'],
    ['create', 'absent'],
    ['create', '..'],
    ['verify', 'abc', '--base', 'abc'],
  ]) {
    assert.equal(run(args).status, 2, args.join(' '));
  }
});

test('a reader that closes the pipe early is not a failure', async (t) => {
  const { cwd } = setup(t);
  // The manifest must be larger than a pipe holds, or it is written before the pipe closes.
  for (let i = 0; i < 1500; i++) writeFileSync(join(cwd, 'sub', `${'n'.repeat(150)}${i}`), '');
  const child = spawn(process.execPath, [CLI, 'create', '.'], { cwd, timeout: 10_000 });
  let errors = '';
  child.stderr.setEncoding('utf8').on('data', (text) => {
    errors += text;
  });
  child.stdout.once('data', () => child.stdout.destroy());
  const [code] = await once(child, 'close');
  assert.equal(errors, '');
  assert.equal(code, 0);
});
