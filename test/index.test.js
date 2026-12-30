import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import {
  compareFile,
  createManifest,
  formatLine,
  hashFile,
  ManifestError,
  parseManifest,
  safeText,
  unsafePathReason,
  verifyManifest,
} from '../src/index.js';

const HASH = 'a'.repeat(64);
const POSIX = process.platform !== 'win32';

/**
 * @param {import('node:test').TestContext} t
 * @param {Record<string, string | Buffer>} files
 */
function folder(t, files) {
  const base = mkdtempSync(join(tmpdir(), 'bboy-checksum-'));
  t.after(() => rmSync(base, { recursive: true, force: true }));
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(dirname(join(base, name)), { recursive: true });
    writeFileSync(join(base, name), content);
  }
  return base;
}

/** @param {{ results: { path: string, status: string }[] }} report */
const statuses = (report) =>
  Object.fromEntries(report.results.map((result) => [result.path, result.status]));

test('matches the published digests of "abc"', async (t) => {
  const base = folder(t, { abc: 'abc' });
  // FIPS 180-4 and FIPS 202 examples, RFC 1321 and RFC 3174 test suites.
  const vectors = {
    sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    sha384:
      'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7',
    sha512:
      'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
    'sha3-256': '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532',
    'sha3-512':
      'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0',
    md5: '900150983cd24fb0d6963f7d28e17f72',
    sha1: 'a9993e364706816aba3e25717850c26c9cd0d89d',
  };
  for (const [algorithm, expected] of Object.entries(vectors)) {
    assert.equal(await hashFile(join(base, 'abc'), algorithm), expected);
    assert.equal(await compareFile(join(base, 'abc'), expected.toUpperCase(), { algorithm }), true);
  }
});

test('hashes a file larger than one chunk', async (t) => {
  // FIPS 180-4 long example: one million repetitions of "a", and then past the 1 MiB buffer.
  const base = folder(t, { million: 'a'.repeat(1_000_000), zeros: Buffer.alloc(2_500_000) });
  assert.equal(
    await hashFile(join(base, 'million')),
    'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0',
  );
  const { createHash } = await import('node:crypto');
  assert.equal(
    await hashFile(join(base, 'zeros')),
    createHash('sha256').update(Buffer.alloc(2_500_000)).digest('hex'),
  );
});

test('creates a sorted manifest with forward slashes', async (t) => {
  const base = folder(t, { 'b.txt': 'b', 'a/z.txt': 'z', 'a/b/c.txt': 'c', 'a.txt': 'a', é: 'e' });
  const { text, count } = await createManifest([base, join(base, 'a.txt')], { base });
  assert.equal(count, 5);
  assert.deepEqual(
    text
      .trimEnd()
      .split('\n')
      .map((line) => line.slice(66)),
    ['a.txt', 'a/b/c.txt', 'a/z.txt', 'b.txt', 'é'],
  );
  const report = await verifyManifest(text, { base, strict: true });
  assert.equal(report.ok, true);
  assert.deepEqual(report.extra, []);
});

test('every strong algorithm round-trips and weak ones cannot create', async (t) => {
  const base = folder(t, { file: 'data' });
  for (const algorithm of ['sha256', 'sha384', 'sha512', 'sha3-256', 'sha3-512']) {
    const { text } = await createManifest([base], { base, algorithm });
    assert.equal((await verifyManifest(text, { base, algorithm })).ok, true);
  }
  for (const algorithm of ['md5', 'sha1']) {
    await assert.rejects(createManifest([base], { base, algorithm }), /only be used to verify/);
  }
  await assert.rejects(createManifest([base], { base, algorithm: 'constructor' }), /Unknown/);
});

test('reports changed, missing and extra files', async (t) => {
  const base = folder(t, { same: '1', edited: '1', gone: '1' });
  const { text } = await createManifest([base], { base });
  writeFileSync(join(base, 'edited'), '2');
  rmSync(join(base, 'gone'));
  writeFileSync(join(base, 'new'), '');
  const relaxed = await verifyManifest(text, { base });
  assert.deepEqual(statuses(relaxed), { edited: 'changed', gone: 'missing', same: 'ok' });
  assert.deepEqual(relaxed.extra, []);
  assert.equal(relaxed.ok, false);
  assert.deepEqual((await verifyManifest(text, { base, strict: true })).extra, ['new']);
});

test('extra files fail only in strict mode, and ./ prefixes still match', async (t) => {
  const base = folder(t, { a: 'abc', b: '' });
  const line = `${await hashFile(join(base, 'a'))}  ./a\n`;
  assert.equal((await verifyManifest(line, { base })).ok, true);
  const strict = await verifyManifest(line, { base, strict: true });
  assert.equal(strict.ok, false);
  assert.deepEqual(strict.extra, ['b']);
  assert.equal(
    (await verifyManifest(line, { base, strict: true, exclude: [join(base, 'b')] })).ok,
    true,
  );
});

test('escapes names as GNU coreutils does', () => {
  assert.equal(formatLine(HASH, 'plain'), `${HASH}  plain\n`);
  assert.equal(formatLine(HASH, 'a\nb'), `\\${HASH}  a\\nb\n`);
  assert.equal(formatLine(HASH, 'a\\nb'), `\\${HASH}  a\\\\nb\n`);
  assert.equal(formatLine(HASH, 'a\rb'), `\\${HASH}  a\\rb\n`);
});

test('escaped names round-trip', { skip: !POSIX }, () => {
  for (const path of ['\\', '\\\\n', 'a\\\nb', '\n', '\\n\\r\r\n', ' lead', 'trail ', '*x', '#x']) {
    assert.deepEqual(parseManifest(formatLine(HASH, path)), [{ path, hash: HASH }]);
  }
  // Without the leading backslash the name is literal.
  assert.equal(parseManifest(`${HASH}  a\\nb`)[0]?.path, 'a\\nb');
});

test('parses comments, CRLF, binary markers and upper case', () => {
  const text = `# note\r\n\r\n${HASH.toUpperCase()} *a b\r\n${HASH}  c`;
  assert.deepEqual(parseManifest(text), [
    { path: 'a b', hash: HASH },
    { path: 'c', hash: HASH },
  ]);
});

test('rejects malformed manifests with a line number', () => {
  const bad = [
    'hello',
    `${HASH} one-space`,
    `${HASH}\t\tname`,
    `${HASH.slice(1)}  short`,
    `${HASH}a  long`,
    `${'g'.repeat(64)}  not-hex`,
    `\\${HASH}  bad\\xescape`,
    `\\${HASH}  trailing\\`,
    `SHA256 (name) = ${HASH}`,
    `${HASH}  `,
  ];
  for (const line of bad) {
    assert.throws(
      () => parseManifest(`${HASH}  good\n${line}\n`),
      (error) => error instanceof ManifestError && error.line === 2,
      line,
    );
  }
  assert.throws(() => parseManifest('\n# nothing\n'), /no checksums/);
  assert.throws(() => parseManifest(`${HASH}  a`, { algorithm: 'sha512' }), ManifestError);
});

test('rejects absolute and parent paths', () => {
  const unsafe = ['/etc/passwd', '../x', 'a/../../x', 'a/..', '..', '//host/x', 'a\0b'];
  for (const path of unsafe) {
    assert.ok(unsafePathReason(path, 'linux'), path);
    assert.throws(() => parseManifest(`${HASH}  ${path}`), ManifestError, path);
  }
  for (const path of ['C:\\x', 'C:x', '..\\x', '\\\\host\\x', 'file:stream', '\\x']) {
    assert.ok(unsafePathReason(path, 'win32'), path);
  }
  for (const path of ['..a', 'a..', '.../x', '..\\x', './a']) {
    assert.equal(unsafePathReason(path, 'linux'), undefined, path);
  }
  assert.throws(() => parseManifest(`\\${HASH}  x\\n/../y`), /Path contains "\.\."/);
});

test('symbolic links cannot leave the base folder', { skip: !POSIX }, async (t) => {
  const outside = folder(t, { secret: 'abc' });
  const base = folder(t, { real: 'abc' });
  symlinkSync(join(outside, 'secret'), join(base, 'file-link'));
  symlinkSync(outside, join(base, 'dir-link'));
  symlinkSync('real', join(base, 'inner-link'));
  symlinkSync('nowhere', join(base, 'dangling'));
  symlinkSync('loop', join(base, 'loop'));
  const hash = await hashFile(join(base, 'real'));
  const names = ['file-link', 'dir-link/secret', 'inner-link', 'dangling', 'loop', 'real'];
  const text = names.map((name) => formatLine(hash, name)).join('');
  assert.deepEqual(statuses(await verifyManifest(text, { base })), {
    'file-link': 'unsafe',
    'dir-link/secret': 'unsafe',
    'inner-link': 'ok',
    dangling: 'missing',
    loop: 'unreadable',
    real: 'ok',
  });

  const created = await createManifest([base], { base });
  assert.equal(created.text, formatLine(hash, 'real'));
  assert.deepEqual(
    created.skipped.map((item) => item.path),
    ['dangling', 'dir-link', 'file-link', 'inner-link', 'loop'],
  );
  const strict = await verifyManifest(created.text, { base, strict: true });
  assert.equal(strict.extra.length, 5);
  // A link named directly is followed, but only inside the base.
  assert.equal((await createManifest([join(base, 'inner-link')], { base })).count, 1);
  await assert.rejects(createManifest([join(base, 'file-link')], { base }), /outside the base/);
  await assert.rejects(createManifest([outside], { base }), /outside the base/);
});

test('a base folder that is itself a link works', { skip: !POSIX }, async (t) => {
  const real = folder(t, { a: '1' });
  const link = join(folder(t, {}), 'link');
  symlinkSync(real, link);
  const { text } = await createManifest([link], { base: link });
  assert.equal((await verifyManifest(text, { base: link, strict: true })).ok, true);
});

test('folders and named pipes are not hashed', { skip: !POSIX, timeout: 10_000 }, async (t) => {
  const base = folder(t, { 'dir/file': '' });
  const pipe = spawnSync('mkfifo', [join(base, 'pipe')]);
  const names = pipe.status === 0 ? ['dir', 'pipe'] : ['dir'];
  const report = await verifyManifest(names.map((name) => formatLine(HASH, name)).join(''), {
    base,
  });
  for (const result of report.results) assert.equal(result.status, 'unreadable');
});

test('compare rejects hashes of the wrong shape', async (t) => {
  const file = join(folder(t, { a: 'abc' }), 'a');
  assert.equal(await compareFile(file, HASH), false);
  for (const hash of ['', 'abc', `${HASH} `, HASH.slice(2), 'z'.repeat(64)]) {
    await assert.rejects(compareFile(file, hash), RangeError);
  }
});

test('neutralises control and direction characters', () => {
  assert.equal(safeText('a\x1b[31mb\n\x07\x9b\u202e'), 'a\\x1b[31mb\\x0a\\x07\\x9b\\u202e');
  assert.equal(safeText('naïve 日本 👩‍💻'), 'naïve 日本 👩‍💻');
});

for (const [command, ...args] of [['shasum', '-a', '256'], ['sha256sum']]) {
  const available = POSIX && spawnSync(command ?? '', [...args, '/dev/null']).status === 0;
  test(`interoperates with ${command}`, { skip: !available }, async (t) => {
    const names = ['plain', 'with space', 'sub/é', 'line\nbreak', 'back\\slash', '\\n', '#hash'];
    const base = folder(t, Object.fromEntries(names.map((name) => [name, `content of ${name}`])));
    /** @param {string[]} extra @param {string} [input] */
    const tool = (extra, input = '') =>
      spawnSync(command ?? '', [...args, ...extra], { cwd: base, input, encoding: 'utf8' });

    const { text } = await createManifest([base], { base });
    // Their output is an independent oracle for ours, including the escaping.
    const theirs = tool(['--', ...names]);
    assert.equal(theirs.status, 0, theirs.stderr);
    const sorted = (/** @type {string} */ value) => value.trimEnd().split('\n').sort();
    if (/^\\/m.test(theirs.stdout)) assert.deepEqual(sorted(text), sorted(theirs.stdout));

    const plain = text
      .split('\n')
      .filter((line) => !line.startsWith('\\'))
      .join('\n');
    const input = /^\\/m.test(theirs.stdout) ? text : plain;
    const checked = tool(['-c', '-'], input);
    assert.equal(checked.status, 0, checked.stdout + checked.stderr);
    writeFileSync(join(base, 'plain'), 'tampered');
    assert.notEqual(tool(['-c', '-'], input).status, 0);
  });
}
