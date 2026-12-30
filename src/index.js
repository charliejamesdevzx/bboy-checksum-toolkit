import { createHash, timingSafeEqual } from 'node:crypto';
import { constants } from 'node:fs';
import { open, readdir, realpath, stat } from 'node:fs/promises';
import { isAbsolute, join, posix, relative, resolve, sep } from 'node:path';
import { algorithmInfo, formatLine, normalizeHash, parseManifest } from './manifest.js';

export {
  ALGORITHMS,
  formatLine,
  MAX_MANIFEST_LENGTH,
  ManifestError,
  parseManifest,
  unsafePathReason,
} from './manifest.js';

/** Largest number of files and folders visited in one run. */
export const MAX_ENTRIES = 1_000_000;

const CHUNK_SIZE = 1024 * 1024;

/**
 * @typedef {'ok' | 'changed' | 'missing' | 'unsafe' | 'unreadable'} Status
 * @typedef {{ path: string, status: Status, reason?: string }} Result
 * @typedef {{ path: string, reason: string }} Skipped
 */

/**
 * Makes text safe to print on a terminal by showing control characters, and characters that
 * reorder text, as visible escapes.
 * @param {string} text
 */
export function safeText(text) {
  return text.replace(
    /[\p{Cc}\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/gu,
    (char) => {
      const code = char.charCodeAt(0);
      return code < 0x100
        ? `\\x${code.toString(16).padStart(2, '0')}`
        : `\\u${code.toString(16).padStart(4, '0')}`;
    },
  );
}

/** @param {unknown} error */
const errorCode = (error) =>
  error instanceof Error && 'code' in error ? String(error.code) : undefined;

/** @param {string} left @param {string} right hexadecimal digests of the same length */
const sameHash = (left, right) =>
  timingSafeEqual(Buffer.from(left, 'hex'), Buffer.from(right, 'hex'));

/**
 * Hashes a regular file in chunks, so its size does not affect memory use.
 * @param {string} path
 * @param {string} [algorithm]
 * @param {{ noFollow?: boolean }} [options]
 */
export async function hashFile(path, algorithm = 'sha256', options = {}) {
  algorithmInfo(algorithm);
  // Without O_NONBLOCK, opening a named pipe would wait forever. Windows lacks both flags.
  const flags =
    constants.O_RDONLY |
    (constants.O_NONBLOCK ?? 0) |
    (options.noFollow ? (constants.O_NOFOLLOW ?? 0) : 0);
  const handle = await open(path, flags);
  try {
    if (!(await handle.stat()).isFile()) throw new Error(`Not a regular file: ${path}`);
    const hash = createHash(algorithm);
    const buffer = Buffer.allocUnsafe(CHUNK_SIZE);
    for (;;) {
      const { bytesRead } = await handle.read(buffer, 0, CHUNK_SIZE, null);
      if (bytesRead === 0) return hash.digest('hex');
      hash.update(buffer.subarray(0, bytesRead));
    }
  } finally {
    await handle.close();
  }
}

/** @param {string} realBase @param {string} realTarget both already resolved */
function isInside(realBase, realTarget) {
  const path = relative(realBase, realTarget);
  return path !== '..' && !path.startsWith(`..${sep}`) && !isAbsolute(path);
}

/**
 * Lists everything below a folder without following symbolic links.
 * @param {string} base
 * @param {string} prefix forward-slash path relative to base, or '' for base itself
 * @returns {Promise<{ files: string[], others: Skipped[] }>}
 */
async function walk(base, prefix) {
  /** @type {string[]} */
  const files = [];
  /** @type {Skipped[]} */
  const others = [];
  const folders = [prefix];
  let count = 0;
  for (let folder = folders.pop(); folder !== undefined; folder = folders.pop()) {
    for (const entry of await readdir(join(base, folder), { withFileTypes: true })) {
      if (++count > MAX_ENTRIES) throw new RangeError(`More than ${MAX_ENTRIES} entries`);
      const path = folder === '' ? entry.name : `${folder}/${entry.name}`;
      if (entry.isDirectory()) folders.push(path);
      else if (entry.isFile()) files.push(path);
      else others.push({ path, reason: entry.isSymbolicLink() ? 'symbolic link' : 'special file' });
    }
  }
  return { files, others };
}

/** Byte order, as `LC_ALL=C sort` uses. @param {string} a @param {string} b */
const byBytes = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b));

/**
 * Creates a manifest for files and folders. Folders are read recursively.
 * @param {string[]} paths
 * @param {{ base?: string, algorithm?: string, exclude?: string[] }} [options] exclude lists
 *   files to leave out, such as the manifest itself
 * @returns {Promise<{ text: string, count: number, skipped: Skipped[] }>}
 */
export async function createManifest(paths, options = {}) {
  const { base = '.', algorithm = 'sha256', exclude = [] } = options;
  if (algorithmInfo(algorithm).weak) {
    throw new RangeError(
      `${algorithm} is broken and can only be used to verify existing checksums`,
    );
  }
  const root = resolve(base);
  const realRoot = await realpath(root);
  /** @type {Set<string>} */
  const files = new Set();
  /** @type {Map<string, Skipped>} */
  const skipped = new Map();
  for (const path of paths) {
    const target = resolve(path);
    if (!isInside(root, target) || !isInside(realRoot, await realpath(target))) {
      throw new RangeError(`Path is outside the base folder: ${path}`);
    }
    const name = relative(root, target).split(sep).join('/');
    const info = await stat(target);
    if (info.isDirectory()) {
      const found = await walk(root, name);
      for (const file of found.files) files.add(file);
      for (const other of found.others) skipped.set(other.path, other);
    } else if (info.isFile()) {
      files.add(name);
    } else {
      throw new Error(`Not a regular file or folder: ${path}`);
    }
  }
  const excluded = new Set(exclude.map((path) => resolve(path)));
  const lines = [];
  for (const file of [...files].sort(byBytes)) {
    const full = join(root, file);
    if (!excluded.has(full)) lines.push(formatLine(await hashFile(full, algorithm), file));
  }
  return {
    text: lines.join(''),
    count: lines.length,
    skipped: [...skipped.values()].sort((a, b) => byBytes(a.path, b.path)),
  };
}

/**
 * @param {string} root
 * @param {string} realRoot
 * @param {{ path: string, hash: string }} entry
 * @param {string} algorithm
 * @returns {Promise<Result>}
 */
async function checkEntry(root, realRoot, { path, hash }, algorithm) {
  try {
    const target = await realpath(join(root, path));
    if (!isInside(realRoot, target)) {
      return { path, status: 'unsafe', reason: 'symbolic link leaves the base folder' };
    }
    // The resolved path has no links left, so one that appears now was swapped in.
    const actual = await hashFile(target, algorithm, { noFollow: true });
    return { path, status: sameHash(actual, hash) ? 'ok' : 'changed' };
  } catch (error) {
    const code = errorCode(error);
    if (code === 'ENOENT' || code === 'ENOTDIR') return { path, status: 'missing' };
    return { path, status: 'unreadable', reason: code ?? 'not a regular file' };
  }
}

/**
 * Checks every file named in a manifest.
 * @param {string} text
 * @param {{ base?: string, algorithm?: string, strict?: boolean, exclude?: string[] }} [options]
 *   strict also lists anything in the base folder that the manifest does not cover, apart from
 *   the paths in exclude
 * @returns {Promise<{ ok: boolean, results: Result[], extra: string[] }>}
 */
export async function verifyManifest(text, options = {}) {
  const { base = '.', algorithm = 'sha256', strict = false, exclude = [] } = options;
  const entries = parseManifest(text, { algorithm });
  const root = resolve(base);
  if (!(await stat(root)).isDirectory()) throw new Error(`Not a folder: ${base}`);
  const realRoot = await realpath(root);
  /** @type {Result[]} */
  const results = [];
  for (const entry of entries) results.push(await checkEntry(root, realRoot, entry, algorithm));

  /** @type {string[]} */
  let extra = [];
  if (strict) {
    const listed = new Set(entries.map((entry) => posix.normalize(entry.path)));
    const excluded = new Set(exclude.map((path) => resolve(path)));
    const found = await walk(root, '');
    extra = [...found.files, ...found.others.map((other) => other.path)]
      .filter((path) => !listed.has(path) && !excluded.has(join(root, path)))
      .sort(byBytes);
  }
  return {
    ok: extra.length === 0 && results.every((result) => result.status === 'ok'),
    results,
    extra,
  };
}

/**
 * Compares one file with an expected hash.
 * @param {string} path
 * @param {string} expected hexadecimal, in either case
 * @param {{ algorithm?: string }} [options]
 */
export async function compareFile(path, expected, options = {}) {
  const { algorithm = 'sha256' } = options;
  const hash = normalizeHash(expected, algorithm);
  return sameHash(await hashFile(path, algorithm), hash);
}
