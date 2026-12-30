import { posix, win32 } from 'node:path';

/**
 * Supported algorithms and the length of their hexadecimal digests.
 * @type {ReadonlyMap<string, { digits: number, weak: boolean }>}
 */
export const ALGORITHMS = new Map([
  ['sha256', { digits: 64, weak: false }],
  ['sha384', { digits: 96, weak: false }],
  ['sha512', { digits: 128, weak: false }],
  ['sha3-256', { digits: 64, weak: false }],
  ['sha3-512', { digits: 128, weak: false }],
  ['md5', { digits: 32, weak: true }],
  ['sha1', { digits: 40, weak: true }],
]);

/** Largest manifest accepted, in characters. */
export const MAX_MANIFEST_LENGTH = 50_000_000;

/** A manifest that is malformed or names a path it must not. */
export class ManifestError extends Error {
  /** @param {string} reason @param {number} line */
  constructor(reason, line) {
    super(`${reason} at manifest line ${line}`);
    this.name = 'ManifestError';
    this.line = line;
  }
}

/** @param {string} algorithm */
export function algorithmInfo(algorithm) {
  const info = ALGORITHMS.get(algorithm);
  if (!info) {
    throw new RangeError(
      `Unknown algorithm "${algorithm}". Use one of: ${[...ALGORITHMS.keys()].join(', ')}`,
    );
  }
  return info;
}

/**
 * Checks a hexadecimal digest and returns it in lower case.
 * @param {string} hash
 * @param {string} algorithm
 */
export function normalizeHash(hash, algorithm) {
  const { digits } = algorithmInfo(algorithm);
  if (hash.length !== digits || !/^[0-9a-f]+$/i.test(hash)) {
    throw new RangeError(`Expected a ${algorithm} hash of ${digits} hexadecimal digits`);
  }
  return hash.toLowerCase();
}

/**
 * Explains why a manifest path is unsafe, or returns undefined when it stays inside its base.
 * This looks only at the text. Symbolic links are checked when the file is opened.
 * @param {string} path
 * @param {NodeJS.Platform} [platform]
 */
export function unsafePathReason(path, platform = process.platform) {
  if (path === '') return 'Empty path';
  if (path.includes('\0')) return 'Path contains a NUL character';
  if (posix.isAbsolute(path)) return 'Absolute path';
  if (platform === 'win32') {
    if (win32.isAbsolute(path)) return 'Absolute path';
    // A colon selects a drive or an alternate data stream. A backslash is a separator.
    if (/[\\:]/.test(path)) return 'Path contains a backslash or colon';
  }
  if (path.split('/').includes('..')) return 'Path contains ".."';
  return undefined;
}

/**
 * Formats one line as GNU coreutils does: names containing a backslash, newline or carriage
 * return are escaped, and the line then starts with a backslash.
 * @param {string} hash
 * @param {string} path
 */
export function formatLine(hash, path) {
  const escaped = path.replaceAll('\\', '\\\\').replaceAll('\n', '\\n').replaceAll('\r', '\\r');
  return `${escaped === path ? '' : '\\'}${hash}  ${escaped}\n`;
}

/** @param {string} name @returns {string | undefined} undefined when an escape is invalid */
function unescapeName(name) {
  if (/\\(?![\\nr])/.test(name.replaceAll('\\\\', ''))) return undefined;
  return name.replace(/\\([\\nr])/g, (_, char) =>
    char === 'n' ? '\n' : char === 'r' ? '\r' : '\\',
  );
}

/**
 * Parses a manifest. Any malformed line or unsafe path rejects the whole manifest.
 * Blank lines and lines starting with "#" are ignored.
 * @param {string} text
 * @param {{ algorithm?: string }} [options]
 * @returns {{ path: string, hash: string }[]}
 */
export function parseManifest(text, options = {}) {
  const { algorithm = 'sha256' } = options;
  const { digits } = algorithmInfo(algorithm);
  if (text.length > MAX_MANIFEST_LENGTH) {
    throw new RangeError(`Manifest exceeds ${MAX_MANIFEST_LENGTH} characters`);
  }
  /** @type {{ path: string, hash: string }[]} */
  const entries = [];
  text.split('\n').forEach((raw, index) => {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    if (line === '' || line.startsWith('#')) return;
    const escaped = line.startsWith('\\');
    const start = escaped ? 1 : 0;
    const hash = line.slice(start, start + digits);
    const separator = line.slice(start + digits, start + digits + 2);
    const name = line.slice(start + digits + 2);
    if (
      hash.length !== digits ||
      !/^[0-9a-f]+$/i.test(hash) ||
      (separator !== '  ' && separator !== ' *')
    ) {
      throw new ManifestError(`Expected a ${algorithm} hash, two spaces and a path`, index + 1);
    }
    const path = escaped ? unescapeName(name) : name;
    if (path === undefined) throw new ManifestError('Invalid escape in path', index + 1);
    const reason = unsafePathReason(path);
    if (reason) throw new ManifestError(reason, index + 1);
    entries.push({ path, hash: hash.toLowerCase() });
  });
  if (entries.length === 0) throw new RangeError('Manifest contains no checksums');
  return entries;
}
