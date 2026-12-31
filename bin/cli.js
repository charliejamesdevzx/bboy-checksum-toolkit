#!/usr/bin/env node
import { readFileSync, statSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import {
  ALGORITHMS,
  compareFile,
  createManifest,
  MAX_MANIFEST_LENGTH,
  safeText,
  verifyManifest,
} from '../src/index.js';

const HELP = `Usage: bboy-checksum-toolkit create <file|folder>... [options]
       bboy-checksum-toolkit verify <manifest> [options]
       bboy-checksum-toolkit compare <file> <expected-hash> [options]

  -a, --algorithm <name>  sha256 (default), sha384, sha512, sha3-256, sha3-512
                          verify and compare also accept md5 and sha1
  -b, --base <folder>     Folder that manifest paths are relative to (default: current)
  -o, --output <file>     create: write a new file instead of standard output
      --strict            verify: also fail on files the manifest does not list
  -q, --quiet             verify: do not list files that are ok
  -h, --help              Show this help

Use - as the manifest to read standard input.
Exit codes: 0 success, 1 verification failed, 2 usage or file error`;

/** @param {string} message @param {number} code */
function stop(message, code) {
  console.error(message);
  process.exitCode = code;
}

/** @param {string} path */
function readManifest(path) {
  if (path !== '-' && statSync(path).size > MAX_MANIFEST_LENGTH) {
    throw new Error('Manifest is too large');
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(path === '-' ? 0 : path));
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      algorithm: { type: 'string', short: 'a', default: 'sha256' },
      base: { type: 'string', short: 'b', default: '.' },
      output: { type: 'string', short: 'o' },
      strict: { type: 'boolean', default: false },
      quiet: { type: 'boolean', short: 'q', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  if (values.help) return console.log(HELP);
  const { base, output } = values;
  const algorithm = values.algorithm.toLowerCase();
  const [command, ...args] = positionals;
  const [first, second] = args;

  if (command !== 'create' && ALGORITHMS.get(algorithm)?.weak) {
    console.error(
      `Warning: ${algorithm} is broken. A match does not rule out deliberate tampering.`,
    );
  }

  if (command === 'create' && args.length > 0) {
    const exclude = output === undefined ? [] : [output];
    const { text, count, skipped } = await createManifest(args, { base, algorithm, exclude });
    for (const { path, reason } of skipped) {
      console.error(`Skipped ${reason}: ${safeText(path)}`);
    }
    if (count === 0) return stop('Error: No files found', 2);
    if (output !== undefined) {
      writeFileSync(output, text, { flag: 'wx' });
      return console.error(`Wrote ${count} checksums to ${safeText(output)}`);
    }
    const lines = text.slice(0, -1).split('\n');
    process.stdout.write(process.stdout.isTTY ? `${lines.map(safeText).join('\n')}\n` : text);
    return;
  }

  if (command === 'verify' && first !== undefined && args.length === 1) {
    const { ok, results, extra } = await verifyManifest(readManifest(first), {
      base,
      algorithm,
      strict: values.strict,
      exclude: first === '-' ? [] : [first],
    });
    for (const { path, status, reason } of results) {
      if (status === 'ok' && values.quiet) continue;
      console.log(`${status}: ${safeText(path)}${reason ? ` (${reason})` : ''}`);
    }
    for (const path of extra) console.log(`extra: ${safeText(path)}`);
    const passed = results.filter((result) => result.status === 'ok').length;
    const summary = `${passed} of ${results.length} files ok${extra.length > 0 ? `, ${extra.length} extra` : ''}`;
    return ok ? console.error(summary) : stop(`Verification failed: ${summary}`, 1);
  }

  if (command === 'compare' && first !== undefined && second !== undefined && args.length === 2) {
    return (await compareFile(first, second, { algorithm }))
      ? console.log(`ok: ${safeText(first)}`)
      : stop(`changed: ${safeText(first)}`, 1);
  }
  return stop(HELP, 2);
}

// A reader such as head may close the pipe early.
process.stdout.on('error', (error) => {
  if (/** @type {NodeJS.ErrnoException} */ (error).code !== 'EPIPE') throw error;
});

main().catch((error) => {
  stop(`Error: ${safeText(error instanceof Error ? error.message : String(error))}`, 2);
});
