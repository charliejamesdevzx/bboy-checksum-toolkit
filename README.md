# bboy-checksum-toolkit

Create and verify checksums for files and folders, from the command line or JavaScript. Everything runs locally and there are no runtime dependencies.

Manifests use the `sha256sum` format, so `sha256sum -c` and `shasum -a 256 -c` can read them. When verifying, a manifest cannot make the tool read files outside the folder you chose.

## Install

Requires Node.js 22 or later.

```bash
npm install --global github:charliejamesdevzx/bboy-checksum-toolkit#v1.0.0
```

## Command line

```bash
bboy-checksum-toolkit create release --output SHA256SUMS
bboy-checksum-toolkit verify SHA256SUMS
bboy-checksum-toolkit compare release/app.txt 5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
```

`create` reads folders recursively and sorts paths by byte value:

```text
5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03  release/app.txt
90c390ec1de806bf945885cd0af51e90c3cd8cda0d0ff676051a56c20848c90f  release/docs/guide.txt
```

`verify --strict` also reports files that the manifest does not list:

```text
changed: release/app.txt
ok: release/docs/guide.txt
extra: release/extra.txt
Verification failed: 1 of 2 files ok, 1 extra
```

| Option            | Meaning                                                                        |
| ----------------- | ------------------------------------------------------------------------------ |
| `-a, --algorithm` | `sha256` (default), `sha384`, `sha512`, `sha3-256` or `sha3-512`.              |
| `-b, --base`      | Folder that manifest paths are relative to. The default is the current folder. |
| `-o, --output`    | `create`: write to a new file. An existing file is never overwritten.          |
| `--strict`        | `verify`: fail on anything in the base folder that is not listed.              |
| `-q, --quiet`     | `verify`: do not list files that are ok.                                       |

Use `-` as the manifest to read standard input. Verify with the same algorithm you created with, because a manifest does not name it.

Exit codes are `0` for success, `1` when verification fails, and `2` for a usage or file error, including a malformed or unsafe manifest.

`verify` and `compare` also accept `md5` and `sha1` for old checksums, and print a warning. Both are broken, so `create` refuses them.

## Library

```js
import { compareFile, createManifest, verifyManifest } from 'bboy-checksum-toolkit';

const { text, skipped } = await createManifest(['release']);
const { ok, results, extra } = await verifyManifest(text, { strict: true });
await compareFile('release/app.txt', expectedHash, { algorithm: 'sha256' }); // true or false
```

`hashFile`, `parseManifest`, `formatLine`, `unsafePathReason` and `safeText` are exported too.

## What a match proves

A checksum proves integrity, not authenticity. A match means the file is the one the checksum was made from. It does not say who made it: anyone able to replace the file can often replace a checksum stored beside it. Get the checksum from a source you trust, over a separate channel, or use a digital signature.

## Symbolic links

- Links found while reading a folder are not followed. `create` skips them and lists them on standard error.
- A link you name directly is followed if its target is inside the base folder. Otherwise it is an error.
- `verify` follows a listed link only if its target is inside the base folder. Otherwise it reports `unsafe` and does not read it.
- `--strict` reports links the manifest does not list as extra, so a folder containing links that `create` skipped fails a strict check.

## Limits and security

- Absolute paths and paths containing `..` reject the whole manifest before any file is read. On Windows, so do backslashes and colons.
- Files are hashed in 1 MiB chunks. Manifests are limited to 50 million characters, and folders to one million entries.
- Names containing a backslash, newline or carriage return are escaped as current GNU coreutils does. Older versions, and `shasum`, do not understand the `\r` escape.
- Only text-style lines are read. The BSD style, `SHA256 (file) = …`, is rejected.
- File names must be valid UTF-8. Empty folders, permissions and timestamps are not recorded.
- Control characters in names are shown as escapes such as `\x1b`. Standard output from `create` is left exact when it is redirected.
- With `create . > SUMS`, the shell creates `SUMS` first, so it is listed as a changing file. Use `--output` instead.
- Do not verify a folder that someone else can change at the same time. A file can change after it has been checked, and a parent folder can be swapped for a link between the check and the read.

See [SECURITY.md](SECURITY.md) to report a vulnerability and [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.

## License

[MIT](LICENSE)
