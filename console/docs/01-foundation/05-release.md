# The Release

## What

A release of the console is a zip file of `out/` and its SHA-256. The build also writes the
SHA-256 of each inline script, so the server can allow those scripts in its content security
policy. A workflow publishes the zip file and its SHA-256 for each version tag.

## Why

The server embeds one pinned build of the console (ADR-004). Without a zip file that is the same
on each build, the server cannot pin a digest. Without the hashes of the inline scripts, the pages
do not run under the policy of the server.

## Routes

The release calls no route. The server reads two of its outputs:

- `out/csp-hashes.json`, to add the hashes to `script-src` and `style-src` (ADR-017). The server
  does not do this yet. It is a server request in `docs/99-reference/server-requests.md`.
- The SHA-256 of the zip file, to pin the build (A1, A2).

## Design

### The hashes of the inline scripts

A Next.js export puts inline scripts in each page. `scripts/csp-hashes.ts` reads every `.html`
file in `out/`, and writes `out/csp-hashes.json`:

```json
{ "script-src": ["'sha256-...'"], "style-src": ["'sha256-...'"] }
```

The `script-src` list holds the hash of every inline script of every page, sorted and with no
duplicates. A script with `src` gives no hash. The `style-src` list holds the hash of the CSS text
that Sonner adds in a `<style>` element (ADR-017). The script reads that text from the
`__insertCSS("...")` call in `node_modules/sonner/dist/index.mjs`. The list also holds the hash of
the empty string. Sonner adds the empty `<style>` element to the page first and adds the CSS text
after, so the browser checks the empty element once. An empty element does nothing. `pnpm build`
runs the script after `next build`. `scripts/serve-csp.ts` of `01-shell.md` sends both lists with
the policy, so a person can make sure that the browser console shows no violation.

### The zip file

`scripts/release.ts` zips `out/` into `dist/`:

- `dist/tadoru-console-<version>.zip`, where the version comes from `package.json`.
- `dist/tadoru-console-<version>.zip.sha256`, in the format of `sha256sum`.

The script uses `node:zlib` (`deflateRawSync` and `crc32`), so it needs no new dependency. Every
entry has the time 1980-01-01 00:00, and the entries are sorted by path. Two runs over one folder
give one digest.

The script deflates each file. A file that does not get smaller is stored as it is. No entry has
an extra field. Run `pnpm build` first. Then `pnpm release` zips `out/`.

`next.config.ts` sets `generateBuildId` to the git commit, because the default build ID is random
and changes the files of each build. `scripts/build-id.ts` reads the commit. If git is not there,
the build ID is `dev`, and the build writes a warning.

### The workflow

`.github/workflows/release.yml` runs on a tag `v*`:

1. Check out the tag without keeping the token in `.git/config`. So `pnpm install` and the build
   cannot read the token. Only the publish step gets it.
2. Refuse a tag that differs from the version in `package.json`.
3. Run the checks.
4. Build two times, and compare the digests.
5. Publish the zip file and its SHA-256 to the GitHub release of the tag, with `gh release create`.

`jdx/mise-action` installs Node and pnpm in the versions of `mise.toml`. Each action is pinned to
the SHA of its commit.

### States and words

The release shows nothing on the screen.

## Tasks

- [x] Write `scripts/csp-hashes.ts`, and run it after `next build`.
- [x] Make `scripts/serve-csp.ts` send the hashes.
- [x] Write `scripts/release.ts`.
- [x] Set `generateBuildId` from the git commit.
- [x] Write the release workflow.

## Testing

- `tests/scripts/csp-hashes.test.ts`, over two small HTML files in `tests/fixtures/pages/`: each
  inline script gives its hash, a script with `src` gives none, and the list is sorted and has no
  duplicates. A script with `data-src` is inline, and a `>` in a quoted attribute does not end the
  tag. A test holds the hash of the CSS text of the installed Sonner. If an upgrade of
  Sonner changes that text, the test fails.
- `tests/scripts/release.test.ts`: two runs over one folder give one digest. The `.sha256` file has
  the format of `sha256sum`. A test reads the central directory of the zip back. It finds each file
  with its size and its CRC (cyclic redundancy check, a checksum of the file). A file that does
  not get smaller is stored. A path that is not ASCII keeps its UTF-8 bytes. More than 65 535 files
  fail with a message. A test holds the
  build ID to the git commit, and to `dev` without git.
- `tests/scripts/serve-csp.test.ts`: `fileFor` finds nothing outside the folder or for a broken
  escape. `policy` adds both lists of hashes, and fails without `out/csp-hashes.json`.
- By hand: serve `out/` with the policy and the hashes, and make sure that the browser console
  shows no violation.
