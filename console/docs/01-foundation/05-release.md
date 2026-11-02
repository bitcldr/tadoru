# The Release

## What

A release of the console is a zip file of `out/` and its SHA-256. The build also writes the
SHA-256 of the styles of Sonner, so the server can allow them in its content security policy. An
inline script or an inline event handler stops the build. A workflow publishes the zip file and its SHA-256 for each version tag.

## Why

The server embeds one pinned build of the console (ADR-004). Without a zip file that is the same
on each build, the server cannot pin a digest. Without the hashes of the styles, the toasts
do not show under the policy of the server.

## Routes

The release calls no route. The server reads two of its outputs:

- `out/csp-hashes.json`, to add the hashes to `script-src` and `style-src` (ADR-017). The server
  reads it as it builds (`crates/console-files/src/check.rs`), and refuses a release without it.
- The SHA-256 of the zip file, to pin the build (A1, A2).

## Design

### The hashes of the policy

`scripts/csp-hashes.ts` reads every `.html` file in `out/`, and writes `out/csp-hashes.json`:

```json
{ "script-src": [], "style-src": ["'sha256-...'"] }
```

The `script-src` list is always empty (ADR-045). The script reads each `.html` file without its
HTML comments. A `<script>` with an attribute named `src` is no inline script. Three finds stop
the build: an inline script, an event handler attribute such as `onload`, and a `javascript:`
address in `href`, `src` or `action`. The message names the file and the first 80 characters of
each find. In an address, the script decodes each numeric character reference and the named ones
that can spell `javascript:`, such as `&colon;`, and drops spaces and control characters. Each list is sorted and has no duplicates. The `style-src` list holds the hash of the CSS text
that Sonner adds in a `<style>` element (ADR-017). The script reads that text from the
`__insertCSS("...")` call in `node_modules/sonner/dist/index.mjs`. The list also holds the hash of
the empty string. Sonner adds the empty `<style>` element to the page first and adds the CSS text
after, so the browser checks the empty element once. An empty element does nothing. `pnpm build`
runs the script after `vite build`. `scripts/serve-csp.ts` of `01-shell.md` sends both lists with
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

Vite names each file of `assets/` by a hash of its content, so two builds of one commit write the
same files. The build ID of Next.js from the git commit went with the move to Vite (ADR-045).

### The workflow

`.github/workflows/release.yml` runs on a tag `v*`:

1. Check out the tag without keeping the token in `.git/config`. So `pnpm install` and the build
   cannot read the token. Only the publish step gets it.
2. Refuse a tag that differs from the version in `package.json`.
3. Run the checks.
4. Build two times, and compare the digests.
5. Publish the zip file and its SHA-256 to the GitHub release of the tag, with `gh release create`.
   A tag with a suffix, such as `v0.1.0-alpha.1`, makes a pre-release.

`jdx/mise-action` installs Node and pnpm in the versions of `mise.toml`. Each action is pinned to
the SHA of its commit.

### States and words

The release shows nothing on the screen.

## Tasks

- [x] Write `scripts/csp-hashes.ts`, and run it after `next build`.
- [x] Make `scripts/serve-csp.ts` send the hashes.
- [x] Write `scripts/release.ts`.
- [x] Set `generateBuildId` from the git commit. Vite removed the need (ADR-045).
- [x] Write the release workflow.

## Testing

- `tests/scripts/csp-hashes.test.ts`: a build in `tests/fixtures/pages/` with no inline script
  gives an empty `script-src`. The inline scripts of `tests/fixtures/inline-script/` stop the
  build, and the message names each file and the first 80 characters of each script. Each build
  of `tests/fixtures/refused/` stops it too: a `src` in the value of another attribute, a script
  in a comment before an inline one, an `onload` attribute with a `javascript:` link, and `javascript:` spelled with character
  references, such as `java&#x73;cript:`. A script
  with `data-src` is inline, and a `>` in a quoted attribute does not end the tag. A test holds the hash of the CSS text of the installed Sonner. If an upgrade of
  Sonner changes that text, the test fails.
- `tests/scripts/release.test.ts`: two runs over one folder give one digest. The `.sha256` file has
  the format of `sha256sum`. A test reads the central directory of the zip back. It finds each file
  with its size and its CRC (cyclic redundancy check, a checksum of the file). A file that does
  not get smaller is stored. A path that is not ASCII keeps its UTF-8 bytes. More than 65 535 files
  fail with a message.
- `tests/scripts/serve-csp.test.ts`: `fileFor` gives `index.html` with 200 for each route, such
  as `/zones/a/` and `/x.js/`, and `404.html` with 404 for `/x.js`. It refuses a path outside the
  folder and a broken escape, as the server does, and `/INDEX.HTML` gets 404. The handler reads
  the raw path: `/a/../b`, `/a/%2e/b`, `/a\b` and `/x/../api/health` give 400, with no forward. `policy` adds both lists of hashes, and fails without `out/csp-hashes.json`.
- By hand: serve `out/` with the policy and the hashes, and make sure that the browser console
  shows no violation.
