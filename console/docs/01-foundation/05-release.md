# The Hashes of the Policy

## What

The build of the console writes the SHA-256 of the styles of Sonner, so the server can allow them
in its content security policy. An inline script or an inline event handler stops the build.

Until decision 465 of 2026-11-10, this file also made a release: a zip file of `out/` with its
SHA-256, and a workflow that published it for each version tag. The server pinned that zip
(ADR-004). The server and the console are one repository now, and the server builds the console
from `console/` and embeds `out/` (server ADR-351, ADR-071). So the zip, `scripts/release.ts`, its
test and the workflow went.

## Why

Without the hashes of the styles, the toasts do not show under the policy of the server.

## Routes

The build calls no route. The server reads `out/csp-hashes.json` as it builds
(`crates/console-files/src/check.rs`), and adds the hashes to `style-src` (ADR-017). It refuses a
build without the file, or with a hash in `script-src`.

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

### States and words

The build shows nothing on the screen.

## Tasks

- [x] Write `scripts/csp-hashes.ts`, and run it after `next build`.
- [x] Make `scripts/serve-csp.ts` send the hashes.
- [x] Write `scripts/release.ts`. It went with the zip (decision 465).
- [x] Set `generateBuildId` from the git commit. Vite removed the need (ADR-045).
- [x] Write the release workflow. It went with the zip (decision 465).

## Testing

- `tests/scripts/csp-hashes.test.ts`: a build in `tests/fixtures/pages/` with no inline script
  gives an empty `script-src`. The inline scripts of `tests/fixtures/inline-script/` stop the
  build, and the message names each file and the first 80 characters of each script. Each build
  of `tests/fixtures/refused/` stops it too: a `src` in the value of another attribute, a script
  in a comment before an inline one, an `onload` attribute with a `javascript:` link, and `javascript:` spelled with character
  references, such as `java&#x73;cript:`. A script
  with `data-src` is inline, and a `>` in a quoted attribute does not end the tag. A test holds the hash of the CSS text of the installed Sonner. If an upgrade of
  Sonner changes that text, the test fails.
- `tests/scripts/serve-csp.test.ts`: `fileFor` gives `index.html` with 200 for each route, such
  as `/zones/a/` and `/x.js/`, and `404.html` with 404 for `/x.js`. It refuses a path outside the
  folder and a broken escape, as the server does, and `/INDEX.HTML` gets 404. The handler reads
  the raw path: `/a/../b`, `/a/%2e/b`, `/a\b` and `/x/../api/health` give 400, with no forward. `policy` adds both lists of hashes, and fails without `out/csp-hashes.json`.
- By hand: serve `out/` with the policy and the hashes, and make sure that the browser console
  shows no violation.
