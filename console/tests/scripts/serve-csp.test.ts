import assert from "node:assert/strict"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { after, test } from "node:test"

import { fileFor, pathOf, policy } from "../../scripts/serve-csp.ts"

const PAGES = fileURLToPath(new URL("../fixtures/pages", import.meta.url))
const TEMP = mkdtempSync(join(tmpdir(), "tadoru-serve-csp-"))
after(() => rmSync(TEMP, { recursive: true, force: true }))

test("fileFor finds the index.html of a folder, and a file as it is", () => {
  assert.equal(fileFor("/", PAGES), join(PAGES, "index.html"))
  assert.equal(fileFor("/nested/", PAGES), join(PAGES, "nested", "index.html"))
  assert.equal(fileFor("/nested/index.html", PAGES), join(PAGES, "nested", "index.html"))
})

test("fileFor finds nothing outside the folder, or for a missing file", () => {
  assert.equal(fileFor("/../package.json", PAGES), null)
  assert.equal(fileFor("/%2e%2e/package.json", PAGES), null)
  assert.equal(fileFor("/nothing/", PAGES), null)
})

test("fileFor finds nothing for a broken escape, and does not throw", () => {
  assert.equal(fileFor("/%E0%A4%A", PAGES), null)
})

test("policy adds the hashes of csp-hashes.json to script-src and style-src", () => {
  writeFileSync(
    join(TEMP, "csp-hashes.json"),
    JSON.stringify({ "script-src": ["'sha256-a'"], "style-src": ["'sha256-b'"] }),
  )
  assert.equal(
    policy(TEMP),
    "default-src 'self'; frame-ancestors 'none'; script-src 'self' 'sha256-a'; style-src 'self' 'sha256-b'",
  )
})

test("policy fails when csp-hashes.json is missing", () => {
  assert.throws(() => policy(join(TEMP, "missing")), /ENOENT/)
})

test("pathOf gives the path of a request target", () => {
  assert.equal(pathOf("/nested/?a=1"), "/nested/")
  assert.equal(pathOf(undefined), "/")
})

test("pathOf gives null for a target that is not a URL, and does not throw", () => {
  assert.equal(pathOf("//["), null)
})
