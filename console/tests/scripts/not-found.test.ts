import assert from "node:assert/strict"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"

import { writeNotFound } from "../../scripts/not-found.ts"

test("404.html is a copy of index.html", () => {
  const dir = mkdtempSync(join(tmpdir(), "not-found-"))
  try {
    const page = '<!doctype html><div id="root"></div><script type="module" src="/assets/a.js"></script>'
    writeFileSync(join(dir, "index.html"), page)
    writeFileSync(join(dir, "404.html"), "old")
    writeNotFound(dir)
    assert.equal(readFileSync(join(dir, "404.html"), "utf8"), page)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("a folder without index.html fails", () => {
  const dir = mkdtempSync(join(tmpdir(), "not-found-"))
  try {
    assert.throws(() => writeNotFound(dir), /ENOENT/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
