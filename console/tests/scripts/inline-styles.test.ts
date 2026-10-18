import assert from "node:assert/strict"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"

import { inlineStyles, strayStyles } from "../../scripts/inline-styles.ts"

test("inlineStyles finds each tag that has a style attribute", () => {
  const html = '<div class="a"><span style="width:4px">x</span><svg><rect style="fill:red"/></svg></div>'
  assert.deepEqual(inlineStyles(html), ['<span style="width:4px">', '<rect style="fill:red"/>'])
})

test("inlineStyles finds no style attribute in a page without one", () => {
  assert.deepEqual(inlineStyles('<div class="flex" data-style="x"><p>style=</p></div>'), [])
})

test("inlineStyles skips the tags of the sidebar", () => {
  const html = [
    '<div data-slot="sidebar-wrapper" style="--sidebar-width:16rem">',
    '<div data-slot="sidebar" style="--sidebar-width:18rem">',
    '<div data-sidebar="menu-skeleton-text" style="--skeleton-width:70%">',
    '<div class="recharts-wrapper" style="position:relative">',
  ].join("")
  assert.deepEqual(inlineStyles(html), ['<div class="recharts-wrapper" style="position:relative">'])
})

test("strayStyles names each page with a style attribute outside the sidebar", () => {
  const dir = mkdtempSync(join(tmpdir(), "inline-styles-"))
  try {
    mkdirSync(join(dir, "queries"))
    writeFileSync(join(dir, "index.html"), '<div data-slot="sidebar-wrapper" style="--a:1"></div>')
    writeFileSync(join(dir, "queries", "index.html"), '<svg><g style="opacity:1"></g></svg>')
    writeFileSync(join(dir, "notes.txt"), '<g style="opacity:1">')
    assert.deepEqual(strayStyles(dir), [{ file: join("queries", "index.html"), tags: ['<g style="opacity:1">'] }])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
