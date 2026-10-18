import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { test } from "node:test"

import {
  cspHashes,
  EMPTY_STYLE_HASH,
  hashSource,
  inlineScripts,
  readSonnerCss,
  scriptHashes,
  sonnerCss,
  sortedUnique,
} from "../../scripts/csp-hashes.ts"

const PAGES = fileURLToPath(new URL("../fixtures/pages/", import.meta.url))
const ROOT = fileURLToPath(new URL("../../", import.meta.url))

// The hash of the CSS text of the installed Sonner (2.0.8). If an upgrade of
// Sonner changes its CSS, this test fails: check the new text, then change
// the hash here.
const SONNER_STYLE_HASH = "'sha256-StEaX+se6YS7pqjzrzMIA0KaX9zF/8zAhvQXZAe5epY='"

function sha256(text: string): string {
  return `'sha256-${createHash("sha256").update(text).digest("base64")}'`
}

test("hashSource gives the base64 SHA-256 in the form of the policy", () => {
  assert.equal(hashSource(""), "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='")
})

test("each inline script gives its code, and a script with src gives none", () => {
  const html = readFileSync(`${PAGES}index.html`, "utf8")
  assert.deepEqual(inlineScripts(html), ["self.__next_f = self.__next_f || []", 'self.__next_f.push([1, "a"])'])
})

test("a script with data-src is inline, and a > in a quoted attribute does not end the tag", () => {
  const html = [
    '<script data-src="/a.js">one()</script>',
    '<script data-note="a > b">two()</script>',
    "<script data-note='c > d' src=\"/b.js\"></script>",
  ].join("")
  assert.deepEqual(inlineScripts(html), ["one()", "two()"])
})

test("the hashes of a folder hold each inline script of each page", () => {
  assert.deepEqual(
    scriptHashes(PAGES),
    sortedUnique([
      sha256("self.__next_f = self.__next_f || []"),
      sha256('self.__next_f.push([1, "a"])'),
      sha256('document.documentElement.classList.add("dark")'),
    ]),
  )
})

test("the list of hashes is sorted and has no duplicates", () => {
  const hashes = scriptHashes(PAGES)
  assert.equal(hashes.length, 3)
  assert.deepEqual(hashes, [...new Set(hashes)].sort())
})

test("sonnerCss reads the string of the __insertCSS call as JavaScript does", () => {
  assert.equal(sonnerCss('x();__insertCSS("a{content:\\"\\\\2014\\"}");y()'), 'a{content:"\\2014"}')
})

test("sonnerCss fails when the code has no __insertCSS call", () => {
  assert.throws(() => sonnerCss("export {}"), /no __insertCSS call/)
})

test("the hash of the CSS text of the installed Sonner is the known one", () => {
  const css = readSonnerCss(ROOT)
  assert.match(css, /^\[data-sonner-toaster\]/)
  assert.equal(hashSource(css), SONNER_STYLE_HASH)
})

test("the style hashes hold the Sonner CSS and the empty <style> element that Sonner adds first", () => {
  assert.equal(EMPTY_STYLE_HASH, "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='")
  assert.deepEqual(cspHashes(PAGES, ROOT)["style-src"], sortedUnique([SONNER_STYLE_HASH, EMPTY_STYLE_HASH]))
})

test("cspHashes gives both lists for a folder", () => {
  assert.deepEqual(cspHashes(PAGES, ROOT), {
    "script-src": sortedUnique([
      sha256("self.__next_f = self.__next_f || []"),
      sha256('self.__next_f.push([1, "a"])'),
      sha256('document.documentElement.classList.add("dark")'),
    ]),
    "style-src": sortedUnique([SONNER_STYLE_HASH, EMPTY_STYLE_HASH]),
  })
})
