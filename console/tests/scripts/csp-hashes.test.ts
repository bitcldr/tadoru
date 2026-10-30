import assert from "node:assert/strict"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { test } from "node:test"

import {
  cspHashes,
  EMPTY_STYLE_HASH,
  hashSource,
  inlineHandlers,
  inlineScripts,
  readSonnerCss,
  refuseInlineScripts,
  sonnerCss,
  sortedUnique,
} from "../../scripts/csp-hashes.ts"

// A build as Vite writes it, with no inline script, and a build with one.
const PAGES = fileURLToPath(new URL("../fixtures/pages/", import.meta.url))
const INLINE = fileURLToPath(new URL("../fixtures/inline-script/", import.meta.url))
// Builds that a weaker scan let through. Each one must stop the build.
const REFUSED = fileURLToPath(new URL("../fixtures/refused/", import.meta.url))
const ROOT = fileURLToPath(new URL("../../", import.meta.url))

// The hash of the CSS text of the installed Sonner (2.0.8). If an upgrade of
// Sonner changes its CSS, this test fails: check the new text, then change
// the hash here.
const SONNER_STYLE_HASH = "'sha256-StEaX+se6YS7pqjzrzMIA0KaX9zF/8zAhvQXZAe5epY='"

test("hashSource gives the base64 SHA-256 in the form of the policy", () => {
  assert.equal(hashSource(""), "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='")
})

test("each inline script gives its code, and a script with src gives none", () => {
  const html = readFileSync(`${INLINE}index.html`, "utf8")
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

test("an inline script in any page stops the build, and the message names its file and its code", () => {
  assert.throws(
    () => refuseInlineScripts(INLINE),
    (error: Error) =>
      error.message.includes("index.html: self.__next_f = self.__next_f || []") &&
      error.message.includes('nested/index.html: document.documentElement.classList.add("dark")'),
  )
  assert.throws(() => cspHashes(INLINE, ROOT), /inline code/)
})

test("a src inside the value of another attribute does not make a script external", () => {
  assert.throws(() => refuseInlineScripts(join(REFUSED, "src-in-value")), /index\.html: evil\(\)/)
})

test("a script in a comment does not hide the inline script after it", () => {
  assert.throws(() => refuseInlineScripts(join(REFUSED, "commented")), /index\.html: evil\(\)/)
  assert.deepEqual(inlineScripts('<!-- <script>a()</script> --><script src="/b.js"></script>'), [])
})

test("an event handler attribute and a javascript: address stop the build", () => {
  assert.throws(
    () => refuseInlineScripts(join(REFUSED, "handlers")),
    (error: Error) => error.message.includes('onload="go()"') && error.message.includes('href=" JavaScript:go()"'),
  )
  assert.deepEqual(inlineHandlers('<a href="/javascript:x" data-on="onload=x" class="online">'), [])
  assert.deepEqual(inlineHandlers("<form action='javascript:x'><img SRC=javascript:y>"), [
    'action="javascript:x"',
    'src="javascript:y"',
  ])
})

test("a javascript: address spelled with character references stops the build", () => {
  assert.throws(
    () => refuseInlineScripts(join(REFUSED, "references")),
    (error: Error) =>
      ["java&#x73;cript:go()", "&#106avascript:go()", "java&#x09;script:go()", "javascript&colon;go()"].every((value) =>
        error.message.includes(`href="${value}"`),
      ),
  )
  assert.deepEqual(inlineHandlers('<a href="/a?x=1&amp;y=java&#x73;cript:">'), [])
  assert.deepEqual(inlineHandlers('<a href="&amp;#106;avascript:x">'), [])
})

test("the message gives the first 80 characters of a long script", () => {
  const dir = mkdtempSync(join(tmpdir(), "csp-hashes-"))
  try {
    writeFileSync(join(dir, "index.html"), `<script>${"a".repeat(80)}b</script>`)
    assert.throws(
      () => refuseInlineScripts(dir),
      (error: Error) => error.message.endsWith(`index.html: ${"a".repeat(80)}`),
    )
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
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

test("cspHashes gives an empty script-src and the style hashes for a build with no inline script", () => {
  assert.doesNotThrow(() => refuseInlineScripts(PAGES))
  assert.deepEqual(cspHashes(PAGES, ROOT), {
    "script-src": [],
    "style-src": sortedUnique([SONNER_STYLE_HASH, EMPTY_STYLE_HASH]),
  })
})
