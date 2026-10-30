import assert from "node:assert/strict"
import { test } from "node:test"

import {
  hrefTarget,
  type Click,
  movesInConsole,
  parseSearch,
  stringifySearch,
  withLastSlash,
} from "../../lib/nav-target.ts"

const BASE = "http://127.0.0.1:3100/settings/dns/?tab=cache"

test("the search reads every value as text", () => {
  assert.deepEqual(parseSearch("?revision=42&name=123"), { revision: "42", name: "123" })
  assert.deepEqual(parseSearch("name=a%20b&server=1"), { name: "a b", server: "1" })
  assert.deepEqual(parseSearch(""), {})
})

test("the search writes text, and leaves out a value that is not text", () => {
  assert.equal(stringifySearch({ name: "a b", server: "1" }), "?name=a%20b&server=1")
  assert.equal(stringifySearch({ next: "/cache/?name=x" }), "?next=%2Fcache%2F%3Fname%3Dx")
  assert.equal(stringifySearch({ range: undefined, page: 2 }), "")
  assert.equal(stringifySearch({}), "")
})

test("a cache address comes through as the same text", () => {
  const target = hrefTarget("/cache/?name=a%20b&server=1", BASE)
  assert.deepEqual(target, { to: "/cache/", search: { name: "a b", server: "1" }, resetScroll: true })
  assert.equal(`${target.to}${stringifySearch(target.search)}`, "/cache/?name=a%20b&server=1")
  assert.deepEqual(parseSearch(stringifySearch(target.search)), target.search)
})

test("a target keeps the path and reads the query of the address", () => {
  assert.deepEqual(hrefTarget("/zones/", BASE), { to: "/zones/", search: {}, resetScroll: true })
  assert.deepEqual(hrefTarget("/login/?next=%2Fcache%2F%3Fname%3Dx", BASE), {
    to: "/login/",
    search: { next: "/cache/?name=x" },
    resetScroll: true,
  })
})

test("a change of the query string alone keeps the place of the page", () => {
  assert.deepEqual(hrefTarget("?tab=tokens", BASE), {
    to: "/settings/dns/",
    search: { tab: "tokens" },
    resetScroll: false,
  })
  assert.equal(hrefTarget("/settings/dns/", BASE).resetScroll, false)
  assert.equal(hrefTarget("/settings/node/?tab=cache", BASE).resetScroll, true)
})

const PLAIN: Click = { button: 0, ctrlKey: false, metaKey: false, shiftKey: false, altKey: false }

test("a plain click moves inside the console", () => {
  assert.ok(movesInConsole(PLAIN, {}))
  assert.ok(movesInConsole(PLAIN, { target: "_self" }))
  assert.ok(movesInConsole(PLAIN, { target: "" }))
})

test("a click with a modifier, another button or a target leaves it to the browser", () => {
  for (const key of ["ctrlKey", "metaKey", "shiftKey", "altKey"] as const) {
    assert.ok(!movesInConsole({ ...PLAIN, [key]: true }, {}), key)
  }
  assert.ok(!movesInConsole({ ...PLAIN, button: 1 }, {}))
  assert.ok(!movesInConsole(PLAIN, { target: "_blank" }))
})

test("a path without its last slash takes it", () => {
  assert.equal(withLastSlash("/settings/dns"), "/settings/dns/")
  assert.equal(withLastSlash("/nothing"), "/nothing/")
})

test("a path that ends in a slash, or whose last part holds a dot, keeps its form", () => {
  assert.equal(withLastSlash("/"), null)
  assert.equal(withLastSlash("/settings/dns/"), null)
  assert.equal(withLastSlash("/nothing.txt"), null)
  assert.equal(withLastSlash("/a.b/c"), "/a.b/c/")
  assert.equal(withLastSlash("/x.js/"), null)
})
