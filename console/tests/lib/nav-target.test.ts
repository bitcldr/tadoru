import assert from "node:assert/strict"
import { test } from "node:test"

import { parseSearch, stringifySearch, textKeys, withLastSlash } from "../../lib/nav-target.ts"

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
  const search = textKeys(parseSearch("?name=a%20b&server=1"), ["name", "server"])
  assert.deepEqual(search, { name: "a b", server: "1" })
  assert.equal(stringifySearch(search), "?name=a%20b&server=1")
})

test("textKeys keeps only the keys that the address holds, as text", () => {
  assert.deepEqual(textKeys({}, ["tab"]), {})
  assert.deepEqual(textKeys({ tab: "cache", other: "x" }, ["tab"]), { tab: "cache" })
  assert.deepEqual(textKeys({ revision: "42" }, ["revision"]), { revision: "42" })
  assert.deepEqual(textKeys({ revision: 42 }, ["revision"]), {})
  assert.ok(!("tab" in textKeys({ id: "a" }, ["tab"])))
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
