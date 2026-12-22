// The list of the cache page: what the address says, what the search field asks for, which rows are
// folders, and the states that a row says.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { BelowEntry, CacheView } from "../../../lib/api/cache.ts"
import {
  belowNames,
  domainOf,
  exactName,
  isFolder,
  listHref,
  listOf,
  marksOf,
  noteOf,
  rowMarks,
  searchText,
  topOf,
} from "../../../features/cache/list.ts"

const entry = (label: string, names: number, types: BelowEntry["types"] = []): BelowEntry => ({ label, names, types })

test("listOf reads the text, the state and the order of the address, and drops a value it does not know", () => {
  assert.deepEqual(listOf({}), { text: "", state: null, order: "most-names" })
  assert.deepEqual(listOf({ find: "news", state: "failed", order: "name" }), {
    text: "news",
    state: "failed",
    order: "name",
  })
  assert.deepEqual(listOf({ state: "live", order: "size" }), { text: "", state: null, order: "most-names" })
})

// The list stays as it is while the user opens one name after another, and Back brings it back.
test("listHref keeps the list and the open name, and leaves out each default", () => {
  const list = { text: "news", state: "stale", order: "name" } as const
  assert.deepEqual(listHref(list, "www.example.com."), {
    to: "/cache/",
    search: { name: "www.example.com.", find: "news", state: "stale", order: "name" },
  })
  assert.deepEqual(listHref(listOf({}), "."), { to: "/cache/", search: {} })
  assert.deepEqual(listHref(listOf({}), "50%.example.", true).search, { name: "50%.example.", server: "1" })
})

test("searchText gives the text that the server takes", () => {
  assert.equal(searchText("  Cedar-News "), "cedar-news")
  assert.equal(searchText("two\\032words"), "two\\032words")
  assert.equal(searchText(""), "")
  // A whole name in Unicode becomes its A-label, as in the lookup.
  assert.equal(searchText("b\u00fccher.example"), "xn--bcher-kva.example")
})

test("searchText refuses a text that no name holds", () => {
  assert.equal(searchText("two words"), null)
  assert.equal(searchText("a".repeat(254)), null)
})

// A text with a dot can be a whole name, so the page offers to open it, cached or not.
test("exactName gives the name of a text with a dot, and nothing for a part of a name", () => {
  assert.equal(exactName("www.example.com", false), "www.example.com")
  assert.equal(exactName("example.com.", false), "example.com.")
  assert.equal(exactName("news", false), null)
  assert.equal(exactName("news.", false), null)
  assert.equal(exactName("a..b", false), null)
  assert.equal(exactName("", true), null)
})

// With the names hidden, nothing lists a name, so the field opens a name of one label too.
test("exactName opens a name of one label where the names are hidden", () => {
  assert.equal(exactName("printer", true), "printer")
})

test("a label is a folder where names stand below it", () => {
  assert.equal(isFolder(entry("com", 260)), true)
  assert.equal(isFolder(entry("lan", 1)), true, "the one name is below the label, which holds nothing")
  assert.equal(isFolder(entry("printer", 1, [{ type: "A", state: "live" }])), false)
  assert.equal(isFolder({ ...entry("gone", 1), does_not_exist: "live" }), false)
})

test("topOf and domainOf give the last label and the last two labels of a name", () => {
  assert.equal(topOf("www.example.com."), "com")
  assert.equal(domainOf("www.example.com."), "example.com.")
  assert.equal(domainOf("com."), "com.")
  assert.equal(topOf("."), null)
  assert.equal(domainOf("a\\.b.example.com."), "example.com.")
})

test("marksOf names each type that failed and each stale type, and says no word for a live name", () => {
  const types: BelowEntry["types"] = [
    { type: "A", state: "live" },
    { type: "AAAA", state: "failed" },
    { type: "HTTPS", state: "failed" },
    { type: "MX", state: "stale" },
  ]
  assert.deepEqual(marksOf({ types }), [
    { key: "cache.typesFailed", values: { types: "AAAA, HTTPS" }, color: "crimson" },
    { key: "cache.typesStale", values: { types: "MX" }, color: "ochre" },
  ])
  assert.deepEqual(marksOf({ types: [{ type: "A", state: "live" }] }), [])
})

// Most of a cache is stale in normal use, because the server keeps old answers for days. So a row of
// the list says a stale type only while the list shows the stale names, and a failure always.
test("rowMarks leaves out what is stale, except in the list of the stale names", () => {
  const types: BelowEntry["types"] = [
    { type: "A", state: "failed" },
    { type: "MX", state: "stale" },
  ]
  const keysOf = (state: "failed" | "stale" | null) => rowMarks({ types }, state).map((mark) => mark.key)
  assert.deepEqual(keysOf(null), ["cache.typesFailed"])
  assert.deepEqual(keysOf("failed"), ["cache.typesFailed"])
  assert.deepEqual(keysOf("stale"), ["cache.typesFailed", "cache.typesStale"])
  // A name that does not exist keeps its words, and says nothing of its age.
  assert.deepEqual(rowMarks({ types: [], does_not_exist: "stale" }, null), [
    { key: "cache.nameGone", values: {}, color: null },
  ])
})

test("marksOf says that a name does not exist, and where that answer is stale", () => {
  assert.deepEqual(marksOf({ types: [], does_not_exist: "live" }), [{ key: "cache.nameGone", values: {}, color: null }])
  assert.deepEqual(marksOf({ types: [], does_not_exist: "stale" }), [
    { key: "cache.nameGoneStale", values: {}, color: "ochre" },
  ])
})

const view = (name: string, below: BelowEntry[], more: Partial<CacheView> = {}): CacheView =>
  ({
    name,
    below,
    below_total: below.length,
    entries: [],
    tailored: [],
    names_hidden: false,
    ...more,
  }) as unknown as CacheView

const a = { type: "A" } as CacheView["entries"][number]

// The number beside a name in the list counts the name itself where it holds answers, so the note
// says both parts of it.
test("noteOf says how many names there are, the open name and those below", () => {
  const below = [entry("www", 1), entry("cdn", 3)]
  assert.equal(belowNames(view("example.com.", below)), 4)
  assert.deepEqual(noteOf(view("example.com.", below, { entries: [a] })), {
    key: "cache.noteBoth",
    values: { total: 5, below: 4 },
  })
  assert.deepEqual(noteOf(view("example.com.", below)), { key: "cache.noteBelow", values: { count: 4 } })
  assert.deepEqual(noteOf(view("com.", below)), { key: "cache.noteTop", values: { count: 4, domains: 2 } })
})

test("noteOf says nothing where the page cannot know the count, or has none to say", () => {
  assert.equal(noteOf(view("www.example.com.", [], { entries: [a] })), null)
  assert.equal(noteOf(view("example.com.", [entry("www", 1)], { below_total: 1200 })), null)
  assert.equal(noteOf(view("example.com.", [], { names_hidden: true })), null)
})
