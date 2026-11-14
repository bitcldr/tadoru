import assert from "node:assert/strict"
import { test } from "node:test"

import type { CacheEntry, CacheView } from "../../../lib/api/cache.ts"
import { activeTab, answerCount, belowHidden, partsOf, tabsOf, type TabParts } from "../../../features/cache/tabs.ts"

// A view of a name with nothing in it. Each test adds the parts it needs.
function view(parts: Partial<TabParts> = {}): TabParts {
  return {
    name: "example.com.",
    below: [],
    more: null,
    names_hidden: false,
    entries: [],
    tailored: [],
    does_not_exist: null,
    denied_by: null,
    delegation: null,
    ...parts,
  }
}

const ENTRY: CacheEntry = { type: "A", kind: "records", ttl: 60, stale: false, validation: "insecure", records: [] }
const TAILORED = { type: "A", ttl: 60, records: [], network: "192.0.2.0/24" }
const DENIAL: NonNullable<CacheView["does_not_exist"]> = {
  ttl: 60,
  stale: false,
  validation: "insecure",
  soa: "example.com. 60 IN SOA a. b. 1 2 3 4 5",
}
const CUT = {
  ttl: 3600,
  failing: false,
  servers: [
    { name: "a.iana-servers.net.", addresses: [] },
    { name: "b.iana-servers.net.", addresses: [] },
  ],
}
const BELOW = [
  { label: "mail", names: 1 },
  { label: "www", names: 3 },
]

const ids = (parts: TabParts) => tabsOf(parts).map((tab) => tab.id)

test("each tab with something in it shows, in the order of the page", () => {
  const full = view({ below: BELOW, entries: [ENTRY], delegation: CUT })
  assert.deepEqual(tabsOf(full), [
    { id: "below", label: "cache.namesBelow", count: { key: "cache.count", values: { total: 2 } } },
    { id: "answers", label: "cache.answers", count: { key: "cache.count", values: { total: 1 } } },
    { id: "cut", label: "cache.delegation", count: { key: "cache.count", values: { total: 2 } } },
  ])
})

test("a tab with nothing in it does not show", () => {
  assert.deepEqual(ids(view()), [])
  assert.deepEqual(ids(view({ entries: [ENTRY] })), ["answers"])
  assert.deepEqual(ids(view({ below: BELOW })), ["below"])
  assert.deepEqual(ids(view({ delegation: CUT })), ["cut"])
  assert.deepEqual(ids(view({ below: BELOW, delegation: CUT })), ["below", "cut"])
})

// With store_names off, the server sends the cut with no server
// (crates/api/src/cache.rs). The cut still has its time left and its
// failing line, so the tab shows, and its count does not say 0 servers.
test("a zone cut whose servers the privacy settings hide shows with no count", () => {
  const hidden = view({ names_hidden: true, delegation: { ...CUT, servers: [] } })
  assert.deepEqual(tabsOf(hidden), [{ id: "cut", label: "cache.delegation", count: null }])
  const root = view({ name: ".", names_hidden: true, delegation: { ...CUT, servers: [] } })
  assert.deepEqual(
    tabsOf(root).map((tab) => [tab.id, tab.count]),
    [
      ["below", null],
      ["cut", null],
    ],
  )
})

// Where the names show, a cut with no server keeps the count 0.
test("a zone cut with no server, where the names show, has the count 0", () => {
  const [cut] = tabsOf(view({ delegation: { ...CUT, servers: [] } }))
  assert.deepEqual(cut, { id: "cut", label: "cache.delegation", count: { key: "cache.count", values: { total: 0 } } })
})

// The line of the root points at "Names below", so the root keeps the tab
// with the line "Hidden by privacy settings".
test("names that the privacy settings hide keep their tab at the root, with no count", () => {
  const root = view({ name: ".", names_hidden: true })
  assert.deepEqual(tabsOf(root), [{ id: "below", label: "cache.namesBelow", count: null }])
  assert.equal(belowHidden(root), false)
})

// Elsewhere a line under the name says so, and that line is not the content
// of a tab.
test("names that the privacy settings hide give no tab below another name", () => {
  const empty = view({ names_hidden: true })
  assert.deepEqual(tabsOf(empty), [])
  assert.deepEqual(partsOf(empty, undefined), { kind: "empty" })
  assert.equal(belowHidden(empty), true)
  const one = view({ names_hidden: true, entries: [ENTRY] })
  assert.deepEqual(partsOf(one, "below"), {
    kind: "one",
    tab: { id: "answers", label: "cache.answers", count: { key: "cache.count", values: { total: 1 } } },
  })
  assert.equal(belowHidden(one), true)
  assert.equal(belowHidden(view({ entries: [ENTRY] })), false)
})

// The page has read only the first labels while the server has more, so the
// count says that more come.
test("the count of the names below says that more come while the server has more", () => {
  const [below] = tabsOf(view({ below: BELOW, more: "www" }))
  assert.deepEqual(below?.count, { key: "cache.countMore", values: { total: 2 } })
})

test("Answers counts the entries, the answers for client networks and each denial", () => {
  assert.equal(answerCount(view({ entries: [ENTRY, { ...ENTRY, type: "AAAA" }] })), 2)
  assert.equal(answerCount(view({ tailored: [TAILORED] })), 1)
  assert.equal(answerCount(view({ does_not_exist: DENIAL })), 1)
  // A denial with no SOA still tells that the name does not exist.
  assert.equal(answerCount(view({ does_not_exist: { ttl: 60, stale: false, validation: "insecure" } })), 1)
  assert.equal(answerCount(view({ denied_by: "com." })), 1)
  assert.equal(answerCount(view({ entries: [ENTRY], tailored: [TAILORED], does_not_exist: DENIAL })), 3)
  // A denial alone is something in the tab, so the tab shows.
  assert.deepEqual(ids(view({ denied_by: "com." })), ["answers"])
})

test("the root opens on the first tab that shows, so on Names below when names are below it", () => {
  const root = view({ name: ".", below: BELOW, entries: [ENTRY], delegation: CUT })
  assert.equal(activeTab(undefined, tabsOf(root), "."), "below")
  // A root with no names below opens on the first tab that shows.
  const bare = view({ name: ".", entries: [ENTRY], delegation: CUT })
  assert.equal(activeTab(undefined, tabsOf(bare), "."), "answers")
})

test("a name with answers opens on Answers", () => {
  const name = view({ below: BELOW, entries: [ENTRY], delegation: CUT })
  assert.equal(activeTab(undefined, tabsOf(name), name.name), "answers")
})

test("a name with no answers opens on Names below, or on Zone cut with no names below", () => {
  const name = view({ below: BELOW, delegation: CUT })
  assert.equal(activeTab(undefined, tabsOf(name), name.name), "below")
  const cut = view({ delegation: CUT })
  assert.equal(activeTab(undefined, tabsOf(cut), cut.name), "cut")
})

test("the tab of the address opens when it shows", () => {
  const name = view({ below: BELOW, entries: [ENTRY], delegation: CUT })
  const tabs = tabsOf(name)
  assert.equal(activeTab("cut", tabs, name.name), "cut")
  assert.equal(activeTab("below", tabs, name.name), "below")
  assert.equal(activeTab("cut", tabsOf(view({ name: ".", below: BELOW, delegation: CUT })), "."), "cut")
})

test("a bad tab in the address, or a tab that does not show, gives the default", () => {
  const name = view({ below: BELOW, entries: [ENTRY] })
  const tabs = tabsOf(name)
  for (const requested of ["", "Answers", "zone-cut", "cut", "toString", null, undefined]) {
    assert.equal(activeTab(requested, tabs, name.name), "answers", String(requested))
  }
  assert.equal(activeTab("cut", [], name.name), null)
})

test("no tab gives the empty state, and one tab shows alone with no tab bar", () => {
  assert.deepEqual(partsOf(view(), "answers"), { kind: "empty" })
  assert.deepEqual(partsOf(view({ below: BELOW, more: "www" }), "answers"), {
    kind: "one",
    tab: { id: "below", label: "cache.namesBelow", count: { key: "cache.countMore", values: { total: 2 } } },
  })
  assert.equal(partsOf(view({ delegation: CUT }), undefined).kind, "one")
})

test("two tabs or more show the tab bar with the active tab", () => {
  const layout = partsOf(view({ below: BELOW, entries: [ENTRY] }), "below")
  assert.equal(layout.kind, "tabs")
  assert.equal(layout.kind === "tabs" ? layout.active : null, "below")
  const fallback = partsOf(view({ below: BELOW, entries: [ENTRY] }), "cut")
  assert.equal(fallback.kind === "tabs" ? fallback.active : null, "answers")
  assert.deepEqual(fallback.kind === "tabs" ? fallback.tabs.map((tab) => tab.id) : null, ["below", "answers"])
})
