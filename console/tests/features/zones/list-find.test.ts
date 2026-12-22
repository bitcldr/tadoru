import assert from "node:assert/strict"
import { test } from "node:test"

import {
  findZones,
  kindCounts,
  listHref,
  nextSort,
  sortZones,
  troubledCount,
  viewOf,
  zonesSearch,
} from "../../../features/zones/list-find.ts"
import { zoneRows } from "../../../features/zones/view.ts"
import type { ZoneRow } from "../../../lib/api/zones.ts"

const NOW = Date.UTC(2026, 11, 22)
const zone = (id: string, name: string, more: Partial<ZoneRow> = {}): ZoneRow =>
  ({ id, name, kind: "primary", state: "static", enabled: true, records: 3, serial: 1, ...more }) as ZoneRow

const ROWS = zoneRows(
  [
    zone("home", "home.arpa.", { records: 68, serial: 9 }),
    zone("lab", "lab.example.", { records: 2403, serial: 2, serving: "stopped", reason: "The journal is gone." }),
    zone("org", "example.org.", { state: "dynamic", records: 5, serial: 4, records_off: 1 }),
    zone("cat", "catalog.example.", { kind: "catalog", records: 3 }),
    zone("copy", "backup.example.", { kind: "secondary", serving: "unloaded", records: undefined, serial: undefined }),
  ],
  NOW,
)
const ids = (rows: readonly { id: string }[]) => rows.map((row) => row.id)
const view = (search: Record<string, string>) => viewOf(zonesSearch(search))

test("the address holds the view, and a default stays out of it", () => {
  assert.deepEqual(view({}), { q: "", kind: "", troubled: false, sort: "name", order: "asc" })
  assert.deepEqual(view({ sort: "nope", order: "up", only: "x" }), view({}), "a word that the page does not know")
  assert.deepEqual(listHref(view({})), { to: "/zones/", search: {} })
  const search = { q: "ex", kind: "primary", only: "trouble", sort: "records", order: "desc" }
  assert.deepEqual(listHref(view(search)).search, search)
})

test("the text finds a part of the name in any case, with a kind and with trouble", () => {
  assert.deepEqual(ids(findZones(ROWS, view({ q: " EXAMPLE " }))).sort(), ["cat", "copy", "lab", "org"])
  assert.deepEqual(ids(findZones(ROWS, view({ q: "example", kind: "primary" }))).sort(), ["lab", "org"])
  assert.deepEqual(ids(findZones(ROWS, view({ only: "trouble" }))).sort(), ["copy", "lab"])
  assert.deepEqual(ids(findZones(ROWS, view({ q: "example.org." }))), ["org"], "with its last dot")
})

test("each kind of the list has its count, in one order, and the counts follow the text", () => {
  assert.deepEqual(
    kindCounts(ROWS, "").map(({ kind, count }) => [kind, count]),
    [
      ["primary", 3],
      ["secondary", 1],
      ["catalog", 1],
    ],
  )
  assert.deepEqual(
    kindCounts(ROWS, "home").map(({ count }) => count),
    [1, 0, 0],
  )
  assert.equal(troubledCount(ROWS, ""), 2)
  assert.equal(troubledCount(ROWS, "backup"), 1)
})

test("a zone that somebody turned off needs no attention, and a frozen one does", () => {
  const rows = zoneRows(
    [
      zone("off", "a.example.", { serving: "off", reason: "zone.toml turns the zone off" }),
      zone("ice", "b.example.", { state: "frozen", frozen_since: NOW / 1000 - 60 }),
    ],
    NOW,
  )
  assert.deepEqual(ids(findZones(rows, view({ only: "trouble" }))), ["ice"])
})

test("a column sorts, equal zones stay by name, and a zone with no number comes last", () => {
  assert.deepEqual(ids(sortZones(ROWS, "name", "asc")), ["copy", "cat", "org", "home", "lab"])
  assert.deepEqual(ids(sortZones(ROWS, "name", "desc")), ["lab", "home", "org", "cat", "copy"])
  assert.deepEqual(ids(sortZones(ROWS, "records", "desc")), ["lab", "home", "org", "cat", "copy"])
  assert.deepEqual(ids(sortZones(ROWS, "records", "asc")), ["cat", "org", "home", "lab", "copy"])
  assert.deepEqual(ids(sortZones(ROWS, "kind", "asc")), ["org", "home", "lab", "copy", "cat"])
  // The worst state first: a zone that stopped, then the copy that is not there yet.
  assert.deepEqual(ids(sortZones(ROWS, "state", "desc")).slice(0, 2), ["lab", "copy"])
})

test("a second click turns the order round, and another column starts with its own order", () => {
  assert.deepEqual(nextSort({ sort: "name", order: "asc" }, "name"), { sort: "name", order: "desc" })
  assert.deepEqual(nextSort({ sort: "name", order: "asc" }, "records"), { sort: "records", order: "desc" })
  assert.deepEqual(nextSort({ sort: "records", order: "desc" }, "state"), { sort: "state", order: "desc" })
  assert.deepEqual(nextSort({ sort: "state", order: "desc" }, "kind"), { sort: "kind", order: "asc" })
})
