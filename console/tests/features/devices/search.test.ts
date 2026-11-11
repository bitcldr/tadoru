import assert from "node:assert/strict"
import { test } from "node:test"

import type { DevicePolicy } from "../../../lib/api/devices.ts"
import {
  changedPages,
  hiddenChanges,
  inGroup,
  matches,
  noMatchPhrase,
  PAGE_SIZE,
  pageMoves,
  pageOfKey,
  pageOfStart,
  pagePlace,
  pageRows,
  pagerShows,
  placeOfKey,
  placePhrase,
  searchRows,
} from "../../../features/devices/search.ts"
import { DEVICE_LISTS, type DeviceRow, deviceRows } from "../../../features/devices/view.ts"
import { keyMaker } from "../../../lib/drafts/list-changes.ts"
import {
  editEntry,
  initialLists,
  type ListsState,
  removeEntry,
  withListsRead,
} from "../../../lib/drafts/lists-draft.ts"
import { listsOfRead } from "../../../lib/drafts/lists-read.ts"

const EVERY_OTHER = "Every other device"

type Client = NonNullable<DevicePolicy["file"]["client"]>[number]

// A file of `count` devices, laptop-1 to laptop-<count>, each with one
// address, and every third in the group kids.
function file(count: number): Client[] {
  return Array.from({ length: count }, (_, at) => ({
    name: `laptop-${at + 1}`,
    group: at % 3 === 0 ? "kids" : null,
    addresses: [`192.168.1.${at + 1}`],
    subnets: null,
    arrived_on: null,
  }))
}

function policyOf(client: Client[]): DevicePolicy {
  return { clients: [], file: { client, group: [] }, groups: [] }
}

// The draft of a read, with the keys d-1, d-2, and so on, in the order of
// the file.
function draftOf(policy: DevicePolicy): ListsState {
  const read = listsOfRead(DEVICE_LISTS, policy.file as Readonly<Record<string, unknown>>)
  return withListsRead(initialLists(DEVICE_LISTS, "clients"), read, '"7.0123"', keyMaker("d")).state
}

function rowsOf(count: number): DeviceRow[] {
  const policy = policyOf(file(count))
  return deviceRows(draftOf(policy), policy)
}

// A search of the text alone, over every group.
const q = (text: string) => ({ q: text, group: "" })

const names = (rows: readonly DeviceRow[]) => rows.map((row) => (row.kind === "named" ? row.name : row.kind))

const DEVICE: DeviceRow = {
  kind: "named",
  key: "d-1",
  mark: null,
  refused: null,
  name: "Kids-Tablet",
  group: "school",
  addresses: [{ value: "2001:DB8::7", link: null }],
  subnets: ["192.168.20.0/24"],
  arrivedOn: ["10.0.5.53"],
}

test("the search finds a device by its name, each address, subnet and listening address, and its group, in any case", () => {
  for (const text of ["kids-tab", "TABLET", "2001:db8::7", "192.168.20", "10.0.5.53", "SCHOOL", "  school  "]) {
    assert.ok(matches(DEVICE, text, EVERY_OTHER), text)
  }
  for (const text of ["phone", "192.168.1", "kids-tablet-2"]) {
    assert.ok(!matches(DEVICE, text, EVERY_OTHER), text)
  }
})

test("an empty search keeps every row, and every other device matches its name and its group", () => {
  const other: DeviceRow = { kind: "every-other", group: "default" }
  assert.ok(matches(DEVICE, "", EVERY_OTHER))
  assert.ok(matches(DEVICE, "   ", EVERY_OTHER))
  assert.ok(matches(other, "every other", EVERY_OTHER))
  assert.ok(matches(other, "DEFAULT", EVERY_OTHER))
  assert.ok(!matches(other, "kids", EVERY_OTHER))
})

test("searchRows keeps the order of the rows", () => {
  const rows = rowsOf(7)
  assert.deepEqual(names(searchRows(rows, q("kids"), EVERY_OTHER)), ["laptop-1", "laptop-4", "laptop-7"])
  assert.deepEqual(names(searchRows(rows, q("laptop-1"), EVERY_OTHER)), ["laptop-1"])
  assert.deepEqual(names(searchRows(rows, q("default"), EVERY_OTHER)), [
    "laptop-2",
    "laptop-3",
    "laptop-5",
    "laptop-6",
    "every-other",
  ])
})

test("a page holds 50 devices by default, and every other device follows the last one", () => {
  assert.equal(PAGE_SIZE, 50)
  const rows = rowsOf(128)
  const first = pageRows(rows, 0, PAGE_SIZE)
  assert.equal(first.rows.length, 50)
  assert.deepEqual(first.place, { index: 0, pages: 3, start: 0, end: 50, total: 128 })
  assert.ok(first.rows.every((row) => row.kind === "named"))
  const last = pageRows(rows, 2, PAGE_SIZE)
  assert.deepEqual(names(last.rows).slice(-2), ["laptop-128", "every-other"])
  assert.equal(last.rows.length, 29)
  assert.equal(pageRows(rows, 0, 25).rows.length, 25)
  assert.equal(pageRows(rows, 1, 100).rows.length, 29)
})

test("a page past the end is the last page, and one before the start is the first", () => {
  assert.deepEqual(pagePlace(9, 128, 50), { index: 2, pages: 3, start: 100, end: 128, total: 128 })
  assert.deepEqual(pagePlace(-1, 128, 50), { index: 0, pages: 3, start: 0, end: 50, total: 128 })
  assert.deepEqual(pagePlace(0, 0, 50), { index: 0, pages: 1, start: 0, end: 0, total: 0 })
  assert.deepEqual(names(pageRows(rowsOf(3), 5, 50).rows), ["laptop-1", "laptop-2", "laptop-3", "every-other"])
})

test("the pager shows over more devices than the smallest page, and says where the page is", () => {
  assert.ok(!pagerShows(25))
  assert.ok(pagerShows(26))
  assert.deepEqual(placePhrase(pagePlace(1, 128, 50)), {
    key: "devices.pages.place",
    values: { first: 51, last: 100, total: 128 },
  })
  assert.deepEqual(placePhrase(pagePlace(0, 0, 50)).values, { first: 0, last: 0, total: 0 })
  assert.deepEqual(pageMoves(pagePlace(0, 128, 50)), { previous: null, next: 1 })
  assert.deepEqual(pageMoves(pagePlace(1, 128, 50)), { previous: 0, next: 2 })
  assert.deepEqual(pageMoves(pagePlace(2, 128, 50)), { previous: 1, next: null })
  assert.deepEqual(pageMoves(pagePlace(0, 10, 50)), { previous: null, next: null })
})

test("a new size keeps the first device of the page on screen", () => {
  assert.equal(pageOfStart(50, 25), 2)
  assert.equal(pageOfStart(50, 100), 0)
  assert.equal(pageOfStart(100, 50), 2)
})

test("the search hides a device with a change or a refusal, and the line counts it", () => {
  const policy = policyOf(file(6))
  let state = editEntry(draftOf(policy), "client", "d-2", {
    name: "laptop-2",
    group: "kids",
    addresses: ["192.168.1.2"],
  })
  state = removeEntry(state, "client", "d-5")
  const problem = { type: "about:blank", title: "Refused", status: 422 }
  state = { ...state, refusal: { problem, key: "d-6" } }
  const all = deviceRows(state, policy)
  assert.deepEqual(
    hiddenChanges(all, searchRows(all, q("laptop-1"), EVERY_OTHER)).map((row) => row.key),
    ["d-2", "d-5", "d-6"],
  )
  assert.deepEqual(
    hiddenChanges(all, searchRows(all, q("kids"), EVERY_OTHER)).map((row) => row.key),
    ["d-5", "d-6"],
    "laptop-2 is in kids now, so the search keeps it",
  )
  assert.deepEqual(hiddenChanges(all, searchRows(all, q(""), EVERY_OTHER)), [])
})

test("changedPages names each other page with a change or a refusal", () => {
  const policy = policyOf(file(128))
  let state = editEntry(draftOf(policy), "client", "d-60", { name: "laptop-60", group: "kids" })
  state = { ...state, refusal: { problem: { type: "about:blank", title: "Refused", status: 422 }, key: "d-120" } }
  const rows = deviceRows(state, policy)
  assert.deepEqual(changedPages(rows, 0, 50), [1, 2])
  assert.deepEqual(changedPages(rows, 1, 50), [2])
  assert.deepEqual(changedPages(rows, 0, 100), [1])
  assert.deepEqual(changedPages(rowsOf(128), 0, 50), [])
})

test("placeOfKey keeps a search that holds the device, and else drops it, with the page of the device", () => {
  const rows = rowsOf(128)
  assert.equal(pageOfKey(rows, "d-51", 50), 1)
  assert.equal(pageOfKey(rows, "nosuch", 50), null)
  assert.deepEqual(placeOfKey(rows, "d-100", { ...q("kids"), size: 25 }, EVERY_OTHER), { ...q("kids"), page: 1 })
  assert.deepEqual(placeOfKey(rows, "d-101", { ...q("kids"), size: 50 }, EVERY_OTHER), { ...q(""), page: 2 })
  assert.equal(placeOfKey(rows, "nosuch", { ...q(""), size: 50 }, EVERY_OTHER), null)
  const kids = { q: "", group: "kids" }
  assert.deepEqual(placeOfKey(rows, "d-100", { ...kids, size: 25 }, EVERY_OTHER), { ...kids, page: 1 })
  assert.deepEqual(
    placeOfKey(rows, "d-101", { ...kids, size: 50 }, EVERY_OTHER),
    { ...q(""), page: 2 },
    "the group goes too",
  )
})

test("the group of a link keeps exactly the devices of that group, before the text", () => {
  const policy = policyOf([
    { name: "tablet", group: "kids", addresses: ["192.168.1.1"], subnets: null, arrived_on: null },
    { name: "phone", group: "kids-teen", addresses: ["192.168.1.2"], subnets: null, arrived_on: null },
    { name: "kids-laptop", group: null, addresses: ["192.168.1.3"], subnets: null, arrived_on: null },
    { name: "kids-tv", group: "kids", addresses: ["192.168.1.4"], subnets: null, arrived_on: null },
  ])
  const rows = deviceRows(draftOf(policy), policy)
  const kids = { q: "", group: "kids" }
  assert.deepEqual(names(searchRows(rows, kids, EVERY_OTHER)), ["tablet", "kids-tv"])
  assert.deepEqual(names(searchRows(rows, { ...kids, q: "tv" }, EVERY_OTHER)), ["kids-tv"])
  assert.deepEqual(names(searchRows(rows, q("kids"), EVERY_OTHER)), ["tablet", "phone", "kids-laptop", "kids-tv"])
  assert.deepEqual(names(searchRows(rows, { q: "", group: "default" }, EVERY_OTHER)), ["kids-laptop", "every-other"])
  assert.deepEqual(searchRows(rows, { q: "", group: "nosuch" }, EVERY_OTHER), [])
})

test("a removed device is not in its group, as the count of the groups table says", () => {
  const policy = policyOf(file(6))
  const state = removeEntry(draftOf(policy), "client", "d-4")
  const rows = deviceRows(state, policy)
  const removed = rows.find((row) => row.kind === "named" && row.key === "d-4")
  assert.ok(removed)
  assert.ok(!inGroup(removed, "kids"))
  assert.ok(inGroup(removed, ""), "with no group, the table shows it, struck out")
  const kids = searchRows(rows, { q: "", group: "kids" }, EVERY_OTHER)
  assert.deepEqual(names(kids), ["laptop-1"])
  assert.deepEqual(
    hiddenChanges(rows, kids).map((row) => row.key),
    ["d-4"],
    "the line still says that the group hides the removal",
  )
})

test("a search with no match names the text, the group, or both", () => {
  assert.deepEqual(noMatchPhrase({ q: " zzz ", group: "" }), { key: "devices.noMatch", values: { text: "zzz" } })
  assert.deepEqual(noMatchPhrase({ q: "", group: "kids" }), { key: "devices.noneInGroup", values: { group: "kids" } })
  assert.deepEqual(noMatchPhrase({ q: "tv", group: "kids" }), {
    key: "devices.noMatchInGroup",
    values: { text: "tv", group: "kids" },
  })
})
