import assert from "node:assert/strict"
import { test } from "node:test"

import type { DevicePolicy } from "../../../lib/api/devices.ts"
import {
  devicesHref,
  devicesSearch,
  deviceTabMarks,
  groupDevicesHref,
  tabCounts,
  tabOfKey,
  viewOf,
} from "../../../features/devices/tabs.ts"
import { DEVICE_LISTS } from "../../../features/devices/view.ts"
import { keyMaker } from "../../../lib/drafts/list-changes.ts"
import {
  addEntry,
  editEntry,
  initialLists,
  type ListsState,
  removeEntry,
  withListsRead,
} from "../../../lib/drafts/lists-draft.ts"
import { listsOfRead } from "../../../lib/drafts/lists-read.ts"

type Group = DevicePolicy["groups"][number]

const group = (name: string): Group => ({
  name,
  sources: "all",
  resolved_sources: [],
  blocking: true,
  blocks: 0,
  allows: 0,
})

const POLICY: DevicePolicy = {
  clients: [],
  file: {
    client: [
      { name: "kids-tablet", group: "kids", addresses: ["192.168.1.20"], subnets: null, arrived_on: null },
      { name: "laptop", group: null, addresses: ["192.168.1.21"], subnets: null, arrived_on: null },
    ],
    group: [{ name: "kids", sources: "all" }],
  },
  groups: [group("default"), group("kids")],
}

// The draft of the read, with the keys d-1 and d-2 for the devices and d-3
// for the group kids.
function draft(): ListsState {
  const read = listsOfRead(DEVICE_LISTS, POLICY.file as Readonly<Record<string, unknown>>)
  return withListsRead(initialLists(DEVICE_LISTS, "clients"), read, '"7.0123"', keyMaker("d")).state
}

const next = keyMaker("n")

test("the page opens on the tab Devices, with no search, on the first page of 50 rows", () => {
  assert.deepEqual(viewOf({}), { tab: "devices", q: "", group: "", page: 0, size: 50 })
})

test("the address gives the tab, the search, the page and the size", () => {
  assert.deepEqual(viewOf({ tab: "groups", q: "kids", group: "iot", page: "3", size: "100" }), {
    tab: "groups",
    q: "kids",
    group: "iot",
    page: 2,
    size: 100,
  })
  assert.equal(viewOf({ size: "25" }).size, 25)
})

test("a value that the page does not know gives the default", () => {
  for (const tab of ["bogus", "Groups", ""]) assert.equal(viewOf({ tab }).tab, "devices", tab)
  for (const page of ["0", "-1", "abc", "1.5", "01", "", "1e3"]) assert.equal(viewOf({ page }).page, 0, page)
  for (const size of ["10", "50.0", "abc", ""]) assert.equal(viewOf({ size }).size, 50, size)
})

// pagePlace of lib/pages.ts shows the last page for a page past the end.
test("any whole number from 1 is a page, however large", () => {
  assert.equal(viewOf({ page: "9999999" }).page, 9999998)
  assert.equal(viewOf({ page: "9".repeat(400) }).page, Number.MAX_SAFE_INTEGER - 1)
})

test("devicesSearch keeps the six keys as text, and nothing else", () => {
  assert.deepEqual(
    devicesSearch({ tab: "groups", q: "a", group: "kids", page: "2", size: "25", add: "::1", other: "x", n: 3 }),
    {
      add: "::1",
      tab: "groups",
      q: "a",
      group: "kids",
      page: "2",
      size: "25",
    },
  )
  assert.deepEqual(devicesSearch({ page: 2 }), {}, "a number is not text, so the page applies its default")
})

test("devicesHref leaves each default out of the address", () => {
  assert.deepEqual(devicesHref({ tab: "devices", q: "", group: "", page: 0, size: 50 }), {
    to: "/devices/",
    search: {},
  })
  assert.deepEqual(devicesHref({ tab: "groups", q: "kids", group: "iot", page: 1, size: 25 }), {
    to: "/devices/",
    search: { tab: "groups", q: "kids", group: "iot", page: "2", size: "25" },
  })
  const view = viewOf(devicesHref({ tab: "groups", q: "x", group: "iot", page: 4, size: 100 }).search)
  assert.deepEqual(view, { tab: "groups", q: "x", group: "iot", page: 4, size: 100 }, "the address gives back the view")
})

test("the count of devices of a group links to the tab Devices with that group, no search and the same size", () => {
  assert.deepEqual(groupDevicesHref("kids", 50), { to: "/devices/", search: { group: "kids" } })
  assert.deepEqual(groupDevicesHref("default", 100), { to: "/devices/", search: { group: "default", size: "100" } })
})

test("the counts leave out a removed entry and every other device, and count the built-in group", () => {
  assert.deepEqual(tabCounts(draft(), POLICY), { devices: 2, groups: 2 })
  const state = addEntry(removeEntry(draft(), "client", "d-2"), "group", { name: "guests", sources: "all" }, next)
  assert.deepEqual(tabCounts(state, POLICY), { devices: 1, groups: 3 })
  assert.deepEqual(tabCounts(removeEntry(draft(), "group", "d-3"), POLICY), { devices: 2, groups: 1 })
})

test("tabOfKey names the tab of the list that holds the key, also of a removed entry", () => {
  const state = removeEntry(draft(), "client", "d-2")
  assert.equal(tabOfKey(state, "d-1"), "devices")
  assert.equal(tabOfKey(state, "d-2"), "devices")
  assert.equal(tabOfKey(state, "d-3"), "groups")
  assert.equal(tabOfKey(state, "nosuch"), null)
})

test("a tab with no change has no mark", () => {
  assert.deepEqual(deviceTabMarks(draft()), {})
})

test("a change marks only the tab of its list", () => {
  const device = editEntry(draft(), "client", "d-2", { name: "laptop", group: "kids", addresses: ["192.168.1.21"] })
  assert.deepEqual(deviceTabMarks(device), { devices: "changed" })
  assert.deepEqual(deviceTabMarks(removeEntry(draft(), "group", "d-3")), { groups: "changed" })
  assert.deepEqual(deviceTabMarks(addEntry(device, "group", { name: "guests", sources: "all" }, next)), {
    devices: "changed",
    groups: "changed",
  })
})

test("a refusal marks the tab of the entry that it names, over a change", () => {
  const problem = { type: "about:blank", title: "Refused", status: 422 }
  const changed = editEntry(draft(), "client", "d-2", { name: "laptop", group: "kids", addresses: ["192.168.1.21"] })
  assert.deepEqual(deviceTabMarks({ ...changed, refusal: { problem, key: "d-3" } }), {
    devices: "changed",
    groups: "error",
  })
  assert.deepEqual(deviceTabMarks({ ...changed, refusal: { problem, key: "d-2" } }), { devices: "error" })
  assert.deepEqual(deviceTabMarks({ ...draft(), refusal: { problem, key: null } }), {}, "it shows above the tabs")
})

test("a list that waits for a pick marks its tab with the conflict", () => {
  const state = draft()
  const theirs = { list: [], keys: [], etag: '"8.0"', revision: 8 }
  const waiting = { ...state, lists: { ...state.lists, group: { ...state.lists.group!, theirs } } }
  assert.deepEqual(deviceTabMarks(waiting), { groups: "conflict" })
})
