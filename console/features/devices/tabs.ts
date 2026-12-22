// The tabs of the devices page, "Devices", "Without a name" and "Groups", and the view that
// the address holds: the tab, the search and the page of the devices
// table. The component calls `t`, so this file gives keys of common.json
// and no English.
import type { DevicePolicy } from "../../lib/api/devices.ts"
import { draftOf, entryChanges, type ListsState, rowsOf } from "../../lib/drafts/lists-draft.ts"
import type { TabMark } from "../../lib/drafts/tabs.ts"
import { textKeys } from "../../lib/nav-target.ts"
import { PAGE_SIZE, PAGE_SIZES, type PageSize } from "./search.ts"
import { groupRows } from "./view.ts"

export type DevicesTab = "devices" | "seen" | "groups"

// The tabs in the order of the page, each with its list of clients.toml and
// the key of its label. The addresses with no name come from the statistics, so that tab has no list.
export const DEVICE_TABS: readonly { id: DevicesTab; list: "client" | "group" | null; label: string }[] = [
  { id: "devices", list: "client", label: "devices.title" },
  { id: "seen", list: null, label: "devices.seen.tab" },
  { id: "groups", list: "group", label: "devices.groupsTable" },
]

// The keys of the query string that the route reads, each as plain text
// (validateSearch): `tab`, `q` (the search), `group` (the group of the
// devices), `page` (from 1) and `size`. `add` is the address that a link gives to a new device.
export function devicesSearch(search: Record<string, unknown>) {
  return textKeys(search, ["tab", "q", "group", "page", "size", "add"])
}

// The view of the page. `page` is the index of the page, from 0. `group` is
// the group whose devices the table shows, or "" for every group.
export type DevicesView = { tab: DevicesTab; q: string; group: string; page: number; size: PageSize }

// The view of the address. A value that the page does not know gives the
// default: the tab "Devices", no search, every group, the first page and 50
// rows a page. Any whole number from 1 is a page, and a page past the end
// shows the last page (pagePlace of lib/pages.ts).
export function viewOf(search: ReturnType<typeof devicesSearch>): DevicesView {
  const tab = DEVICE_TABS.find((each) => each.id === search.tab)?.id ?? "devices"
  const page = /^[1-9][0-9]*$/.test(search.page ?? "") ? Math.min(Number(search.page), Number.MAX_SAFE_INTEGER) - 1 : 0
  const size = PAGE_SIZES.find((each) => String(each) === search.size) ?? PAGE_SIZE
  return { tab, q: search.q ?? "", group: search.group ?? "", page, size }
}

// The link target of the page with the view. A default stays out of the
// address, so a link never writes it.
export function devicesHref(view: Partial<DevicesView>) {
  const search: { tab?: string; q?: string; group?: string; page?: string; size?: string } = {}
  if (view.tab !== undefined && view.tab !== "devices") search.tab = view.tab
  if (view.q !== undefined && view.q !== "") search.q = view.q
  if (view.group !== undefined && view.group !== "") search.group = view.group
  if (view.page !== undefined && view.page > 0) search.page = String(view.page + 1)
  if (view.size !== undefined && view.size !== PAGE_SIZE) search.size = String(view.size)
  return { to: "/devices/", search } as const
}

// The link of the count of devices of a group: the tab "Devices" with the
// devices of that group alone, and the rows a page that the user picked.
export function groupDevicesHref(group: string, size: PageSize) {
  return devicesHref({ group, size })
}

// The count of each tab: the devices that the draft names, and the groups of
// the groups table. A removed entry does not count, because the save takes
// it out. The row of every other device is not one device. The page counts the addresses with no name.
export function tabCounts(state: ListsState, policy: DevicePolicy): Record<"devices" | "groups", number> {
  return {
    devices: draftOf(state, "client").list.length,
    groups: groupRows(state, policy).filter((row) => row.mark !== "removed").length,
  }
}

// The tab whose list holds the entry of the key, or null.
export function tabOfKey(state: ListsState, key: string): DevicesTab | null {
  return DEVICE_TABS.find(({ list }) => list !== null && rowsOf(state, list).some((row) => row.key === key))?.id ?? null
}

// The mark of each tab with a refusal, a conflict or a change, so a
// change on the other tab is never out of sight. One tab shows one mark:
// the refusal of an entry of its list first, then a read that waits for a
// pick, then a change.
export function deviceTabMarks(state: ListsState): Partial<Record<DevicesTab, TabMark>> {
  const key = state.refusal?.key ?? null
  const refused = key === null ? null : tabOfKey(state, key)
  const marks: Partial<Record<DevicesTab, TabMark>> = {}
  for (const tab of DEVICE_TABS) {
    if (tab.list === null) continue
    if (tab.id === refused) marks[tab.id] = "error"
    else if (draftOf(state, tab.list).theirs !== null) marks[tab.id] = "conflict"
    else if (entryChanges(state, tab.list).length > 0) marks[tab.id] = "changed"
  }
  return marks
}
