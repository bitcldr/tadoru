// The tabs of the devices page, "Devices" and "Groups", and the tab that the
// address holds (decision 487). The design is in
// docs/03-filter/03-devices.md. The component calls `t`, so this file gives
// keys of common.json and no English.
import type { DevicePolicy } from "../../lib/api/devices.ts"
import { draftOf, entryChanges, type ListsState, rowsOf } from "../../lib/drafts/lists-draft.ts"
import type { TabMark } from "../../lib/drafts/tabs.ts"
import { textKeys } from "../../lib/nav-target.ts"
import { groupRows } from "./view.ts"

export type DevicesTab = "devices" | "groups"

// The tabs in the order of the page, each with its list of clients.toml and
// the key of its label.
export const DEVICE_TABS: readonly { id: DevicesTab; list: "client" | "group"; label: string }[] = [
  { id: "devices", list: "client", label: "devices.title" },
  { id: "groups", list: "group", label: "devices.groupsTable" },
]

// The keys of the query string that the route reads, as plain text
// (validateSearch): `tab`.
export function devicesSearch(search: Record<string, unknown>) {
  return textKeys(search, ["tab"])
}

// The view of the page: the open tab.
export type DevicesView = { tab: DevicesTab }

// The view of the address. A value that the page does not know gives the
// default, the tab "Devices".
export function viewOf(search: ReturnType<typeof devicesSearch>): DevicesView {
  return { tab: DEVICE_TABS.find((each) => each.id === search.tab)?.id ?? "devices" }
}

// The link target of the page with the view. The default stays out of the
// address, so a link never writes it.
export function devicesHref(view: Partial<DevicesView>) {
  const search: { tab?: string } = {}
  if (view.tab !== undefined && view.tab !== "devices") search.tab = view.tab
  return { to: "/devices/", search } as const
}

// The count of each tab: the devices that the draft names, and the groups of
// the groups table. A removed entry does not count, because the save takes
// it out. The row of every other device is not one device.
export function tabCounts(state: ListsState, policy: DevicePolicy): Record<DevicesTab, number> {
  return {
    devices: draftOf(state, "client").list.length,
    groups: groupRows(state, policy).filter((row) => row.mark !== "removed").length,
  }
}

// The tab whose list holds the entry of the key, or null.
export function tabOfKey(state: ListsState, key: string): DevicesTab | null {
  return DEVICE_TABS.find((tab) => rowsOf(state, tab.list).some((row) => row.key === key))?.id ?? null
}

// The mark of each tab with a refusal, a conflict or a change, so a change
// on the other tab is never out of sight (ADR-024.5). One tab shows one
// mark: the refusal of an entry of its list first, then a read that waits
// for a pick, then a change.
export function deviceTabMarks(state: ListsState): Partial<Record<DevicesTab, TabMark>> {
  const key = state.refusal?.key ?? null
  const refused = key === null ? null : tabOfKey(state, key)
  const marks: Partial<Record<DevicesTab, TabMark>> = {}
  for (const tab of DEVICE_TABS) {
    if (tab.id === refused) marks[tab.id] = "error"
    else if (draftOf(state, tab.list).theirs !== null) marks[tab.id] = "conflict"
    else if (entryChanges(state, tab.list).length > 0) marks[tab.id] = "changed"
  }
  return marks
}
