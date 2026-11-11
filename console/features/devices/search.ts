// The search and the pages of the devices table (decision 487). The search
// is one text over the name, every address and the group of each device, in
// any case. The link of a group of the groups table keeps the devices of
// that group alone, by its exact name. It filters the rows of the draft in the browser, because the read
// holds the whole list. A page holds PAGE_SIZE rows of named devices, and
// the row of every other device follows the last one, because it is not one
// device. The design is in docs/03-filter/03-devices.md. The component calls
// `t`, so this file gives keys of common.json and no English.
import type { Phrase } from "../../lib/phrase.ts"
import type { DeviceRow } from "./view.ts"

type Named = Extract<DeviceRow, { kind: "named" }>

// The counts of rows a page that the user can pick, and the count of a page
// with no choice.
export const PAGE_SIZES = [25, 50, 100] as const
export type PageSize = (typeof PAGE_SIZES)[number]
export const PAGE_SIZE: PageSize = 50

// True where the row holds the text in its name, in an address, a subnet or
// a listening address, or in its group, in any case. `everyOther` is the name
// of the row of every other device on the screen, such as "Every other
// device". An empty text keeps every row.
export function matches(row: DeviceRow, text: string, everyOther: string): boolean {
  const needle = text.trim().toLowerCase()
  if (needle === "") return true
  const words =
    row.kind === "named"
      ? [row.name, row.group, ...row.addresses.map((address) => address.value), ...row.subnets, ...row.arrivedOn]
      : [everyOther, row.group]
  return words.some((word) => word.toLowerCase().includes(needle))
}

// True where the row is a device of the group, as the count of the groups
// table counts it: a device of the draft whose group is that name, and every
// other device for `default`. A removed device is no longer in its group, so
// it is left out. An empty group keeps every row.
export function inGroup(row: DeviceRow, group: string): boolean {
  if (group === "") return true
  if (row.kind === "named" && row.mark === "removed") return false
  return row.group === group
}

// What the table keeps: the text of the search, and the group of the link of
// the groups table, or "" for every group.
export type Search = { q: string; group: string }

// The rows of the group that hold the text, in their order. The group goes
// first, by its exact name, so a group kids-teen or a device kids-laptop of
// another group is not a device of kids.
export function searchRows(rows: readonly DeviceRow[], search: Search, everyOther: string): DeviceRow[] {
  return rows.filter((row) => inGroup(row, search.group) && matches(row, search.q, everyOther))
}

// True where the row has a change of the draft or a refusal of the server.
export function hasChange(row: DeviceRow): boolean {
  return row.kind === "named" && (row.mark !== null || row.refused !== null)
}

// The page that the table shows, over `total` named devices. `start` is the
// index of its first device, and `end` is one past its last. A page past the
// end, such as ?page=9 of a list of three pages, is the last page.
export type PagePlace = { index: number; pages: number; start: number; end: number; total: number }

export function pagePlace(index: number, total: number, size: number): PagePlace {
  const pages = Math.max(1, Math.ceil(total / size))
  const shown = Math.min(Math.max(index, 0), pages - 1)
  const start = shown * size
  return { index: shown, pages, start, end: Math.min(total, start + size), total }
}

// The rows of the page `index`: its named devices, and on the last page the
// row of every other device where the search keeps it.
export function pageRows(
  rows: readonly DeviceRow[],
  index: number,
  size: number,
): { rows: DeviceRow[]; place: PagePlace } {
  const named = rows.filter((row): row is Named => row.kind === "named")
  const place = pagePlace(index, named.length, size)
  const shown: DeviceRow[] = named.slice(place.start, place.end)
  if (place.index === place.pages - 1) shown.push(...rows.filter((row) => row.kind === "every-other"))
  return { rows: shown, place }
}

// The pager shows when the devices fill more than one page of the smallest
// size. So the choice of a size stays on screen after the user picks a
// larger one.
export function pagerShows(total: number): boolean {
  return total > PAGE_SIZES[0]
}

// The page that "Previous" and "Next" go to, or null where the button cannot
// go.
export function pageMoves(place: PagePlace): { previous: number | null; next: number | null } {
  return {
    previous: place.index > 0 ? place.index - 1 : null,
    next: place.index < place.pages - 1 ? place.index + 1 : null,
  }
}

// "51–100 of 128".
export function placePhrase(place: PagePlace): Phrase {
  const first = place.total === 0 ? 0 : place.start + 1
  return { key: "devices.pages.place", values: { first, last: place.end, total: place.total } }
}

// The page that holds the first device of the page that showed, after the
// user picks `size` rows a page. So that device stays on screen.
export function pageOfStart(start: number, size: number): number {
  return Math.floor(start / size)
}

// The index of the page of the rows that holds the named device of the key,
// or null where the rows do not hold it.
export function pageOfKey(rows: readonly DeviceRow[], key: string, size: number): number | null {
  const at = rows.filter((row) => row.kind === "named").findIndex((row) => row.key === key)
  return at === -1 ? null : Math.floor(at / size)
}

// The index of each other page of the rows that holds a change or a
// refusal, in order, so the table offers a way to each. The page that shows
// is left out.
export function changedPages(rows: readonly DeviceRow[], shown: number, size: number): number[] {
  const pages = new Set<number>()
  rows
    .filter((row) => row.kind === "named")
    .forEach((row, at) => {
      const page = Math.floor(at / size)
      if (page !== shown && hasChange(row)) pages.add(page)
    })
  return [...pages].sort((a, b) => a - b)
}

// The devices with a change or a refusal that the search or the group
// hides: those of `all` that `found` does not hold. The page says how many,
// and offers to show them.
export function hiddenChanges(all: readonly DeviceRow[], found: readonly DeviceRow[]): Named[] {
  const kept = new Set(found.map((row) => (row.kind === "named" ? row.key : null)))
  return all.filter((row): row is Named => row.kind === "named" && hasChange(row) && !kept.has(row.key))
}

// The search and the page where the device of the key shows: the same
// search and group where they keep the device, or else none, and the page
// of the device. Null where the rows do not hold the key.
export function placeOfKey(
  all: readonly DeviceRow[],
  key: string,
  view: Search & { size: number },
  everyOther: string,
): (Search & { page: number }) | null {
  const kept = searchRows(all, view, everyOther)
  const page = pageOfKey(kept, key, view.size)
  if (page !== null) return { q: view.q, group: view.group, page }
  const whole = pageOfKey(all, key, view.size)
  return whole === null ? null : { q: "", group: "", page: whole }
}

// The words of a search that keeps no row: of the text alone, of the group
// alone, or of both.
export function noMatchPhrase(search: Search): Phrase {
  const text = search.q.trim()
  if (search.group === "") return { key: "devices.noMatch", values: { text } }
  if (text === "") return { key: "devices.noneInGroup", values: { group: search.group } }
  return { key: "devices.noMatchInGroup", values: { text, group: search.group } }
}
