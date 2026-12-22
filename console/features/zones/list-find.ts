// The view of the zones list: the search, the filters and the sort, and their place in the address. The
// page holds every zone, so it filters and sorts in the browser. The component calls `t`, so this file
// gives keys of common.json and no English.
import { textKeys } from "../../lib/nav-target.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { withoutFinalDot } from "../../lib/record-line.ts"
import type { ZoneListRow } from "./view.ts"

export const ZONE_SORTS = ["name", "kind", "state", "records", "serial"] as const
export type ZoneSort = (typeof ZONE_SORTS)[number]
export type SortOrder = "asc" | "desc"

// `kind` is the kind as the server names it, or "" for every kind. `troubled` keeps the zones that need
// attention.
export type ZonesView = { q: string; kind: string; troubled: boolean; sort: ZoneSort; order: SortOrder }

export function zonesSearch(search: Record<string, unknown>) {
  return textKeys(search, ["q", "kind", "only", "sort", "order"])
}

// The order that a column starts with: names from A, and the largest number or the worst state first.
const FIRST: Readonly<Record<ZoneSort, SortOrder>> = {
  name: "asc",
  kind: "asc",
  state: "desc",
  records: "desc",
  serial: "desc",
}

export function viewOf(search: ReturnType<typeof zonesSearch>): ZonesView {
  const sort = ZONE_SORTS.find((each) => each === search.sort) ?? "name"
  const order = search.order === "asc" || search.order === "desc" ? search.order : FIRST[sort]
  return { q: search.q ?? "", kind: search.kind ?? "", troubled: search.only === "trouble", sort, order }
}

// The link target of the list with the view. A default stays out of the address.
export function listHref(view: ZonesView) {
  const search: ReturnType<typeof zonesSearch> = {}
  if (view.q !== "") search.q = view.q
  if (view.kind !== "") search.kind = view.kind
  if (view.troubled) search.only = "trouble"
  if (view.sort !== "name") search.sort = view.sort
  if (view.order !== FIRST[view.sort] || view.sort !== "name") search.order = view.order
  return { to: "/zones/", search } as const
}

export function isFinding({ q, kind, troubled }: ZonesView): boolean {
  return q.trim() !== "" || kind !== "" || troubled
}

// A zone needs attention where its state is ochre or crimson, or where a freeze is forgotten. A zone that
// somebody turned off does not, although the server gives a reason for it too.
function isTroubled({ state, forgottenFreeze }: ZoneListRow): boolean {
  return state.color === "ochre" || state.color === "crimson" || forgottenFreeze !== null
}

function named(rows: readonly ZoneListRow[], text: string): readonly ZoneListRow[] {
  const typed = text.trim().toLowerCase()
  const wanted = typed === "." ? typed : withoutFinalDot(typed)
  return wanted === "" ? rows : rows.filter((row) => row.name.toLowerCase().includes(wanted))
}

export function findZones(rows: readonly ZoneListRow[], view: ZonesView): readonly ZoneListRow[] {
  return named(rows, view.q).filter(
    (row) => (view.kind === "" || row.rawKind === view.kind) && (!view.troubled || isTroubled(row)),
  )
}

// The kinds in the order of their buttons. A kind of a newer server comes last.
const KINDS = ["primary", "secondary", "stub", "catalog", "secondary_catalog", "local_root"]
const placeOf = (kind: string) => (KINDS.includes(kind) ? KINDS.indexOf(kind) : KINDS.length)

export type KindCount = { kind: string; word: Phrase; count: number }

// Each kind of the list, with the count of the zones that the text finds. A kind with none keeps its
// place, so the buttons do not move while the user types.
export function kindCounts(rows: readonly ZoneListRow[], text: string): KindCount[] {
  const found = new Set(named(rows, text))
  const counts = new Map<string, KindCount>()
  for (const row of rows) {
    const { count } = counts.get(row.rawKind) ?? { count: 0 }
    counts.set(row.rawKind, { kind: row.rawKind, word: row.kind, count: count + (found.has(row) ? 1 : 0) })
  }
  return [...counts.values()].sort((a, b) => placeOf(a.kind) - placeOf(b.kind) || (a.kind < b.kind ? -1 : 1))
}

export function troubledCount(rows: readonly ZoneListRow[], text: string): number {
  return named(rows, text).filter(isTroubled).length
}

const byName = (a: ZoneListRow, b: ZoneListRow) => a.name.localeCompare(b.name, "en", { sensitivity: "base" })

// How bad a state is, with the worst last.
const COLOR_RANK = { pine: 1, ochre: 2, crimson: 3 } as const
const stateRank = ({ state, forgottenFreeze }: ZoneListRow) =>
  Math.max(state.color === null ? 0 : COLOR_RANK[state.color], forgottenFreeze === null ? 0 : 2)

// The count of records as a number, also where the row says "9, 1 off".
const recordCount = ({ records }: ZoneListRow) =>
  records === null || typeof records === "number" ? records : Number(records.values?.records ?? 0)

const VALUE: Readonly<Record<Exclude<ZoneSort, "name">, (row: ZoneListRow) => number | null>> = {
  kind: (row) => placeOf(row.rawKind),
  state: stateRank,
  records: recordCount,
  serial: (row) => row.serial,
}

// The rows in the order of the view. Zones that are equal stay by name, and a zone with no number comes
// last in both orders.
export function sortZones(rows: readonly ZoneListRow[], sort: ZoneSort, order: SortOrder): ZoneListRow[] {
  const turn = order === "asc" ? 1 : -1
  if (sort === "name") return [...rows].sort((a, b) => turn * byName(a, b))
  const value = VALUE[sort]
  return [...rows].sort((a, b) => {
    const [first, second] = [value(a), value(b)]
    if (first === null || second === null) return Number(first === null) - Number(second === null) || byName(a, b)
    return turn * (first - second) || byName(a, b)
  })
}

// The sort after a click on the head of a column: the other order, or another column from its first order.
export function nextSort(now: Pick<ZonesView, "sort" | "order">, sort: ZoneSort): Pick<ZonesView, "sort" | "order"> {
  if (now.sort !== sort) return { sort, order: FIRST[sort] }
  return { sort, order: now.order === "asc" ? "desc" : "asc" }
}
