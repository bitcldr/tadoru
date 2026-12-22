// The rules of the list of the cache page: what the address says about it, the text of its search,
// which labels are folders, and the states that a row says. The component calls `t`, so this file
// gives keys of common.json and no English.
import type { BelowEntry, CachedName, CacheView, LabelOrder, TroubleState } from "../../lib/api/cache.ts"
import { MAX_NAME, nameLabels, ROOT, toAsciiName } from "../../lib/dns-name.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { answerCount } from "./view.ts"

// What the list shows: the text and the state of the search, and the order of the labels.
export type CacheList = { text: string; state: TroubleState | null; order: LabelOrder }

const STATES: readonly TroubleState[] = ["failed", "stale"]
export const LABEL_ORDERS: readonly LabelOrder[] = ["most-names", "name"]
const DEFAULT_ORDER: LabelOrder = "most-names"

// The list of the address. A value that the page does not know gives the default.
export function listOf(search: { find?: string; state?: string; order?: string }): CacheList {
  return {
    text: search.find ?? "",
    state: STATES.find((state) => state === search.state) ?? null,
    order: LABEL_ORDERS.find((order) => order === search.order) ?? DEFAULT_ORDER,
  }
}

// The link of the page to an open name, with the list as it is. The root and each default stay out
// of the address. `fromServer` says that the server wrote the name. If toAsciiName would refuse it,
// `server=1` tells the page to read it with serverName.
export function listHref(list: CacheList, name: string, fromServer = false) {
  const search: { name?: string; server?: string; find?: string; state?: string; order?: string } = {}
  if (name !== ROOT) search.name = name
  if (name !== ROOT && fromServer && !toAsciiName(name).ok) search.server = "1"
  if (list.text !== "") search.find = list.text
  if (list.state !== null) search.state = list.state
  if (list.order !== DEFAULT_ORDER) search.order = list.order
  return { to: "/cache/", search } as const
}

// The link to the whole cache: no open name, no search and no filter. The order stays.
export function wholeHref(list: CacheList) {
  return listHref({ ...list, text: "", state: null }, ROOT)
}

// Printable ASCII with no space, which is what a name in the text form holds.
const GRAPHIC = /^[\x21-\x7e]*$/

// The text that the server searches for, or null for a text that no name holds. The server looks
// for the text anywhere in a name. A whole name in Unicode becomes its A-label first.
export function searchText(typed: string): string | null {
  const text = typed.trim().toLowerCase()
  if (GRAPHIC.test(text)) return text.length <= MAX_NAME ? text : null
  const ascii = toAsciiName(text)
  return ascii.ok ? ascii.name : null
}

// The whole name that a text can be, for "Open": a name of two labels or more. A name of one label
// is in the list, except where the privacy settings hide every name.
export function exactName(typed: string, namesHidden: boolean): string | null {
  const text = typed.trim()
  if (text === "" || text === ROOT) return null
  const ascii = toAsciiName(text)
  if (!ascii.ok) return null
  const read = nameLabels(ascii.name)
  return read.ok && (read.labels.length > 1 || namesHidden) ? ascii.name : null
}

// True where names stand below the label, so the list opens it as a folder. `names` counts the
// label too where it holds something itself. A label that holds no type and no denial counts only
// for a name below it, or for a store that has no type to say.
export function isFolder(entry: BelowEntry): boolean {
  return entry.names > 1 || (entry.types.length === 0 && !entry.does_not_exist)
}

// The last label of a name, which is its folder in the list. The root has none.
export function topOf(name: string): string | null {
  const read = nameLabels(name)
  return read.ok ? (read.labels.at(-1) ?? null) : null
}

// The last two labels of a name, whose row the list marks while the name or a name below it is open.
export function domainOf(name: string): string {
  const read = nameLabels(name)
  return read.ok && read.labels.length > 0 ? `${read.labels.slice(-2).join(".")}.` : ROOT
}

export type Mark = Phrase & { color: "crimson" | "ochre" | null }

// The states that a row says: the types that failed, the types that are stale, and a denial of the
// whole name. A name whose every type is live gets no mark.
export function marksOf(entry: Pick<CachedName, "types" | "does_not_exist">): Mark[] {
  const typesOf = (state: TroubleState) =>
    entry.types
      .filter((each) => each.state === state)
      .map((each) => each.type)
      .join(", ")
  const failed = typesOf("failed")
  const stale = typesOf("stale")
  const marks: Mark[] = []
  if (failed) marks.push({ key: "cache.typesFailed", values: { types: failed }, color: "crimson" })
  if (stale) marks.push({ key: "cache.typesStale", values: { types: stale }, color: "ochre" })
  if (entry.does_not_exist === "stale") marks.push({ key: "cache.nameGoneStale", values: {}, color: "ochre" })
  else if (entry.does_not_exist) marks.push({ key: "cache.nameGone", values: {}, color: null })
  return marks
}

// The states that a row of the list says. Most of a cache is stale in normal use, because the server
// keeps old answers for days, so a stale type shows only in the list of the stale names. A failure
// always shows.
export function rowMarks(entry: Pick<CachedName, "types" | "does_not_exist">, state: TroubleState | null): Mark[] {
  if (state === "stale") return marksOf(entry)
  return marksOf({
    types: entry.types.filter((each) => each.state !== "stale"),
    does_not_exist: entry.does_not_exist ? "live" : null,
  })
}

// How many names the cache holds below the open name, as the labels of the read count them.
export function belowNames(view: Pick<CacheView, "below">): number {
  return view.below.reduce((sum, entry) => sum + entry.names, 0)
}

// The line under the open name: how many names there are, and which of them are below it. The list
// counts the name itself in the number of its row, so the line says both parts. No line where
// nothing is below, where the names are hidden, and where the read does not hold every label.
export function noteOf(view: CacheView): Phrase | null {
  if (view.names_hidden || view.below.length === 0 || view.below.length < view.below_total) return null
  const below = belowNames(view)
  if (answerCount(view) > 0 || view.delegation) return { key: "cache.noteBoth", values: { total: below + 1, below } }
  const read = nameLabels(view.name)
  return read.ok && read.labels.length === 1
    ? { key: "cache.noteTop", values: { count: below, domains: view.below_total } }
    : { key: "cache.noteBelow", values: { count: below } }
}
