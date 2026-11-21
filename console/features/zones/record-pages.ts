// The pages of the records table, as pure functions. The table pages over
// the records that the page loaded (paging.ts reads them from the route), so
// the draft keeps every loaded line. The design is in
// docs/06-serve/01-zones.md.
import type { RecordLine } from "../../lib/api/zones.ts"
import type { PagePlace } from "../../lib/pages.ts"
import type { Phrase } from "../../lib/phrase.ts"

// The records on one page of the table, until the user picks another count
// in PAGE_SIZES. The maintainer asked for 10 on 2026-11-01.
export const RECORDS_SHOWN = 10

// The counts of records a page that the user can pick.
export const PAGE_SIZES = [10, 20, 50, 100] as const

// The pager shows when the records fill more than one page of the smallest
// size, or when the server holds more. So the choice of a size stays on
// screen after the user picks a larger one.
export function pagerShows(total: number, more: boolean): boolean {
  return total > PAGE_SIZES[0] || more
}

// "11–20 of 230", or "1–10 of 1000 loaded" while the server holds more.
export function placePhrase(place: PagePlace, more: boolean): Phrase {
  const values = { first: place.total === 0 ? 0 : place.start + 1, last: place.end, total: place.total }
  return { key: more ? "zones.pages.placeMore" : "zones.pages.place", values }
}

// The index of each other page that holds a record of `changed`, in order,
// so the table offers a way to each change of the draft. The page that shows
// is left out.
export function changedPages(
  lines: readonly RecordLine[],
  changed: Pick<ReadonlySet<string>, "has">,
  shown: number,
  size: number,
): number[] {
  const pages = new Set<number>()
  lines.forEach((line, at) => {
    const page = Math.floor(at / size)
    if (page !== shown && changed.has(line.record)) pages.add(page)
  })
  return [...pages].sort((a, b) => a - b)
}
