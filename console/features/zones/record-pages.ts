// The pages of the records table, as pure functions. The table pages over
// the records that the page loaded (paging.ts reads them from the route), so
// the draft keeps every loaded line. The design is in
// docs/06-serve/01-zones.md.
import type { RecordLine } from "../../lib/api/zones.ts"
import type { Phrase } from "../../lib/phrase.ts"

// The records on one page of the table. A route page of 1000 records is 20
// pages of the table.
export const RECORDS_SHOWN = 50

// The page that the table shows. `start` is the index of its first record,
// and `end` is one past its last.
export type PagePlace = { index: number; pages: number; start: number; end: number; total: number }

// The place of the page `index` in `total` records. The table goes back to
// the first page because it mounts again on each new read, so this clamp is
// only a defence: a page past the end is the last page.
export function pagePlace(index: number, total: number): PagePlace {
  const pages = Math.max(1, Math.ceil(total / RECORDS_SHOWN))
  const shown = Math.min(Math.max(index, 0), pages - 1)
  const start = shown * RECORDS_SHOWN
  return { index: shown, pages, start, end: Math.min(total, start + RECORDS_SHOWN), total }
}

// The pager shows when the records fill more than one page, or when the
// server holds more.
export function pagerShows(total: number, more: boolean): boolean {
  return total > RECORDS_SHOWN || more
}

// The page that "Previous" and "Next" go to, or null where the button cannot
// go.
export function pageMoves(place: PagePlace): { previous: number | null; next: number | null } {
  return {
    previous: place.index > 0 ? place.index - 1 : null,
    next: place.index < place.pages - 1 ? place.index + 1 : null,
  }
}

// "51–100 of 230", or "1–50 of 1000 loaded" while the server holds more.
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
): number[] {
  const pages = new Set<number>()
  lines.forEach((line, at) => {
    const page = Math.floor(at / RECORDS_SHOWN)
    if (page !== shown && changed.has(line.record)) pages.add(page)
  })
  return [...pages].sort((a, b) => a - b)
}
