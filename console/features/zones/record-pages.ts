// The pages of the records table, as pure functions. The table pages over
// the records that the page loaded (paging.ts reads them from the route), so
// the draft keeps every loaded line. The design is in
// docs/06-serve/01-zones.md.
import type { RecordLine } from "../../lib/api/zones.ts"
import type { Phrase } from "../../lib/phrase.ts"

// The records on one page of the table, until the user picks another count
// in PAGE_SIZES. The maintainer asked for 10 on 2026-11-01.
export const RECORDS_SHOWN = 10

// The counts of records a page that the user can pick.
export const PAGE_SIZES = [10, 20, 50, 100] as const

// The page that the table shows. `start` is the index of its first record,
// and `end` is one past its last.
export type PagePlace = { index: number; pages: number; start: number; end: number; total: number }

// The place of the page `index` in `total` records, `size` a page. The
// table goes back to the first page because it mounts again on each new read,
// so this clamp is only a defence: a page past the end is the last page.
export function pagePlace(index: number, total: number, size: number): PagePlace {
  const pages = Math.max(1, Math.ceil(total / size))
  const shown = Math.min(Math.max(index, 0), pages - 1)
  const start = shown * size
  return { index: shown, pages, start, end: Math.min(total, start + size), total }
}

// The pager shows when the records fill more than one page of the smallest
// size, or when the server holds more. So the choice of a size stays on
// screen after the user picks a larger one.
export function pagerShows(total: number, more: boolean): boolean {
  return total > PAGE_SIZES[0] || more
}

// The page that holds the first record of the page that showed, after the
// user picks `size` records a page. So that record stays on screen.
export function pageOfRecord(start: number, size: number): number {
  return Math.floor(start / size)
}

// The page that "Previous" and "Next" go to, or null where the button cannot
// go.
export function pageMoves(place: PagePlace): { previous: number | null; next: number | null } {
  return {
    previous: place.index > 0 ? place.index - 1 : null,
    next: place.index < place.pages - 1 ? place.index + 1 : null,
  }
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
