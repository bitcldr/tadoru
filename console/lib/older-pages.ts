// The older pages of a list that the server gives newest first, as pure
// functions. The first page holds the newest rows, and a button adds the
// page below the smallest number loaded. Each list that the server gives
// in pages this way uses these rules (ADR-034).
import type { Problem } from "./api/problem.ts"

// What the table shows. `more` offers the button. `oldest` says that an
// older page reached the end of the list, so the oldest row is loaded.
export type Loaded<Row> = { rows: readonly Row[]; more: boolean; oldest: boolean; problem: Problem | null }

// The number that the page below the rows loaded starts under: the smallest
// number loaded. With no rows, there is no page below.
export function smallest<Row>(rows: readonly Row[], number: (row: Row) => number): number | null {
  if (rows.length === 0) return null
  return Math.min(...rows.map(number))
}

// The `pages` below are the pages that an infinite query read, the first page first
// (07-server-state.md).

// The `before` of the page below the rows loaded, or undefined at the end of the list: a list that
// gives no pages, an empty first page, or an older page that adds no row.
export function pageBelow<Row>(
  pages: readonly (readonly Row[])[],
  number: (row: Row) => number,
  paged: boolean,
): number | undefined {
  const last = pages.at(-1)
  if (!paged || last === undefined) return undefined
  if (pages.length > 1) {
    const known = new Set(pages.slice(0, -1).flatMap((page) => page.map(number)))
    if (!last.some((row) => !known.has(number(row)))) return undefined
  }
  return smallest(pages.flat(), number) ?? undefined
}

// What the table shows: each row once, in the order of the pages. `oldest` says that an older page
// reached the end. `problem` is the problem of the last older page that failed.
export function pagesLoaded<Row>(
  pages: readonly (readonly Row[])[],
  number: (row: Row) => number,
  paged: boolean,
  problem: Problem | null,
): Loaded<Row> {
  const seen = new Set<number>()
  const rows = pages.flat().filter((row) => {
    if (seen.has(number(row))) return false
    seen.add(number(row))
    return true
  })
  const more = pageBelow(pages, number, paged) !== undefined
  return { rows, more, oldest: paged && pages.length > 1 && !more, problem }
}
