// The older pages of a list that the server gives newest first, as pure
// functions. The first page holds the newest rows, and a button adds the
// page below the smallest number loaded. Each list that the server gives
// in pages this way uses these rules (ADR-034).
import type { Result } from "./api/client.ts"
import type { Problem } from "./api/problem.ts"

// The older pages loaded under one first page: every row loaded, whether an
// older page has reached the end of the list, and the problem of the last
// older page that failed. `first` is the first page that they belong to. A
// new read of the first page leaves them, so the list starts again at the
// top.
export type Older<Row> = { first: readonly Row[]; rows: Row[]; oldest: boolean; problem: Problem | null }

// What the table shows. `more` offers the button. `oldest` says that an
// older page reached the end of the list, so the oldest row is loaded.
export type Loaded<Row> = { rows: readonly Row[]; more: boolean; oldest: boolean; problem: Problem | null }

// The rows of the first page, with the older pages when they belong to it.
// `paged` is false for a server that gives no pages, so the list offers no
// older rows there.
export function loadedPages<Row>(first: readonly Row[], older: Older<Row> | null, paged: boolean): Loaded<Row> {
  if (older === null || older.first !== first) {
    return { rows: first, more: paged && first.length > 0, oldest: false, problem: null }
  }
  return { rows: older.rows, more: paged && !older.oldest, oldest: older.oldest, problem: older.problem }
}

// The number that the page below the rows loaded starts under: the smallest
// number loaded. With no rows, there is no page below.
export function smallest<Row>(rows: readonly Row[], number: (row: Row) => number): number | null {
  if (rows.length === 0) return null
  return Math.min(...rows.map(number))
}

// Adds the rows of an older page under the rows loaded. A row that is
// already there does not come twice. The server promises only that an empty
// page ends the list, so a short page does not end it. A page with no new
// row ends it too, because asking again would give the same rows. A failed
// page keeps the rows loaded, with its problem, so the user can ask again.
export function afterOlderPage<Row>(
  first: readonly Row[],
  before: Loaded<Row>,
  result: Result<Row[]>,
  number: (row: Row) => number,
): Older<Row> {
  if (!result.ok) return { first, rows: [...before.rows], oldest: before.oldest, problem: result.problem }
  const known = new Set(before.rows.map(number))
  const added = result.data.filter((row) => !known.has(number(row)))
  return { first, rows: [...before.rows, ...added], oldest: added.length === 0, problem: null }
}

// The rules of the same lists as the pages of an infinite query (07-server-state.md). `pages` are
// the pages that the query read, the first page first.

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
