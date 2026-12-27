// The walk of the pages of a list that the server gives newest first, with
// the cursor `before`. The console keeps the cursors that it saw,
// from the newest page to the page that shows. A cursor is opaque text of the
// server.

// The cursors of the older pages of the walk, from the page under the newest
// one to the page that shows. The newest page has no cursor, so on the newest
// page the walk is empty. A list whose page needs more than the text of the server gives its own cursor.
export type Walk<Cursor = string> = readonly Cursor[]

export const NEWEST: Walk<never> = []

// "Older": the walk goes on with the `before` of the page that shows. It is
// null on the last page, which has no `before`.
export function olderWalk<Cursor>(walk: Walk<Cursor>, before: Cursor | null): Walk<Cursor> | null {
  return before === null ? null : [...walk, before]
}

// "Newer": the walk takes its last page off. It is null on the newest page.
export function newerWalk<Cursor>(walk: Walk<Cursor>): Walk<Cursor> | null {
  return walk.length > 0 ? walk.slice(0, -1) : null
}
