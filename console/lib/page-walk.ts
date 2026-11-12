// The walk of the pages of a list that the server gives newest first, with
// the cursor `before` (ADR-053). The console keeps the cursors that it saw,
// from the newest page to the page that shows. A cursor is opaque text of the
// server.

// The cursors of the older pages of the walk, from the page under the newest
// one to the page that shows. The newest page has no cursor, so on the newest
// page the walk is empty.
export type Walk = readonly string[]

export const NEWEST: Walk = []

// "Older": the walk goes on with the `before` of the page that shows. It is
// null on the last page, which has no `before`.
export function olderWalk(walk: Walk, before: string | null): Walk | null {
  return before === null ? null : [...walk, before]
}

// "Newer": the walk takes its last page off. It is null on the newest page.
export function newerWalk(walk: Walk): Walk | null {
  return walk.length > 0 ? walk.slice(0, -1) : null
}
