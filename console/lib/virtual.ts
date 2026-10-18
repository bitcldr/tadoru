// The heights of the spacer rows of a virtual table. A virtual table draws
// only the rows near the view. One spacer row above and one below them hold
// the height of the other rows, so the scroll bar stays true.

// The part of a drawn row that the spacers need: its top and its bottom, in
// pixels from the top of the first row.
export type Span = { start: number; end: number }

// `items` are the drawn rows, top first. `total` is the height of all rows.
export function spacerHeights(items: readonly Span[], total: number): { above: number; below: number } {
  const above = items[0]?.start ?? 0
  const below = total - (items.at(-1)?.end ?? 0)
  return { above: Math.max(0, above), below: Math.max(0, below) }
}
