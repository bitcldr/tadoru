// The heights of the spacer rows of a virtual table. A virtual table draws
// only the rows near the view. One spacer row above and one below them hold
// the height of the other rows, so the scroll bar stays true.

// The part of a drawn row that the spacers need: its top and its bottom, in
// pixels from the top of the first row.
export type Span = { start: number; end: number }

// `items` are the drawn rows, top first. `total` is the height of all rows.
// `margin` is the height above the first row inside the scroll box, such as
// a sticky header. Each start and end holds it, and the total does not.
export function spacerHeights(items: readonly Span[], total: number, margin = 0): { above: number; below: number } {
  const above = (items[0]?.start ?? margin) - margin
  const below = total - ((items.at(-1)?.end ?? margin) - margin)
  return { above: Math.max(0, above), below: Math.max(0, below) }
}
