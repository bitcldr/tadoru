import assert from "node:assert/strict"
import { test } from "node:test"

import { spacerHeights } from "../../lib/virtual.ts"

test("the spacers hold the height above and below the drawn rows", () => {
  const items = [
    { start: 400, end: 440 },
    { start: 440, end: 480 },
  ]
  assert.deepEqual(spacerHeights(items, 4000), { above: 400, below: 3520 })
})

test("with no drawn row, the spacers are empty", () => {
  assert.deepEqual(spacerHeights([], 0), { above: 0, below: 0 })
})

test("a spacer is never negative", () => {
  assert.deepEqual(spacerHeights([{ start: 0, end: 40 }], 30), { above: 0, below: 0 })
})

// With no drawn row yet, the spacer below holds the whole height, so the
// scroll bar is true from the first paint.
test("with no drawn row, the spacer below holds all rows", () => {
  assert.deepEqual(spacerHeights([], 4000), { above: 0, below: 4000 })
})

// The sticky header of the table sits above the first row. The virtualizer
// counts the rows from the top of the box, so each start holds the header.
test("the margin of the header is not part of a spacer", () => {
  const items = [
    { start: 440, end: 480 },
    { start: 480, end: 520 },
  ]
  assert.deepEqual(spacerHeights(items, 4000, 40), { above: 400, below: 3520 })
})
