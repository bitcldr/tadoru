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
