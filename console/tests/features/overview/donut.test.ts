// Each row of the legend of a donut is a button that opens a popover with the meaning of its part
// and more facts (decision 216). The rules of the open popover and of the part that is lit are in
// features/overview/donuts.ts, with their tests in donuts.test.ts. This test reads the source,
// because the tests run no browser: it fails when a row loses its button, or when the popover
// opens on a resting pointer, which only lights the part.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { ROOT } from "../../helpers.ts"

test("a row of the legend opens its popover from a button, on a click, Enter or Space", () => {
  const source = readFileSync(`${ROOT}/features/overview/donut.tsx`, "utf8")
  assert.match(source, /<PopoverTrigger\s+render=\{\s*<button\s+type="button"/)
  assert.doesNotMatch(source, /openOnHover/)
})
