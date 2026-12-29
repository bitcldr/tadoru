// A box that scrolls by itself holds the words for a screen reader (`sr-only`) of the rows that it hides.
// Those words have an absolute position, so they stay inside the box only where the box is `relative`.
// Else they hang below it, and the page scrolls on into an empty area. happy-dom lays nothing out, so
// this test reads the classes.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

const boxes = [...sourceFiles(`${ROOT}/features`), ...sourceFiles(`${ROOT}/components/tables`)].flatMap((file) =>
  [...readFileSync(file, "utf8").matchAll(/"([^"\n]*\boverflow(?:-y)?-auto\b[^"\n]*)"/g)]
    .map((match) => ({ file: relative(ROOT, file), classes: match[1] ?? "" }))
    // A box of a popover has the popover around it, which has a position of its own.
    .filter(({ classes }) => !classes.includes("--available-height")),
)

// Break: take `relative` off the box of the query log.
test("each box of a page that scrolls by itself is relative", () => {
  assert.ok(boxes.length >= 5)
  for (const { file, classes } of boxes) assert.match(classes, /(?:^|\s)relative(?:\s|$)/, `${file}: ${classes}`)
})
