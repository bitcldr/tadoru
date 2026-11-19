// The column layout of a form (lib/columns.ts and components/forms/column-layout.tsx, ADR-085): from
// the width of its count in the container, N equal columns that share its full width; narrower, one
// column; and the cells in the order of the source.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join, relative } from "node:path"
import { test } from "node:test"

import { columnClasses, type ColumnCount } from "../../lib/columns.ts"
import { cn } from "../../lib/utils.ts"
import { ROOT, sourceFiles } from "../helpers.ts"

// Each count of columns, and the width of the container from which it starts: 56rem, 72rem, 80rem.
const FROM: Record<ColumnCount, string> = { 2: "@4xl", 3: "@6xl", 4: "@7xl" }
const COUNTS = [2, 3, 4] as const
const names = (count: ColumnCount) => columnClasses(count).split(" ")

test("from the width of its count, the layout has N equal columns that stretch to its width", () => {
  for (const count of COUNTS) {
    const classes = names(count)
    // grid-cols-N is repeat(N, minmax(0, 1fr)): N equal shares of the width, which a long word
    // does not widen.
    assert.deepEqual(
      classes.filter((name) => /grid-cols-/.test(name)),
      [`${FROM[count]}:grid-cols-${count}`],
      `${count} columns from ${FROM[count]}, and no other count`,
    )
    assert.ok(classes.includes("grid") && classes.includes("w-full"), "a grid as wide as its container")
    // A cap of the one column, such as max-w-2xl from the caller, stops where the columns start.
    assert.deepEqual(
      classes.filter((name) => /max-w-/.test(name)),
      [`${FROM[count]}:max-w-none`],
      "no cap from the width of the count, and no cap of its own",
    )
    // Each cell starts at the top of its row, so the labels of a row stand on one line.
    assert.ok(classes.includes("items-start"))
  }
})

test("under the width of its count, the layout is one column", () => {
  for (const count of COUNTS) {
    // Every class that makes columns waits for the width of the count; a grid with no columns is one.
    for (const name of names(count).filter((each) => /grid-cols|columns-|col-/.test(each))) {
      assert.ok(name.startsWith(`${FROM[count]}:`), `${name} waits for ${FROM[count]}`)
    }
  }
})

test("the layout keeps the order of the source", () => {
  const moves = /grid-flow-(col|dense|row-dense)|columns-\d|(^|:)order-|(col|row)-(start|end|span)-|-reverse\b/
  for (const count of COUNTS) {
    for (const name of names(count)) assert.doesNotMatch(name, moves, `${name} moves a cell out of the order`)
  }
})

// cn keeps the last of two classes of one property and one variant. So the classes of the DNS client
// must leave the columns and the lifted cap of the layout in place.
test("the classes of the DNS client leave the columns and the lifted cap of the layout", () => {
  for (const extra of ["max-w-2xl @4xl:gap-x-12", "max-w-2xl border-l pl-4 @4xl:gap-x-8"]) {
    const merged = cn(columnClasses(2), extra).split(" ")
    for (const name of ["@4xl:max-w-none", "@4xl:grid-cols-2", "max-w-2xl"]) {
      assert.ok(merged.includes(name), `${name} stays beside ${extra}`)
    }
  }
})

test("ColumnLayout takes its classes from columnClasses, and the caller adds to them", () => {
  const source = readFileSync(join(ROOT, "components", "forms", "column-layout.tsx"), "utf8")
  assert.match(source, /export function ColumnLayout\(\{ columns, className, \.\.\.props \}/)
  // The props come first, so no prop of the caller replaces the classes; the classes of the caller
  // come last in cn, so they can add a gap or a cap of the one column.
  assert.match(source, /<div \{\.\.\.props\} className=\{cn\(columnClasses\(columns\), className\)\} \/>/)
})

// The layout reads the width of the nearest container. With none, it stays one column with no
// warning. So each file that renders it also makes a container, or a FieldGroup, which is one.
test("each file that renders ColumnLayout has a container", () => {
  const users = sourceFiles()
    .filter((path) => path.endsWith(".tsx"))
    .filter((path) => readFileSync(path, "utf8").includes("<ColumnLayout"))
  assert.ok(users.length > 0, "no file renders ColumnLayout")
  for (const path of users) {
    const source = readFileSync(path, "utf8")
    assert.ok(/["\s]@container[\s"/]|<FieldGroup\b/.test(source), `${relative(ROOT, path)} has no @container`)
  }
})
