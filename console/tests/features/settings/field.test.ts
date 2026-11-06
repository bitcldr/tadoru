// The input of a setting says "Not set" and the line under it names what a
// save of "Use the default" does, from showsNotSet and resetLine of
// lib/drafts/values.ts. The component keeps no rule of its own for them, so
// a field with no default never says that it goes back to its default.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { ROOT } from "../../helpers.ts"

const SOURCE = readFileSync(join(ROOT, "features/settings/field.tsx"), "utf8")

test("the placeholder of an input comes from showsNotSet", () => {
  assert.match(SOURCE, /showsNotSet\(field, value, input\) \? t\("settings\.notSet"\)/)
  assert.doesNotMatch(SOURCE, /value === null \|\| value === undefined \? t\("settings\.notSet"\)/)
})

test("the line after Use the default comes from resetLine", () => {
  assert.match(SOURCE, /t\(resetLine\(field\)\)/)
  assert.doesNotMatch(SOURCE, /"settings\.goesToDefault"/)
})

// ADR-065: from 56rem of form, the label and the input share the first line,
// and the help, the limits and the error go under both, across the row, up to
// 64rem. The parts keep the order label, input, help in the page.
const classes = (name: string) => SOURCE.match(new RegExp(`^const ${name} = "([^"]*)"`, "m"))?.[1]?.split(" ") ?? []

test("the help of a wide row goes under the label and the input", () => {
  const text = classes("TEXT")
  for (const name of ["@4xl:col-span-2", "@4xl:col-start-1", "@4xl:row-start-2", "@4xl:max-w-5xl"]) {
    assert.ok(text.includes(name), `TEXT has ${name}`)
  }
  const control = classes("CONTROL")
  assert.ok(control.includes("@4xl:col-start-2") && control.includes("@4xl:row-start-1"))
  assert.ok(!control.some((name) => name.startsWith("@4xl:row-span")), "the input stays on the first line")
  assert.ok(classes("LABEL").includes("@4xl:row-start-1"))
})

test("the label, the input and the help keep their order in the page", () => {
  const label = SOURCE.indexOf("<FieldLabel")
  const control = SOURCE.indexOf("<div className={CONTROL}>")
  const text = SOURCE.indexOf("<div className={TEXT}>")
  assert.ok(label > 0 && label < control && control < text)
  assert.match(SOURCE, /<div id=\{describedBy\}/)
})
