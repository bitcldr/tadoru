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
