// ADR-076: the console picks from a closed list with ChoiceBox of
// components/forms/choice-box.tsx, never with a native select. This scan holds
// the rule over every page and component, which no rendered test of one page
// can. The rendered tests of the box are in tests/components/forms/choice-box.test.tsx.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join, relative, sep } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

const NATIVE_SELECT = /\bNativeSelect\b|components\/ui\/native-select|<select\b/

// The folders that hold the components, the pages and the hooks.
const FOLDERS = ["app", "components", "features", "hooks"]

// The files that still draw a native select. The query log moves to the
// Combobox in its own task (decision 620).
const WAITING: string[] = []

function scanned(): string[] {
  return FOLDERS.flatMap((folder) => sourceFiles(join(ROOT, folder)))
    .map((path) => relative(ROOT, path))
    .filter((path) => !path.startsWith(`components${sep}ui${sep}`))
}

test("no page or component draws a native select", () => {
  const files = scanned()
  assert.ok(files.length > 0, "the scan found no source files")
  const drawing = files.filter((path) => NATIVE_SELECT.test(readFileSync(join(ROOT, path), "utf8")))
  assert.deepEqual(drawing, WAITING)
})

test("the scan finds a native select and its import", () => {
  assert.ok(NATIVE_SELECT.test("<NativeSelect value={size}>"))
  assert.ok(NATIVE_SELECT.test('import { X } from "@/components/ui/native-select"'))
  assert.ok(NATIVE_SELECT.test("<select value={size}>"))
  assert.ok(!NATIVE_SELECT.test("<ChoiceBox value={size} />"))
})
