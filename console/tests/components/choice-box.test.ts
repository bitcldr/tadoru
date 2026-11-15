// ADR-076: the console picks from a closed list with ChoiceBox of
// components/forms/choice-box.tsx, the shadcn Combobox with its search box in
// the popup, never with a native select. The tests run no browser, so they
// read the source.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join, relative, sep } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

const NATIVE_SELECT = /\bNativeSelect\b|components\/ui\/native-select|<select\b/

// The folders that hold the components, the pages and the hooks.
const FOLDERS = ["app", "components", "features", "hooks"]

// The files that still draw a native select. The query log moves to the
// Combobox in its own task (decision 620), and the zones and the rest of the
// pages follow in the next commits of this task.
const WAITING = [
  "components/tables/pager.tsx",
  "features/accounts/form.tsx",
  "features/blocklists/source-dialog.tsx",
  "features/devices/device-form.tsx",
  "features/devices/group-form.tsx",
  "features/devices/parts.tsx",
  "features/query-log/filters.tsx",
  "features/rules/pattern-dialog.tsx",
  "features/server-log/filters.tsx",
  "features/zones/fields/caa.tsx",
  "features/zones/fields/parts.tsx",
  "features/zones/fields/svcb.tsx",
  "features/zones/record-dialog.tsx",
  "features/zones/records-table.tsx",
].map((path) => path.split("/").join(sep))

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

const BOX = readFileSync(join(ROOT, "components", "forms", "choice-box.tsx"), "utf8")

test("the choice box has its search box in the popup, under a button that shows the choice", () => {
  const content = BOX.slice(BOX.indexOf("<ComboboxContent"), BOX.indexOf("</ComboboxContent>"))
  assert.match(content, /<ComboboxInput\s+showTrigger=\{false\}/)
  assert.match(content, /<ComboboxEmpty>\{t\("forms\.choice\.none"\)\}<\/ComboboxEmpty>/)
  const trigger = BOX.slice(BOX.indexOf("<ComboboxTrigger"), BOX.indexOf("</ComboboxTrigger>"))
  assert.match(trigger, /render=\{\s*<Button\s+variant="outline"/)
  assert.match(trigger, /<ComboboxValue placeholder=\{placeholder\} \/>/)
  // The choice is the text of a field, at 400 as the native select was, and
  // the button itself keeps the weight of shadcn (03-design-system.md, "Type").
  assert.match(trigger, /<span className="grid min-w-0 text-left font-normal">/)
})

test("the choice box keeps the value as a string and calls back only for a new one", () => {
  assert.match(BOX, /const chosen = choices\.find\(\(choice\) => choice\.value === value\) \?\? null/)
  assert.match(BOX, /if \(next !== null && next\.value !== value\) onValueChange\(next\.value\)/)
  assert.match(BOX, /isItemEqualToValue=\{\(one: Choice, other: Choice\) => one\.value === other\.value\}/)
})

// The shadcn popup is 1.75rem wider than its button, and a minimum width wins
// over the maximum of the screen. A popup wider than a phone widens the page,
// so the list stays in the screen.
test("the list of a choice box is never wider than the screen", () => {
  assert.match(
    BOX,
    /<ComboboxContent\s+className="min-w-\[min\(max\(var\(--anchor-width\),12rem\),var\(--available-width\)\)\]"/,
  )
})

// A form drawer gives its first field the focus as it opens. A choice box is
// a field, as the native select was.
test("a choice box can be the first field of a form drawer", () => {
  const drawer = readFileSync(join(ROOT, "components", "forms", "form-drawer.tsx"), "utf8")
  const first = drawer.match(/const FIRST_FIELD =\s*'([^']*)'/)?.[1] ?? ""
  assert.ok(first.split(", ").includes("button[role=combobox]:not([disabled])"), first)
  assert.ok(!first.includes("select"), first)
})

// The list and its search box say which field they belong to, so a screen
// reader that lands in the search box hears "Search Log level", not "Search"
// alone (CB-A-001). The name comes from the button as the list opens.
test("the list and the search box of a choice box carry the name of the field", () => {
  const content = BOX.slice(BOX.indexOf("<ComboboxContent"), BOX.indexOf("</ComboboxContent>"))
  assert.match(content, /aria-label=\{field === "" \? undefined : field\}/)
  assert.match(
    content,
    /aria-label=\{field === "" \? t\("forms\.choice\.search"\) : t\("forms\.choice\.searchOf", \{ name: field \}\)\}/,
  )
  assert.match(BOX, /onOpenChange=\{\(open\) => \{\s*if \(open\) setField\(fieldName\(trigger\.current\)\)/)
  assert.match(BOX, /ref=\{trigger\}/)
  // The aria-label of the button first, as for Allow or Deny of an access
  // list, then the words of its labels.
  assert.match(
    BOX,
    /button\.getAttribute\("aria-label"\) \?\? \[\.\.\.button\.labels\]\.map\(\(each\) => each\.textContent\)\.join\(" "\)/,
  )
  const words = JSON.parse(readFileSync(join(ROOT, "i18n", "locales", "en", "common.json"), "utf8")).forms.choice
  assert.equal(words.searchOf, "Search {{name}}")
})
