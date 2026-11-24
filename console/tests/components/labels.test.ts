// Every value on a page has a label or a heading that says what it is, and
// every heading has the weight 600. The first test holds the rule of the weight
// over every file, and stays. The others read the source of one page each, and
// go once a rendered test holds the same rule.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

const sourceOf = (file: string) => readFileSync(`${ROOT}/${file}`, "utf8")

// The headings of the pages, and the titles of the dialogs, the sheets and
// the drawers. The shadcn files give a title the weight 500, so each title
// that the console draws sets 600, in a plain class string: a class that a
// condition picks could hold 600 in one branch only. The files of
// components/ui are the CLI's.
const HEADING = /<(h[1-6]|AlertDialogTitle|DialogTitle|SheetTitle|DrawerTitle)\b([^>]*)>/g
const SEMIBOLD = /className="[^"]*\bfont-semibold\b[^"]*"/

test("every heading and every title of a dialog has the weight 600", () => {
  const files = sourceFiles().filter((path) => path.endsWith(".tsx") && !path.includes("/components/ui/"))
  for (const path of files) {
    const file = relative(ROOT, path)
    const source = readFileSync(path, "utf8")
    for (const match of source.matchAll(HEADING)) {
      assert.match(match[2] ?? "", SEMIBOLD, `${file}: ${match[0]}`)
    }
  }
})

// A refusal that names no row shows above the table of Blocklists and above
// the tabs of Rules, with the file and the setting of RefusalLines. A refusal
// that names a row shows under the row alone, so refusalAbove picks it.
test("the Blocklists and Rules pages show a refusal that names no row with its file and its setting", () => {
  assert.match(sourceOf("components/forms/list-parts.tsx"), /^export function RefusalLines\(/m)
  for (const file of ["features/blocklists/page.tsx", "features/rules/page.tsx"]) {
    const source = sourceOf(file)
    assert.ok(source.includes("const above = refusalAbove(state)"), `${file} does not pick the refusal above`)
    assert.ok(source.includes("<RefusalLines problem={above.problem} />"), `${file} draws no RefusalLines`)
    assert.doesNotMatch(source, /<ProblemLines problem=\{[^}]*refusal/, `${file} draws a refusal without its place`)
  }
  // The link to the Devices page stays under a refusal of clients.toml.
  const blocklists = sourceOf("features/blocklists/page.tsx")
  assert.match(
    blocklists,
    /<RefusalLines problem=\{above\.problem\} \/>\s*\{aboutDevices\(above\) \? \(\s*<NavLink to="\/devices\/"/,
  )
})
