// Every heading has the weight 600, on every page. The test reads every file
// for this rule, which no rendered test of one page can hold.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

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
