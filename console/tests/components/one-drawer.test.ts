// Every drawer of the console has one look: the forms and the panels that show one item are made of
// components/forms/side-drawer.tsx. A file that takes the drawer or the sheet of the primitives itself
// can give a page another width, other corners or another bar at the bottom.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

// The sidebar of a phone is a sheet of its own, and no drawer of a page.
const ALLOWED = ["components/forms/form-drawer.tsx", "components/forms/side-drawer.tsx", "components/ui/sidebar.tsx"]

test("only the shared parts take the drawer and the sheet of the primitives", () => {
  const files = ["app", "components", "features"].flatMap((folder) => sourceFiles(folder))
  const found = files
    .filter((file) => /components\/ui\/(drawer|sheet)"/.test(readFileSync(file, "utf8")))
    .map((file) => relative(ROOT, file))
  assert.deepEqual(found.sort(), ALLOWED)
})
