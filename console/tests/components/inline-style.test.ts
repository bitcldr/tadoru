// ADR-017: the content security policy of the server refuses inline styles.
// So no code of the console writes a style attribute or a style element.
// Only components/ui/, which the shadcn CLI owns, is left out.
import assert from "node:assert/strict"
import { existsSync, readFileSync } from "node:fs"
import { join, relative, sep } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

const INLINE_STYLE = /\bstyle\s*=|<style\b/

// The folders that hold the components, the pages and the hooks. features/
// fills during the move of ADR-048. Until the move ends, the scan leaves it
// out where it is not there. Each other folder must be there.
const FOLDERS = ["app", "components", "features", "hooks"].filter(
  (folder) => folder !== "features" || existsSync(join(ROOT, folder)),
)

function scanned(): string[] {
  return FOLDERS.flatMap((folder) => sourceFiles(join(ROOT, folder))).filter(
    (path) => !relative(ROOT, path).startsWith(`components${sep}ui${sep}`),
  )
}

test("no component, page or hook writes a style attribute or a style element", () => {
  const files = scanned()
  assert.ok(files.length > 0, "the scan found no source files")
  const writers = files.filter((path) => INLINE_STYLE.test(readFileSync(path, "utf8")))
  assert.deepEqual(
    writers.map((path) => relative(ROOT, path)),
    [],
  )
})

test("the scan finds a style attribute and a style element", () => {
  assert.ok(INLINE_STYLE.test("<div style={{ width: 4 }} />"))
  assert.ok(INLINE_STYLE.test("<style>{css}</style>"))
  assert.ok(!INLINE_STYLE.test('<div className="flex" />'))
})

test("the scan leaves out components/ui/ only", () => {
  const files = scanned().map((path) => relative(ROOT, path))
  assert.ok(files.every((path) => !path.startsWith(`components${sep}ui${sep}`)))
  assert.ok(files.includes(join("hooks", "use-polling.ts")))
  assert.ok(files.includes(join("components", "polling", "poll-bar.tsx")))
})
