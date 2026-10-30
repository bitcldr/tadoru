// 06-single-page-app.md: the router of the console is TanStack Router, so no
// file imports the navigation of Next.js. The scan for any import of next
// replaces this one when Next.js goes.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join, relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

const NAVIGATION_IMPORT = /from\s+["']next\/(link|navigation)["']/

test("no file imports next/link or next/navigation", () => {
  const files = sourceFiles().map((path) => relative(ROOT, path))
  assert.ok(files.includes(join("components", "nav", "link.tsx")), "the scan found no wrapper")
  const importers = files.filter((path) => NAVIGATION_IMPORT.test(readFileSync(join(ROOT, path), "utf8")))
  assert.deepEqual(importers, [])
})

test("the scan finds an import of next/link and of next/navigation", () => {
  assert.ok(NAVIGATION_IMPORT.test('import Link from "next/link"'))
  assert.ok(NAVIGATION_IMPORT.test('import { useRouter } from "next/navigation"'))
  assert.ok(!NAVIGATION_IMPORT.test('import { NavLink } from "@/components/nav/link"'))
})
