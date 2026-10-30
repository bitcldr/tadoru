// 06-single-page-app.md: only the wrapper of the navigation imports the
// navigation of Next.js. So the move to another router changes only
// components/nav/link.tsx and hooks/use-nav.ts. The scan for any import of
// next replaces this one when Next.js goes.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join, relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

const NAVIGATION_IMPORT = /from\s+["']next\/(link|navigation)["']/

const LINK = join("components", "nav", "link.tsx")
const WRAPPER = [LINK, join("hooks", "use-nav.ts")]

test("only the wrapper imports next/link or next/navigation", () => {
  const files = sourceFiles().map((path) => relative(ROOT, path))
  assert.ok(files.includes(LINK), "the scan found no wrapper")
  const importers = files.filter((path) => NAVIGATION_IMPORT.test(readFileSync(join(ROOT, path), "utf8")))
  assert.deepEqual(importers.sort(), [...WRAPPER].sort())
})

test("the scan finds an import of next/link and of next/navigation", () => {
  assert.ok(NAVIGATION_IMPORT.test('import Link from "next/link"'))
  assert.ok(NAVIGATION_IMPORT.test('import { useRouter } from "next/navigation"'))
  assert.ok(!NAVIGATION_IMPORT.test('import { NavLink } from "@/components/nav/link"'))
})
