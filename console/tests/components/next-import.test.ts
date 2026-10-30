// 06-single-page-app.md: Vite builds the console and TanStack Router routes
// it, so no file imports next or a path under next/, and no package brings it
// back by mistake (ADR-045).
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join, relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

const NEXT_IMPORT = /(?:\bfrom|\bimport|\brequire)\s*\(?\s*["']next(?:\/[^"']*)?["']/

test("no file imports next or a path under next/", () => {
  const files = sourceFiles().map((path) => relative(ROOT, path))
  assert.ok(files.includes(join("app", "router.tsx")), "the scan found no route table")
  const importers = files.filter((path) => NEXT_IMPORT.test(readFileSync(join(ROOT, path), "utf8")))
  assert.deepEqual(importers, [])
})

test("package.json has no next and no eslint-config-next", () => {
  const manifest = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as Record<string, unknown>
  const names = ["dependencies", "devDependencies"].flatMap((key) => Object.keys(manifest[key] ?? {}))
  assert.deepEqual(
    names.filter((name) => name === "next" || name === "eslint-config-next"),
    [],
  )
})

test("the scan finds each form of an import of next", () => {
  for (const line of [
    'import Link from "next/link"',
    "import { useRouter } from 'next/navigation'",
    'import "next/font/local"',
    'const page = import("next/dynamic")',
    'const next = require("next")',
    'export { default } from "next/head"',
  ]) {
    assert.ok(NEXT_IMPORT.test(line), line)
  }
  for (const line of [
    'import { NavLink } from "@/components/nav/link"',
    'import { nextPath } from "@/lib/navigation"',
    'import x from "next-themes"',
    'import "@fontsource-variable/atkinson-hyperlegible-next"',
  ]) {
    assert.ok(!NEXT_IMPORT.test(line), line)
  }
})
