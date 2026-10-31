// "Code that Node runs" of 06-typescript-style.md: node --test loads each pure
// file with the type stripping of Node, with no build step. So a pure file
// imports its code with a relative path that ends in .ts, and imports no
// React package, no .tsx file and no hook. An import type line is not a value
// import, because type stripping removes the whole line. A folder never holds
// x.ts and x.tsx, because an import without an extension cannot tell them
// apart.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { basename, dirname, join, relative, sep } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

// A pure file, by its path relative to the repository: a .ts file of lib/ or
// scripts/, or a .ts file of features/ that is not a hook.
export function isPure(path: string): boolean {
  const [top] = path.split(sep)
  if (!path.endsWith(".ts") || path.endsWith(".d.ts")) return false
  if (top === "lib" || top === "scripts") return true
  return top === "features" && !basename(path).startsWith("use-")
}

// The React packages, which Node cannot run without a build.
const REACT = /^(react|react-dom|react-i18next|@tanstack\/react-[\w-]+)(\/|$)/

// Each import or export with a source, at the start of a line. Group 1 is
// "type " for a line that type stripping removes, and group 2 is the source.
// A statement stops at the next line that starts another one.
const STATEMENT = /^(?:import|export)\s+(type\s+)?(?:(?:(?!^(?:import|export)\b)[^;'"])*?\s+from\s+)?["']([^"']+)["']/gm
const DYNAMIC = /\bimport\(\s*["']([^"']+)["']\s*\)/g

// The faults of each value import of a pure source.
export function importFaults(source: string): string[] {
  const sources = [
    ...[...source.matchAll(STATEMENT)].filter((match) => match[1] === undefined).map((match) => match[2] ?? ""),
    ...[...source.matchAll(DYNAMIC)].map((match) => match[1] ?? ""),
  ]
  return sources.flatMap((from) => {
    if (from.startsWith("@/")) return [`${from}: Node does not know the alias @/`]
    if (REACT.test(from)) return [`${from}: a React package`]
    if (!from.startsWith(".")) return []
    if (from.endsWith(".tsx")) return [`${from}: a .tsx file`]
    if (!from.endsWith(".ts") && !from.endsWith(".json")) return [`${from}: a relative import without .ts`]
    if (basename(from).startsWith("use-")) return [`${from}: a hook`]
    return []
  })
}

// The folders that hold x.ts and x.tsx, as "folder/x".
export function twinFaults(paths: readonly string[]): string[] {
  const names = new Set(paths)
  return paths
    .filter((path) => path.endsWith(".ts") && names.has(`${path}x`))
    .map((path) => join(dirname(path), basename(path, ".ts")))
}

const SOURCES = sourceFiles(ROOT).map((path) => relative(ROOT, path))
const PURE = SOURCES.filter(isPure)

test("the scan finds the pure files of lib/, scripts/ and features/, and no component and no hook", () => {
  assert.ok(PURE.includes(join("lib", "format.ts")))
  assert.ok(PURE.includes(join("scripts", "csp-hashes.ts")))
  assert.ok(PURE.every((path) => !path.endsWith(".tsx")))
  assert.ok(PURE.every((path) => !basename(path).startsWith("use-")))
  assert.ok(isPure(join("features", "zones", "view.ts")))
  assert.ok(!isPure(join("features", "zones", "use-zone-records.ts")))
  assert.ok(!isPure(join("features", "zones", "page.tsx")))
  assert.ok(!isPure(join("hooks", "use-now.ts")))
  assert.ok(!isPure(join("components", "zones", "state-class.ts")))
})

test("each value import of a pure file is one that Node can run", () => {
  const faults = PURE.flatMap((path) =>
    importFaults(readFileSync(join(ROOT, path), "utf8")).map((fault) => `${path}: ${fault}`),
  )
  assert.deepEqual(faults, [])
})

test("no folder holds a .ts file and a .tsx file of one name", () => {
  assert.deepEqual(twinFaults(SOURCES), [])
})

test("the scan refuses a value import that Node cannot run", () => {
  for (const line of [
    'import { textOf } from "@/lib/phrase"',
    'import { useId } from "react"',
    'import { useQuery } from "@tanstack/react-query"',
    'import { useTranslation } from "react-i18next"',
    'import { Page } from "./page.tsx"',
    'import { textOf } from "../../lib/phrase"',
    'import { useNow } from "../../hooks/use-now.ts"',
    'export { textOf } from "@/lib/phrase"',
    'import "@/lib/phrase"',
    'const page = await import("./page.tsx")',
  ]) {
    assert.equal(importFaults(`${line}\n`).length, 1, line)
  }
})

test("the scan refuses an import with type on each name, because Node keeps it", () => {
  assert.equal(importFaults('import { type Phrase } from "@/lib/phrase"\n').length, 1)
})

test("the scan refuses an import over several lines", () => {
  const source = ["import {", "  a,", "  b,", '} from "@/lib/phrase"', ""].join("\n")
  assert.equal(importFaults(source).length, 1)
})

test("the scan does not take an import for the end of a type above it", () => {
  const source = ["export type Rows = Row[]", 'import { textOf } from "@/lib/phrase"', ""].join("\n")
  assert.equal(importFaults(source).length, 1)
})

test("the scan passes an import type line, whatever it names", () => {
  for (const line of [
    'import type { QueryKey } from "@tanstack/react-query"',
    'import type { Phrase } from "../../lib/phrase.ts"',
    'import type { Phrase } from "@/lib/phrase"',
    'import type { PageProps } from "./page.tsx"',
    'export type { Phrase } from "@/lib/phrase"',
  ]) {
    assert.deepEqual(importFaults(`${line}\n`), [], line)
  }
})

test("the scan passes a value import that Node can run", () => {
  for (const line of [
    'import { formatClock } from "../format.ts"',
    'import { QueryClient } from "@tanstack/query-core"',
    'import { format } from "date-fns"',
    'import { readFileSync } from "node:fs"',
    'import { type Phrase, textOf } from "../phrase.ts"',
  ]) {
    assert.deepEqual(importFaults(`${line}\n`), [], line)
  }
})

test("the scan finds a folder that holds x.ts and x.tsx", () => {
  const cards = join("features", "overview", "cards")
  assert.deepEqual(twinFaults([`${cards}.ts`, `${cards}.tsx`, join("lib", "cards.ts")]), [cards])
  assert.deepEqual(twinFaults([join("lib", "form.ts"), join("components", "form.tsx")]), [])
})
