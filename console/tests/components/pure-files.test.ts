// The rule "Code that Node runs" of the TypeScript style: node --test loads
// each pure file with the type stripping of Node, with no build step. So a
// pure file imports its code with a relative path that ends in .ts, and
// imports no React package, no .tsx file and no hook. An import type line is
// not a value import, because type stripping removes the whole line. A folder
// never holds x.ts and x.tsx, because an import without an extension cannot
// tell them apart.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { stripTypeScriptTypes } from "node:module"
import { basename, dirname, join, normalize, relative, sep } from "node:path"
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
// A call of import() that loads code, with its source in quotes or in a
// template. The scan reads it in the code that type stripping leaves, so an
// import() that names a type is gone and every other one stays.
const DYNAMIC = /\bimport\(\s*(["'`])([^"'`]+)\1\s*\)/g

// What a slash follows when it starts a regular expression and not a
// division: a punctuator, an arrow or a keyword.
const BEFORE_REGEX = /(^|[(,=:[!&|?{};]|=>|\b(?:typeof|case|in|of|void|throw|await|yield|else|return))\s*$/

// The code that Node runs: stripTypeScriptTypes of node:module removes the
// types, as type stripping does. A source that does not parse, such as a
// stand-in of a test, stays as it is. The scan of the repository makes sure
// that each pure file parses.
export function strippedTypes(source: string): string | null {
  try {
    return stripTypeScriptTypes(source)
  } catch {
    return null
  }
}

// The source with no comments, so the words of a comment neither hide an
// import nor make one. Strings, templates and regular expressions stay as
// they are, so a quote or a slash in them starts no comment.
export function withoutComments(source: string): string {
  let out = ""
  let index = 0
  // Copies a literal that ends at an unescaped end, such as a string. A
  // regular expression ends only outside its classes, such as [^"'/].
  const copy = (end: string, regex: boolean) => {
    let inClass = false
    out += source[index++] ?? ""
    while (index < source.length) {
      const char = source[index] ?? ""
      out += char
      index++
      if (char === "\\") {
        out += source[index] ?? ""
        index++
      } else if (regex && char === "[") inClass = true
      else if (regex && char === "]") inClass = false
      else if (char === end && !inClass) return
      else if (regex && char === "\n") return
    }
  }
  while (index < source.length) {
    const char = source[index] ?? ""
    const next = source[index + 1]
    if (char === "/" && next === "/") {
      while (index < source.length && source[index] !== "\n") index++
    } else if (char === "/" && next === "*") {
      const end = source.indexOf("*/", index + 2)
      const comment = source.slice(index, end === -1 ? source.length : end + 2)
      out += comment.replace(/[^\n]/g, " ")
      index += comment.length
    } else if (char === '"' || char === "'" || char === "`") {
      copy(char, false)
    } else if (char === "/" && BEFORE_REGEX.test(out.slice(-12))) {
      copy("/", true)
    } else {
      out += char
      index++
    }
  }
  return out
}

// The faults of each value import of the pure source at path, relative to the
// repository. A relative import must name a pure file or a .json file.
export function importFaults(source: string, path: string): string[] {
  const code = withoutComments(source)
  const run = withoutComments(strippedTypes(source) ?? source)
  const sources = [
    ...[...code.matchAll(STATEMENT)].filter((match) => match[1] === undefined).map((match) => match[2] ?? ""),
    ...[...run.matchAll(DYNAMIC)].map((match) => match[2] ?? ""),
  ]
  return sources.flatMap((from) => {
    if (from.startsWith("@/")) return [`${from}: Node does not know the alias @/`]
    if (REACT.test(from)) return [`${from}: a React package`]
    if (!from.startsWith(".")) return []
    if (from.endsWith(".json")) return []
    if (from.endsWith(".tsx")) return [`${from}: a .tsx file`]
    if (!from.endsWith(".ts")) return [`${from}: a relative import without .ts`]
    if (basename(from).startsWith("use-")) return [`${from}: a hook`]
    if (!isPure(normalize(join(dirname(path), from)))) return [`${from}: not a pure file`]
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

// The stand-in path of the sources of the tests below.
const PROBE = join("features", "zones", "probe.ts")

const SOURCES = sourceFiles(ROOT).map((path) => relative(ROOT, path))
const PURE = SOURCES.filter(isPure)

test("the scan finds the pure files of lib/, scripts/ and features/, and no component and no hook", () => {
  assert.ok(PURE.includes(join("lib", "format.ts")))
  assert.ok(PURE.includes(join("scripts", "csp-hashes.ts")))
  assert.ok(PURE.includes(join("features", "zones", "view.ts")))
  assert.ok(PURE.every((path) => !path.endsWith(".tsx")))
  assert.ok(PURE.every((path) => !basename(path).startsWith("use-")))
  assert.ok(isPure(join("features", "zones", "view.ts")))
  assert.ok(!isPure(join("features", "zones", "use-zone-records.ts")))
  assert.ok(!isPure(join("features", "zones", "page.tsx")))
  assert.ok(!isPure(join("hooks", "use-now.ts")))
  assert.ok(!isPure(join("components", "zones", "state-class.ts")))
})

test("Node can strip the types of each pure file", () => {
  assert.deepEqual(
    PURE.filter((path) => strippedTypes(readFileSync(join(ROOT, path), "utf8")) === null),
    [],
  )
})

test("each value import of a pure file is one that Node can run", () => {
  const faults = PURE.flatMap((path) =>
    importFaults(readFileSync(join(ROOT, path), "utf8"), path).map((fault) => `${path}: ${fault}`),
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
    'import { STATE_CLASS } from "../../components/zones/state-class.ts"',
  ]) {
    assert.equal(importFaults(`${line}\n`, PROBE).length, 1, line)
  }
})

test("the scan refuses an import with type on each name, because Node keeps it", () => {
  assert.equal(importFaults('import { type Phrase } from "@/lib/phrase"\n', PROBE).length, 1)
})

test("the scan refuses an import over several lines", () => {
  const source = ["import {", "  a,", "  b,", '} from "@/lib/phrase"', ""].join("\n")
  assert.equal(importFaults(source, PROBE).length, 1)
})

test("the scan does not take an import for the end of a type above it", () => {
  const source = ["export type Rows = Row[]", 'import { textOf } from "@/lib/phrase"', ""].join("\n")
  assert.equal(importFaults(source, PROBE).length, 1)
})

test("the scan reads an import whose comment holds an apostrophe", () => {
  const source = ["import {", "  // the page's words", "  textOf,", '} from "@/lib/phrase"', ""].join("\n")
  assert.equal(importFaults(source, PROBE).length, 1)
})

test("the scan skips an import in a comment and in the place of a type", () => {
  for (const line of [
    '// import { textOf } from "@/lib/phrase"',
    '/* const page = await import("./page.tsx") */',
    'type Page = typeof import("./page.tsx")',
    'let props: import("./page.tsx").Props',
    'const pages: Array<import("./page.tsx").Props> = []',
  ]) {
    assert.deepEqual(importFaults(`${line}\n`, PROBE), [], line)
  }
})

test("a regular expression after an arrow or a keyword starts no string of the scan", () => {
  const regex = "/[\"']/.test(s)"
  for (const head of ["=>", "typeof", "case", "in", "of", "void", "throw", "await", "yield", "else", "return"]) {
    const source = [
      `const q = (s: string) ${head} ${regex}`,
      "export {",
      "  a, // it's",
      '} from "@/lib/phrase"',
      "",
    ].join("\n")
    assert.equal(importFaults(source, PROBE).length, 1, head)
  }
})

test("the scan refuses an import() that loads code, wherever it stands", () => {
  for (const line of [
    'const pages = { zone: import("./page.tsx") }',
    'const p = ok ? null : import("./page.tsx")',
    'const kind = typeof import("./x.tsx")',
    "const page = import(`./page.tsx`)",
  ]) {
    assert.equal(importFaults(`${line}\n`, PROBE).length, 1, line)
  }
  assert.deepEqual(importFaults('let x: import("@/lib/api/x").T\n', PROBE), [])
})

test("a quote in a regular expression or a string starts no string of the scan", () => {
  const source = ["const QUOTE = /[\"']/", 'const TEXT = "it\'s"', '// import { textOf } from "@/lib/phrase"', ""].join(
    "\n",
  )
  assert.deepEqual(importFaults(source, PROBE), [])
  assert.equal(importFaults(`${source}import { textOf } from "@/lib/phrase"\n`, PROBE).length, 1)
})

test("the scan passes an import type line, whatever it names", () => {
  for (const line of [
    'import type { QueryKey } from "@tanstack/react-query"',
    'import type { Phrase } from "../../lib/phrase.ts"',
    'import type { Phrase } from "@/lib/phrase"',
    'import type { PageProps } from "./page.tsx"',
    'export type { Phrase } from "@/lib/phrase"',
  ]) {
    assert.deepEqual(importFaults(`${line}\n`, PROBE), [], line)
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
    assert.deepEqual(importFaults(`${line}\n`, PROBE), [], line)
  }
})

test("the scan finds a folder that holds x.ts and x.tsx", () => {
  const cards = join("features", "overview", "cards")
  assert.deepEqual(twinFaults([`${cards}.ts`, `${cards}.tsx`, join("lib", "cards.ts")]), [cards])
  assert.deepEqual(twinFaults([join("lib", "form.ts"), join("components", "form.tsx")]), [])
})
