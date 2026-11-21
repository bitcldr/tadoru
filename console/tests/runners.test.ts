// The two runners of the tests (ADR-088). The test runner of Node takes each file that ends in
// .test.ts, and Vitest each file that ends in .test.tsx. pnpm test:run runs both, so the five
// checks count both.
import assert from "node:assert/strict"
import { readdirSync, readFileSync } from "node:fs"
import { join, relative } from "node:path"
import { test } from "node:test"

import { ROOT } from "./helpers.ts"

const TESTS = join(ROOT, "tests")

function testFiles(folder: string): string[] {
  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name)
    if (entry.isDirectory()) return entry.name === "fixtures" ? [] : testFiles(path)
    return /\.test\.[a-z]+$/.test(entry.name) ? [relative(ROOT, path)] : []
  })
}

// The runner that a test file imports its `test` from.
function runnerOf(source: string): string[] {
  return [...source.matchAll(/^import \{[^}]*\btest\b[^}]*\} from "(node:test|vitest)"/gm)].map(
    (match) => match[1] ?? "",
  )
}

test("pnpm test:run runs node:test, then Vitest, both in UTC", () => {
  const scripts = (JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { scripts: Record<string, string> })
    .scripts
  assert.deepEqual(
    (scripts["test:run"] ?? "").split("&&").map((step) => step.trim()),
    ['TZ=UTC node --test --test-timeout=60000 "tests/**/*.test.ts"', "TZ=UTC vitest run"],
  )
  const config = readFileSync(join(ROOT, "vitest.config.ts"), "utf8")
  assert.match(config, /include: \["tests\/\*\*\/\*\.test\.tsx"\],/)
  assert.match(config, /testTimeout: 60_000,/)
})

test("each test file ends in .test.ts or .test.tsx, and takes test from the runner of its ending", () => {
  const files = testFiles(TESTS)
  assert.ok(
    files.some((path) => path.endsWith(".test.tsx")),
    "the scan found no test for Vitest",
  )
  const faults = files.flatMap((path) => {
    const runner = path.endsWith(".test.ts") ? "node:test" : path.endsWith(".test.tsx") ? "vitest" : null
    if (runner === null) return [`${path}: no runner takes this ending`]
    const runners = runnerOf(readFileSync(join(ROOT, path), "utf8"))
    return runners.length === 1 && runners[0] === runner ? [] : [`${path}: imports test from ${runners.join(", ")}`]
  })
  assert.deepEqual(faults, [])
})

test("the scan finds the runner of each form of an import of test", () => {
  assert.deepEqual(runnerOf('import { test } from "node:test"'), ["node:test"])
  assert.deepEqual(runnerOf('import { afterEach, test, vi } from "vitest"'), ["vitest"])
  assert.deepEqual(runnerOf('import { describe } from "node:test"'), [])
  assert.deepEqual(runnerOf('import { test } from "vitest"\nimport { test as other } from "node:test"'), [
    "vitest",
    "node:test",
  ])
})
