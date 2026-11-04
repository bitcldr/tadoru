// The build of the console is a Vite single-page app in out/ (ADR-045). These tests read
// package.json and vite.config.ts, because the tests run no build.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { ROOT } from "./helpers.ts"

test("pnpm build runs the type check, vite build, then 404.html, then csp-hashes.json", () => {
  const scripts = (JSON.parse(readFileSync(`${ROOT}/package.json`, "utf8")) as { scripts: Record<string, string> })
    .scripts
  assert.deepEqual(
    (scripts.build ?? "").split("&&").map((step) => step.trim()),
    ["tsc --noEmit", "vite build", "node scripts/not-found.ts", "node scripts/csp-hashes.ts"],
  )
})

test("vite build writes to out/", () => {
  const config = readFileSync(`${ROOT}/vite.config.ts`, "utf8")
  assert.match(config, /build: \{\s*outDir: "out",/)
})
