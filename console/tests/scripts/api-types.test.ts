// 07-server-state.md, "The generator": lib/api/gen/ is the output of the generator on the
// fixture, as it is. The test runs the generator again into a temporary folder and compares
// each file. So an edit by hand, or a new version of the generator that writes other code,
// fails here.
import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, relative } from "node:path"
import { after, test } from "node:test"

import { filesUnder } from "../../scripts/files.ts"
import { ROOT } from "../helpers.ts"

const COMMITTED = join(ROOT, "lib", "api", "gen")
const TEMP = mkdtempSync(join(tmpdir(), "tadoru-api-types-"))
after(() => rmSync(TEMP, { recursive: true, force: true }))

function contents(folder: string): Record<string, string> {
  const files = filesUnder(folder).map((path) => relative(folder, path))
  return Object.fromEntries(files.sort().map((path) => [path, readFileSync(join(folder, path), "utf8")]))
}

test("the generator writes lib/api/gen/ from the fixture, byte for byte", () => {
  const out = join(TEMP, "gen")
  execFileSync(join(ROOT, "node_modules", ".bin", "openapi-ts"), [], {
    cwd: ROOT,
    env: { ...process.env, TADORU_API_OUT: out },
    stdio: "pipe",
  })
  const fresh = contents(out)
  const committed = contents(COMMITTED)
  assert.ok(Object.keys(committed).includes("types.gen.ts"), "lib/api/gen/ has no types.gen.ts")
  assert.deepEqual(Object.keys(fresh), Object.keys(committed))
  for (const [path, text] of Object.entries(committed)) {
    assert.ok(fresh[path] === text, `lib/api/gen/${path} differs from a new run of pnpm api:types on the fixture`)
  }
})

test("package.json pins the generator at an exact version", () => {
  const manifest = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
    devDependencies?: Record<string, string>
  }
  assert.match(manifest.devDependencies?.["@hey-api/openapi-ts"] ?? "", /^\d+\.\d+\.\d+$/)
})
