// 07-server-state.md, "The generator" and "The hard rules" (ADR-046). Node loads the output of
// the generator with type stripping, as it loads lib/. Only lib/api/ imports lib/api/gen/, so a
// component never calls the SDK, and the other files take the types from lib/api/<domain>.ts.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join, relative, sep } from "node:path"
import { test } from "node:test"

import { client } from "../../../lib/api/gen/client.gen.ts"
import { health } from "../../../lib/api/gen/sdk.gen.ts"
import { json, ROOT, sourceFiles } from "../../helpers.ts"

test("Node loads the generated client and its SDK runs a call", async () => {
  assert.equal(typeof client.request, "function")
  const urls: string[] = []
  const answer = await health({
    baseUrl: "http://console.invalid",
    fetch: async (request: RequestInfo | URL) => {
      urls.push(request instanceof Request ? request.url : String(request))
      return json({ ok: true })
    },
  })
  assert.deepEqual(urls, ["http://console.invalid/api/health"])
  assert.deepEqual(answer.data, { ok: true })
})

// An import or an export of a path with the segment api/gen, such as "./gen/types.gen.ts" seen
// from lib/api/, "../api/gen/sdk.gen.ts", "@/lib/api/gen/client.gen" or "../api/./gen".
const GEN_IMPORT = /(?:\bfrom|\bimport)\s*\(?\s*["'`](?:[^"'`]*\/)?api\/(?:\.\/)*gen(?:\/[^"'`]*)?["'`]/

// This file loads the output to prove that Node runs it. The test of the stubs of fetch sends
// calls through the generated client, to prove that the stubs keep its calls as they keep those of
// request. The test of the client sends calls through the client that lib/api/client.ts configures.
const LOADERS = [
  join("tests", "lib", "api", "gen.test.ts"),
  join("tests", "helpers.test.ts"),
  join("tests", "lib", "api", "client.test.ts"),
]

test("no file outside lib/api/ imports lib/api/gen/", () => {
  const files = [...sourceFiles(), ...sourceFiles(join(ROOT, "tests"))]
    .map((path) => relative(ROOT, path))
    .filter((path) => !path.startsWith(`lib${sep}api${sep}`) && !LOADERS.includes(path))
  assert.ok(files.includes(join("features", "zones", "stub.ts")), "the scan found no file of features/")
  assert.ok(files.includes(join("tests", "features", "zones", "stub.test.ts")), "the scan found no test")
  const importers = files.filter((path) => GEN_IMPORT.test(readFileSync(join(ROOT, path), "utf8")))
  assert.deepEqual(importers, [])
})

test("the scan finds each form of an import of lib/api/gen/", () => {
  for (const line of [
    'import type { ZoneRow } from "../api/gen/types.gen.ts"',
    'import type * as Gen from "@/lib/api/gen/types.gen"',
    "import { health } from '../../lib/api/gen/sdk.gen.ts'",
    'export { client } from "@/lib/api/gen/client.gen.ts"',
    'const sdk = await import("../api/gen/sdk.gen.ts")',
    "const sdk = await import(`../api/gen/sdk.gen.ts`)",
    'import type { ZoneRow } from "../api/./gen/types.gen.ts"',
    'import type { ZoneRow } from "./../../lib/./api/gen/types.gen.ts"',
  ]) {
    assert.ok(GEN_IMPORT.test(line), line)
  }
  for (const line of [
    'import type { ZoneRow } from "../api/zones.ts"',
    'import { general } from "@/lib/settings/general"',
    'import { generation } from "../session/store.ts"',
  ]) {
    assert.ok(!GEN_IMPORT.test(line), line)
  }
})
