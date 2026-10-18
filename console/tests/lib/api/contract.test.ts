import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { SUPPORTED_CONTRACT, readContract } from "../../../lib/api/contract.ts"
import type { OpenApiDocument } from "../../../lib/api/openapi.ts"

const fixture = JSON.parse(
  readFileSync(new URL("../../fixtures/openapi.json", import.meta.url), "utf8"),
) as OpenApiDocument

test("the fixture has the supported contract", () => {
  assert.deepEqual(readContract(fixture), { match: true })
})

test("a matching info.version passes", () => {
  assert.deepEqual(readContract({ info: { version: SUPPORTED_CONTRACT } }), { match: true })
})

test("a different info.version gives a mismatch with both values", () => {
  assert.deepEqual(readContract({ info: { version: "2" } }), {
    match: false,
    supported: SUPPORTED_CONTRACT,
    server: "2",
  })
})

test("a missing info.version gives a mismatch with both values", () => {
  const expected = { match: false, supported: SUPPORTED_CONTRACT, server: undefined }
  assert.deepEqual(readContract({ info: {} }), expected)
  assert.deepEqual(readContract({}), expected)
})
