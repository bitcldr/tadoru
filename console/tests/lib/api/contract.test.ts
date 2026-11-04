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

test("a different info.version gives a mismatch with the number of the server", () => {
  assert.deepEqual(readContract({ info: { version: "1" } }), { match: false, server: "1" })
  assert.deepEqual(readContract({ info: { version: "2" } }), { match: false, server: "2" })
  assert.deepEqual(readContract({ info: { version: "4" } }), { match: false, server: "4" })
})

test("the console supports contract 3, whose top list is an object with its ranks", () => {
  assert.equal(SUPPORTED_CONTRACT, "3")
})

test("a missing info.version gives a mismatch with no number of the server", () => {
  const expected = { match: false, server: undefined }
  assert.deepEqual(readContract({ info: {} }), expected)
  assert.deepEqual(readContract({}), expected)
})
