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
  assert.deepEqual(readContract({ info: { version: "3" } }), { match: false, server: "3" })
  assert.deepEqual(readContract({ info: { version: "4" } }), { match: false, server: "4" })
  assert.deepEqual(readContract({ info: { version: "5" } }), { match: false, server: "5" })
  assert.deepEqual(readContract({ info: { version: "6" } }), { match: false, server: "6" })
  assert.deepEqual(readContract({ info: { version: "7" } }), { match: false, server: "7" })
})

test("the console supports contract 8, where a new API token takes a session, its forgery token and the password as a proof", () => {
  assert.equal(SUPPORTED_CONTRACT, "8")
  const document = fixture as unknown as {
    paths: Record<
      string,
      {
        post: {
          security: unknown
          parameters: { name: string; required: boolean; schema: { type: unknown } }[]
          requestBody: { required: boolean; content: Record<string, { schema: unknown }> }
        }
      }
    >
    components: { schemas: Record<string, { required: string[]; properties: Record<string, { type: unknown }> }> }
  }
  const mint = document.paths["/api/tokens"]?.post
  assert.deepEqual(mint?.security, [{ session: [] }])
  assert.deepEqual(
    mint?.parameters.map(({ name, required, schema }) => [name, required, schema.type]),
    [["x-csrf-token", true, "string"]],
  )
  assert.equal(mint?.requestBody.required, true)
  assert.deepEqual(mint?.requestBody.content["application/json"]?.schema, { $ref: "#/components/schemas/NewToken" })
  assert.deepEqual(document.components.schemas.NewToken?.required, ["proof"])
  assert.deepEqual(document.components.schemas.Proof?.required, ["password"])
  assert.equal(document.components.schemas.Proof?.properties.password?.type, "string")
})

test("a missing info.version gives a mismatch with no number of the server", () => {
  const expected = { match: false, server: undefined }
  assert.deepEqual(readContract({ info: {} }), expected)
  assert.deepEqual(readContract({}), expected)
})
