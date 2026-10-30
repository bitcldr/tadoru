import assert from "node:assert/strict"
import { test } from "node:test"

import { fixtureText } from "../../scripts/api-fetch.ts"

const DOCUMENT = { openapi: "3.1.0", info: { title: "Tadoru", version: "2" }, paths: { "/api/health": {} } }

test("fixtureText writes the document two spaces deep, with a new line at the end", () => {
  const text = fixtureText(200, JSON.stringify(DOCUMENT))
  assert.equal(text, `${JSON.stringify(DOCUMENT, null, 2)}\n`)
})

test("fixtureText refuses an answer that is not 200", () => {
  assert.throws(() => fixtureText(401, JSON.stringify(DOCUMENT)), /answered 401/)
  assert.throws(() => fixtureText(204, ""), /answered 204/)
})

test("fixtureText refuses a body that is not an OpenAPI document", () => {
  for (const body of [
    "<!doctype html><title>Tadoru</title>",
    "",
    "[]",
    "null",
    JSON.stringify({ paths: {} }),
    JSON.stringify({ openapi: "2.0", paths: {} }),
    JSON.stringify({ openapi: "3.1.0" }),
    JSON.stringify({ openapi: 3.1, paths: {} }),
  ]) {
    assert.throws(() => fixtureText(200, body), /not JSON|not an OpenAPI/, body)
  }
})
