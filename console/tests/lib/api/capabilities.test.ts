import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { hasField, hasRoute } from "../../../lib/api/capabilities.ts"
import type { OpenApiDocument } from "../../../lib/api/openapi.ts"

const fixture = JSON.parse(
  readFileSync(new URL("../../fixtures/openapi.json", import.meta.url), "utf8"),
) as OpenApiDocument

test("every path of the fixture starts with /api", () => {
  const paths = Object.keys(fixture.paths ?? {})
  assert.ok(paths.length > 0)
  for (const path of paths) assert.ok(path.startsWith("/api/"), path)
})

test("hasRoute answers true for a route of the fixture, in any case of the method", () => {
  assert.equal(hasRoute(fixture, "POST", "/api/session"), true)
  assert.equal(hasRoute(fixture, "delete", "/api/session"), true)
  assert.equal(hasRoute(fixture, "PATCH", "/api/accounts/{account}"), true)
})

test("hasRoute answers false for a route that is not there", () => {
  assert.equal(hasRoute(fixture, "GET", "/api/stats/top-blocked"), false)
})

test("hasRoute answers false for a method that the path does not have", () => {
  assert.equal(hasRoute(fixture, "GET", "/api/session"), false)
})

test("hasRoute answers false for a schema without paths", () => {
  assert.equal(hasRoute({}, "GET", "/api/health"), false)
})

test("hasField answers true for a field of the fixture", () => {
  assert.equal(hasField(fixture, "Problem", "setting"), true)
})

test("hasField answers false for a field that is not there", () => {
  assert.equal(hasField(fixture, "Problem", "no_such_field"), false)
})

test("hasField answers false for a schema that is not there", () => {
  assert.equal(hasField(fixture, "NoSuchSchema", "setting"), false)
  assert.equal(hasField({}, "Problem", "setting"), false)
})

test("hasField does not take a name of the object prototype as a field", () => {
  assert.equal(hasField(fixture, "Problem", "toString"), false)
  assert.equal(hasRoute(fixture, "constructor", "/api/session"), false)
})
