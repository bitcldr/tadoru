import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { hasField, hasParameter, hasRoute, probeState, probeView } from "../../../lib/api/capabilities.ts"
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
  assert.equal(hasRoute(fixture, "DELETE", "/api/health"), false)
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

test("hasParameter finds a parameter of the operation in the fixture", () => {
  assert.equal(hasParameter(fixture, "GET", "/api/queries", "client"), true)
  assert.equal(hasParameter(fixture, "get", "/api/queries", "limit"), true)
})

test("hasParameter answers false for a parameter that is not there", () => {
  assert.equal(hasParameter(fixture, "GET", "/api/queries", "nosuch"), false)
  assert.equal(hasParameter(fixture, "GET", "/api/queries", "toString"), false)
})

test("hasParameter answers false for a path or a method that is not there", () => {
  assert.equal(hasParameter(fixture, "GET", "/api/no-such-path", "client"), false)
  assert.equal(hasParameter(fixture, "POST", "/api/queries", "client"), false)
  assert.equal(hasParameter({}, "GET", "/api/queries", "client"), false)
})

test("hasParameter finds a parameter on the level of the path", () => {
  const copy = structuredClone(fixture)
  const item = copy.paths?.["/api/queries"]
  assert.ok(item)
  item.parameters = [{ name: "nosuch", in: "query" }]
  assert.equal(hasParameter(copy, "GET", "/api/queries", "nosuch"), true)
  assert.equal(hasParameter(fixture, "GET", "/api/queries", "nosuch"), false)
})

test("hasParameter needs the method even when the path has the parameter", () => {
  const copy = structuredClone(fixture)
  const item = copy.paths?.["/api/queries"]
  assert.ok(item)
  item.parameters = [{ name: "qtype", in: "query" }]
  assert.equal(hasParameter(copy, "POST", "/api/queries", "qtype"), false)
})

test("hasParameter skips a parameter list that is not an array, and a broken entry", () => {
  const copy = structuredClone(fixture)
  const item = copy.paths?.["/api/queries"]
  assert.ok(item)
  item.parameters = { name: "qtype" }
  item.get = { parameters: [null, "qtype", { in: "query" }] }
  assert.equal(hasParameter(copy, "GET", "/api/queries", "qtype"), false)
})

test("probeState answers waiting or ready for each kind of probe", () => {
  assert.equal(probeState(fixture, { kind: "route", method: "POST", path: "/api/session" }), "ready")
  assert.equal(probeState(fixture, { kind: "route", method: "GET", path: "/api/stats/top-blocked" }), "waiting")
  assert.equal(probeState(fixture, { kind: "field", schema: "Problem", field: "setting" }), "ready")
  assert.equal(probeState(fixture, { kind: "field", schema: "Hour", field: "devices" }), "waiting")
  assert.equal(probeState(fixture, { kind: "parameter", method: "GET", path: "/api/queries", name: "client" }), "ready")
  assert.equal(
    probeState(fixture, { kind: "parameter", method: "GET", path: "/api/queries", name: "nosuch" }),
    "waiting",
  )
})

const WAITING = { kind: "field", schema: "Hour", field: "devices" } as const
const READY = { kind: "route", method: "POST", path: "/api/session" } as const

test("probeView loads while the OpenAPI document loads", () => {
  assert.equal(probeView({ kind: "loading" }, READY), "loading")
})

test("probeView waits when the OpenAPI document cannot be read", () => {
  const problem = { type: "about:blank", title: "Bad Gateway", status: 502 }
  assert.equal(probeView({ kind: "error", problem }, READY), "waiting")
})

test("probeView follows the probe once the OpenAPI document is read", () => {
  assert.equal(probeView({ kind: "ready", spec: fixture }, WAITING), "waiting")
  assert.equal(probeView({ kind: "ready", spec: fixture }, READY), "ready")
})
