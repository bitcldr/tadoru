import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import { problemField } from "../../../lib/feedback/problem-field.ts"

const FIELDS = ["token", "user", "password"] as const

function problem(setting?: string): Problem {
  return setting ? { type: "invalid", title: "Refused", status: 422, setting } : { type: "x", title: "y", status: 401 }
}

test("problemField names the field that the server refused", () => {
  assert.equal(problemField(problem("user"), FIELDS), "user")
  assert.equal(problemField(problem("password"), FIELDS), "password")
})

test("problemField gives undefined when the problem names no field of the form", () => {
  assert.equal(problemField(problem(), FIELDS), undefined)
  assert.equal(problemField(problem("dns.cache.size"), FIELDS), undefined)
  assert.equal(problemField(null, FIELDS), undefined)
})
