import assert from "node:assert/strict"
import { test } from "node:test"

import {
  BAD_BODY_PROBLEM_TYPE,
  NETWORK_PROBLEM_TYPE,
  type Problem,
  SUPERSEDED_PROBLEM_TYPE,
  COMMAND_REFUSED_PROBLEM_TYPE,
  consoleProblem,
  UNKNOWN_ROLE_PROBLEM_TYPE,
} from "../../../lib/api/problem.ts"
import { grantPhrases, problemMessage, problemText } from "../../../lib/feedback/problem-message.ts"

// A stub of the i18next function. It gives the key, and the status when the
// key has one, so a test sees which text the helper asked for.
function t(key: string, options?: Record<string, unknown>): string {
  return options?.status === undefined ? key : `${key}:${String(options.status)}`
}

test("a problem with a title gives its title and detail as they are", () => {
  const problem: Problem = {
    type: "/problems/refused",
    title: "The zone is in use",
    status: 409,
    detail: "the zone example.com has 3 records",
  }
  assert.deepEqual(problemMessage(problem, t), {
    title: "The zone is in use",
    detail: "the zone example.com has 3 records",
  })
})

test("a problem with a title and no detail gives no detail", () => {
  const problem: Problem = { type: "/problems/internal", title: "Internal error", status: 500 }
  assert.deepEqual(problemMessage(problem, t), { title: "Internal error" })
})

test("a problem without a title gives the message for its status", () => {
  for (const status of [400, 401, 403, 404, 409, 429, 500, 503]) {
    const problem: Problem = { type: "/problems/x", title: "", status }
    assert.deepEqual(problemMessage(problem, t), { title: `problem.status.${status}` })
  }
})

test("a status with no message of its own gives the other message with the status", () => {
  const problem: Problem = { type: "/problems/x", title: "", status: 418 }
  assert.deepEqual(problemMessage(problem, t), { title: "problem.status.other:418" })
})

test("a body that was not a problem document gives the message for its status", () => {
  // toProblem puts the status text of HTTP in the title. That text is not
  // words of the server, so the console uses its own message.
  const problem: Problem = { type: "about:blank", title: "Not Found", status: 404 }
  assert.deepEqual(problemMessage(problem, t), { title: "problem.status.404" })
})

test("a network failure gives the network message and keeps the detail", () => {
  const problem: Problem = {
    type: NETWORK_PROBLEM_TYPE,
    title: "Network failure",
    status: 0,
    detail: "Failed to fetch",
  }
  assert.deepEqual(problemMessage(problem, t), { title: "problem.network", detail: "Failed to fetch" })
})

test("an unknown role gives the unknown role message and keeps the detail", () => {
  const problem: Problem = {
    type: UNKNOWN_ROLE_PROBLEM_TYPE,
    title: "Unknown role",
    status: 0,
    detail: 'the server named the role "owner"',
  }
  assert.deepEqual(problemMessage(problem, t), {
    title: "problem.unknownRole",
    detail: 'the server named the role "owner"',
  })
})

test("an unreadable answer gives its own message and keeps the detail", () => {
  const problem: Problem = { type: BAD_BODY_PROBLEM_TYPE, title: "Unreadable answer", status: 0, detail: "bad JSON" }
  assert.deepEqual(problemMessage(problem, t), { title: "problem.badBody", detail: "bad JSON" })
})

// RFC 9457 allows a real problem document of the type about:blank. Its title
// is the status text of HTTP, so the console uses its own message for the
// status. The detail is words of the server, so it stays.
test("a problem of the type about:blank keeps the detail of the server", () => {
  const problem: Problem = { type: "about:blank", title: "Conflict", status: 409, detail: "the name is taken" }
  assert.deepEqual(problemMessage(problem, t), { title: "problem.status.409", detail: "the name is taken" })
})

test("a problem with an empty title gives the message for its status and keeps the detail", () => {
  const problem: Problem = { type: "/problems/x", title: "", status: 500, detail: "the disk is full" }
  assert.deepEqual(problemMessage(problem, t), { title: "problem.status.500", detail: "the disk is full" })
})

// The type comes from the server. A name that an object has from its
// prototype is not a problem of the console.
test("a problem type such as toString or __proto__ gives the title of the server", () => {
  for (const type of ["toString", "__proto__", "constructor", "hasOwnProperty"]) {
    const problem: Problem = { type, title: "Odd type", status: 400, detail: "a detail" }
    assert.deepEqual(problemMessage(problem, t), { title: "Odd type", detail: "a detail" })
  }
})

test("a superseded request gives its own message", () => {
  const problem: Problem = { type: SUPERSEDED_PROBLEM_TYPE, title: "Superseded", status: 0 }
  assert.deepEqual(problemMessage(problem, t), { title: "problem.superseded" })
})

test("a command that the history shows as refused gives its own message, with the reason of its row", () => {
  const problem = consoleProblem(COMMAND_REFUSED_PROBLEM_TYPE, "another source reads blocklists/ours.txt")
  assert.deepEqual(problemMessage(problem, t), {
    title: "problem.commandRefused",
    detail: "another source reads blocklists/ours.txt",
  })
  assert.deepEqual(problemMessage(consoleProblem(COMMAND_REFUSED_PROBLEM_TYPE, ""), t), {
    title: "problem.commandRefused",
  })
})

test("problemText gives the detail, or the title when there is no detail", () => {
  const base: Problem = { type: "/problems/invalid-setting", title: "Invalid setting", status: 422 }
  assert.equal(problemText({ ...base, detail: "99 is outside 0 to 10" }, t), "99 is outside 0 to 10")
  assert.equal(problemText(base, t), "Invalid setting")
})

test("grantPhrases gives the words of each grant of a needs-admin, and other for a grant it does not know", () => {
  const sources = [
    { id: "nas", grant: "private" },
    { id: "lan", grant: "proxied" },
    { id: "mirror", grant: "proxy" },
    { id: "later", grant: "tunnel" },
    { id: "odd", grant: "toString" },
  ]
  assert.deepEqual(grantPhrases({ sources }), [
    { key: "problem.grants.private", values: { id: "nas", grant: "private" } },
    { key: "problem.grants.proxied", values: { id: "lan", grant: "proxied" } },
    { key: "problem.grants.proxy", values: { id: "mirror", grant: "proxy" } },
    { key: "problem.grants.other", values: { id: "later", grant: "tunnel" } },
    { key: "problem.grants.other", values: { id: "odd", grant: "toString" } },
  ])
  assert.deepEqual(grantPhrases({}), [])
})
