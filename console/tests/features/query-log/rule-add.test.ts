import assert from "node:assert/strict"
import { test } from "node:test"

import type { Query } from "../../../lib/api/queries.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import type { SaveOutcome } from "../../../lib/drafts/save.ts"
import {
  afterRuleAdd,
  ruleActionOf,
  ruleAddStep,
  ruleNames,
  ruleRead,
  ruleSending,
  settlesHere,
  nextOpen,
  startRuleAdd,
} from "../../../features/query-log/rule-add.ts"
import { english, serverTag } from "../../helpers.ts"

function problemOf(status: number, detail: string): Problem {
  return { type: "about:blank", title: "Refused", status, detail }
}

function row(parts: Partial<Query>): Query {
  return {
    at: 1_760_000_000_000,
    kind: "query",
    name: "ads.example.com",
    qtype: 1,
    rcode: 0,
    answers: 1,
    elapsed_us: 1_000,
    source: "forwarded",
    policy: "applied",
    ...parts,
  } as Query
}

// The offer of a role that may write.
const offer = (query: Query) => ruleActionOf(query, "operator")

test("a blocked row offers to allow its name, and the name that matched in a chain", () => {
  assert.deepEqual(offer(row({ source: "blocked" })), { list: "allow", name: "ads.example.com" })
  assert.deepEqual(offer(row({ source: "blocked", block_name: "tracker.example.net" })), {
    list: "allow",
    name: "tracker.example.net",
  })
})

test("an answered or failed row offers to block its name", () => {
  for (const source of ["forwarded", "cache", "stale", "recursed", "local"] as const) {
    assert.deepEqual(offer(row({ source })), { list: "block", name: "ads.example.com" }, source)
  }
  assert.deepEqual(offer(row({ rcode: 2 })), { list: "block", name: "ads.example.com" })
})

test("a block of each kind of rule offers to allow the name", () => {
  for (const origin of ["source", "baseline", "group", "regex"] as const) {
    assert.deepEqual(
      offer(row({ source: "blocked", block_origin: origin })),
      { list: "allow", name: "ads.example.com" },
      origin,
    )
  }
})

test("a viewer and no session get no offer, and an admin gets one", () => {
  assert.equal(ruleActionOf(row({ source: "blocked" }), "viewer"), null)
  assert.equal(ruleActionOf(row({}), null), null)
  assert.deepEqual(ruleActionOf(row({}), "admin"), { list: "block", name: "ads.example.com" })
})

test("the root name offers no rule", () => {
  assert.equal(offer(row({ name: "." })), null)
  assert.equal(offer(row({ source: "blocked", block_name: "." })), null)
})

test("a query that blocking did not test offers no block", () => {
  for (const policy of ["bypassed", "disabled", "group-off"] as const) {
    assert.equal(offer(row({ policy })), null, policy)
  }
})

test("an update, a cleared name and a built-in answer offer no rule", () => {
  assert.equal(offer(row({ kind: "update" })), null)
  assert.equal(offer(row({ name: null })), null)
  assert.equal(offer(row({ name: "" })), null)
  for (const origin of ["canary", "private-relay"] as const) {
    assert.equal(offer(row({ source: "blocked", block_origin: origin })), null, origin)
  }
})

const READ = {
  settings: { block: [{ name: "ads.example.com", note: null }], allow: [{ name: "good.example.org" }] },
  etag: serverTag(41),
}

test("the dialog takes the names of its list and of the other list from the read", () => {
  assert.deepEqual(ruleNames(READ.settings, "allow"), { taken: ["good.example.org"], other: ["ads.example.com"] })
  assert.deepEqual(ruleNames({}, "block"), { taken: [], other: [] })
})

test("the save sends the list of the read with the name at its end, and the tag of the read", () => {
  const start = startRuleAdd(READ, "allow", { name: "ads.example.com" }, null)
  assert.ok(start)
  assert.deepEqual(start.body, { allow: [{ name: "good.example.org" }, { name: "ads.example.com" }] })
  assert.equal(start.etag, READ.etag)
  assert.match(start.key, /^[0-9a-f]{32}$/)
})

test("a read with no tag cannot save", () => {
  assert.equal(startRuleAdd({ ...READ, etag: undefined }, "block", { name: "x.example" }, null), null)
})

test("a save that gave no answer keeps its key for the same body", () => {
  const first = startRuleAdd(READ, "block", { name: "x.example" }, null)
  assert.ok(first)
  const step = afterRuleAdd(first, { kind: "unknown", problem: problemOf(503, "no answer") }, "block", "x.example")
  assert.equal(step.close, false)
  assert.deepEqual(step.line, { key: "queries.rule.unknown.block", values: {} })
  const again = startRuleAdd(READ, "block", { name: "x.example" }, step.pending)
  assert.equal(again?.key, first.key)
  const other = startRuleAdd(READ, "block", { name: "y.example" }, step.pending)
  assert.notEqual(other?.key, first.key)
})

test("a saved name closes the dialog with a toast that names its list", () => {
  const start = startRuleAdd(READ, "allow", { name: "ads.example.com" }, null)
  assert.ok(start)
  const step = afterRuleAdd(start, { kind: "saved", revision: 42, stillStored: [] }, "allow", "ads.example.com")
  assert.equal(step.close, true)
  assert.equal(step.pending, null)
  assert.deepEqual(step.notices, [
    {
      kind: "saved",
      phrase: { key: "queries.rule.saved.allow", values: { name: "ads.example.com", revision: 42 } },
      revision: 42,
    },
  ])
})

test("a conflict, a refusal and a failure keep the dialog open", () => {
  const start = startRuleAdd(READ, "block", { name: "x.example" }, null)
  assert.ok(start)
  const conflict = afterRuleAdd(start, { kind: "conflict", problem: problemOf(409, "moved") }, "block", "x.example")
  assert.equal(conflict.close, false)
  assert.deepEqual(conflict.line, { key: "queries.rule.line.stale", values: {} })
  assert.equal(conflict.pending, null)
  const refused = problemOf(422, "not a name")
  const refusal = afterRuleAdd(start, { kind: "refused", problem: refused, replay: false }, "block", "x.example")
  assert.equal(refusal.close, false)
  assert.equal(refusal.refusal, refused)
  const failed = problemOf(500, "disk")
  const failure = afterRuleAdd(start, { kind: "failed", problem: failed }, "block", "x.example")
  assert.equal(failure.close, false)
  assert.deepEqual(failure.notices, [{ kind: "failed", problem: failed }])
  assert.equal(failure.pending?.key, start.key)
  const large = problemOf(413, "too large")
  assert.equal(afterRuleAdd(start, { kind: "failed", problem: large }, "block", "x.example").refusal, large)
})

test("each word of the buttons, the dialog and the steps has a text", () => {
  for (const list of ["allow", "block"] as const) {
    for (const key of [`queries.rule.${list}`, `queries.rule.about.${list}`, `queries.rule.add.${list}`]) {
      assert.equal(typeof english(key), "string", key)
    }
    const start = startRuleAdd(READ, list, { name: "x.example" }, null)
    assert.ok(start)
    const outcomes: SaveOutcome[] = [
      { kind: "saved", revision: 42, stillStored: [] },
      { kind: "conflict", problem: problemOf(409, "moved") },
      { kind: "unknown", problem: problemOf(503, "no answer") },
    ]
    for (const outcome of outcomes) {
      const step = afterRuleAdd(start, outcome, list, "x.example")
      const phrases = [step.line, ...step.notices.map((notice) => (notice.kind === "saved" ? notice.phrase : null))]
      for (const phrase of phrases) if (phrase !== null) assert.equal(typeof english(phrase.key), "string", phrase.key)
    }
  }
  for (const key of ["queries.rule.show", "queries.rule.line.noRevision"]) assert.equal(typeof english(key), "string")
})

const DATA = { settings: {}, etag: serverTag(41) }
const reading = (parts: Partial<Parameters<typeof ruleRead>[0]>) => ({
  data: DATA as typeof DATA | undefined,
  dataUpdatedAt: 2_000,
  error: null as Problem | null,
  isFetching: false,
  ...parts,
})

test("only a read at or after the floor fills the dialog", () => {
  assert.deepEqual(ruleRead(reading({}), 2_000), { kind: "ready", read: DATA })
  assert.deepEqual(ruleRead(reading({}), 2_001), { kind: "missing" })
  assert.deepEqual(ruleRead(reading({ data: undefined }), 0), { kind: "missing" })
  assert.deepEqual(ruleRead(reading({ isFetching: true }), 0), { kind: "waiting" })
})

test("a failed read shows its problem, also over an older read", () => {
  const problem = problemOf(503, "stopping")
  assert.deepEqual(ruleRead(reading({ error: problem }), 3_000), { kind: "failed", problem })
  assert.deepEqual(ruleRead(reading({ error: problem }), 0), { kind: "failed", problem })
})

test("a conflict raises the floor, so the read before it no longer counts", () => {
  const start = startRuleAdd(DATA, "block", { name: "x.example" }, null)
  assert.ok(start)
  const conflict = afterRuleAdd(start, { kind: "conflict", problem: problemOf(409, "moved") }, "block", "x.example")
  assert.equal(conflict.readAgain, true)
  const saved = afterRuleAdd(start, { kind: "saved", revision: 42, stillStored: [] }, "block", "x.example")
  assert.equal(saved.readAgain, false)
})

test("a click on Add while the form is closed or slides out does nothing", () => {
  const ready = { kind: "ready", read: {} } as const
  assert.equal(ruleAddStep(null, ready), "ignore")
  assert.equal(ruleAddStep(null, { kind: "missing" }), "ignore")
  assert.equal(ruleAddStep(1000, ready), "send")
  assert.equal(ruleAddStep(1000, { kind: "missing" }), "readAgain")
  assert.equal(ruleAddStep(1000, { kind: "waiting" }), "readAgain")
})

test("only the save of this open holds the form", () => {
  assert.equal(ruleSending(true, 1000, 1000), true)
  // The back gesture closed the form during its save, and the user opened it again.
  assert.equal(ruleSending(true, 1000, 2000), false)
  assert.equal(ruleSending(true, 1000, null), false)
  assert.equal(ruleSending(false, 1000, 1000), false)
})

test("two opens in the same millisecond get two stamps, and the old save holds and closes nothing", () => {
  const clock = 1_700_000_000_000
  const first = nextOpen(0)
  const second = nextOpen(first)
  assert.notEqual(first, second)
  // The stamps do not come from the clock, so the same clock value cannot join them.
  assert.notEqual(first, clock)
  // The save of the first open runs while the second is open.
  assert.equal(ruleSending(true, first, second), false)
  assert.equal(settlesHere(first, second), false)
  assert.equal(settlesHere(first, null), false)
  assert.equal(settlesHere(second, second), true)
})
