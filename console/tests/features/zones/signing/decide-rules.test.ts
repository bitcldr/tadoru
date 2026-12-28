// The rules of the decision about a held or signed name, features/zones/signing/decide.ts.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  bodyOf,
  canDecide,
  decideStep,
  isDsLine,
  isTyped,
  previewOf,
  waysOf,
} from "../../../../features/zones/signing/decide.ts"
import { NETWORK_PROBLEM_TYPE, type Problem } from "../../../../lib/api/problem.ts"
import type { OverrideAsked, OverrideDone, OverrideShown, ZoneSigning } from "../../../../lib/api/zone-signing.ts"
import type { SentOutcome } from "../../../../lib/drafts/save.ts"
import { english, laterWord } from "../../../helpers.ts"

const WORDS = "zones.signing.decide."
const shown = (ways: unknown[]) => ({ apex: "example.org.", lines: ["a line"], ways }) as OverrideShown

test("an administrator decides about a held or stopped zone that is turned on, and nobody else", () => {
  const can = (state: string, decides = true, enabled = true) =>
    canDecide({ state } as ZoneSigning, { decides, enabled })
  for (const state of ["held", "stopped"]) {
    assert.deepEqual([can(state), can(state, false), can(state, true, false)], [true, false, false], state)
  }
  for (const state of ["signed", "waits", "key_ready", "not_signed", "moon"]) assert.equal(can(state), false, state)
})

test("a way is open only with its ask and its words, and a way that nobody knows is never open", () => {
  const ways = waysOf(
    shown([
      { action: "serve", ask: "a1", words: "The risk" },
      { action: "leave", ask: "a2" },
      { action: "delete", reason: "Not now", ask: "a3", words: "The risk" },
      { action: laterWord("moon"), ask: "a4", words: "It does something" },
      { action: "toString", ask: "a5", words: "It does something" },
    ]),
  )
  assert.deepEqual(
    ways.map(({ id, text, take }) => [id, text, take]),
    [
      ["serve", "The risk", { action: "serve", ask: "a1", endsSigning: false }],
      ["leave", null, null],
      ["delete", "Not now", null],
      ["moon", "It does something", null],
      ["toString", "It does something", null],
    ],
  )
  const ends = waysOf(
    shown([
      { action: "leave", ask: "a", words: "w" },
      { action: "delete", ask: "b", words: "w" },
    ]),
  )
  assert.deepEqual(
    ends.map(({ take }) => take?.endsSigning),
    [true, true],
  )
})

test("the typed text is the name with or without its last dot and in upper case, and nothing else", () => {
  for (const text of ["example.org", "example.org.", "EXAMPLE.org", " example.org "]) {
    assert.equal(isTyped(text, "example.org."), true, text)
  }
  for (const text of ["", " ", ".", "example", "example.or", "exam ple.org", "www.example.org", "example.org.."]) {
    assert.equal(isTyped(text, "example.org."), false, text)
  }
  assert.equal(isTyped("", "."), false)
  assert.deepEqual(bodyOf("example.org.", { action: "leave", ask: "a", endsSigning: true }, " Example.org "), {
    apex: "example.org.",
    action: "leave",
    ask: "a",
    confirm: "Example.org",
  })
})

test("only a DS record is a DS line", () => {
  assert.equal(isDsLine("example.org. IN DS 60485 13 2 D4B7"), true)
  assert.equal(isDsLine("This server did not see the DS records of the parent zone."), false)
})

const refusal = (status: number, type: string): Problem => ({ type, title: "Title", status })

test("a preview shows only for the name that was asked", () => {
  const good = shown([])
  assert.deepEqual(previewOf({ ok: true, data: good, etag: undefined }, "example.org"), { kind: "shown", shown: good })
  for (const data of [{ ...good, apex: "example.net." }, { apex: "example.org." }, null, "text"]) {
    assert.equal(previewOf({ ok: true, data: data as OverrideShown, etag: undefined }, "example.org").kind, "failed")
  }
  const kind = (status: number, type: string) =>
    previewOf({ ok: false, problem: refusal(status, `/problems/${type}`) }, "example.org").kind
  assert.equal(kind(404, "nothing-held"), "gone")
  assert.equal(kind(404, "not-found"), "failed")
  assert.equal(kind(409, "not-settled"), "open")
  assert.equal(kind(409, "signing-refused"), "failed")
  assert.equal(kind(403, "forbidden"), "forbidden")
  assert.equal(kind(503, "signing-busy"), "failed")
})

const BODY: OverrideAsked = { apex: "example.org.", action: "serve", ask: "a", confirm: "example.org" }
const DONE: OverrideDone = { apex: "example.org.", action: "serve", command: "c", answer: "the hold ended" }
const step = (outcome: SentOutcome<OverrideDone>, unsure = false) => decideStep(outcome, BODY, unsure)
const failed = (status: number, type: string): SentOutcome<OverrideDone> => ({
  kind: "failed",
  problem: refusal(status, `/problems/${type}`),
})

test("only an answer that says what was done ends the decision", () => {
  assert.deepEqual(step({ kind: "saved", answer: DONE }), { kind: "done", action: "serve", answer: "the hold ended" })
  for (const answer of [{}, null, { ...DONE, action: "leave" }, { ...DONE, answer: undefined }]) {
    assert.equal(step({ kind: "saved", answer: answer as OverrideDone })?.kind, "unsure")
  }
  assert.equal(step({ kind: "aborted" }), null)
})

test("an answer that does not say what became of the decision leaves it open", () => {
  const network: Problem = { type: NETWORK_PROBLEM_TYPE, title: "", status: 0 }
  assert.equal(step({ kind: "unknown", problem: network })?.kind, "unsure")
  for (const [status, type] of [
    [409, "not-settled"],
    [500, "internal"],
    [503, "still-writing"],
    [503, "busy"],
  ] as const) {
    assert.equal(step(failed(status, type))?.kind, "unsure", type)
  }
  // After a try with no answer, a refusal of the request itself says nothing of that try.
  for (const [status, type] of [
    [400, "bad-request"],
    [403, "forbidden"],
    [429, "too-many-attempts"],
  ] as const) {
    assert.equal(step(failed(status, type), true)?.kind, "unsure", type)
    const late = { ...failed(status, type), afterNoAnswer: true } as SentOutcome<OverrideDone>
    assert.equal(step(late)?.kind, "unsure", type)
  }
})

test("each refusal asks for a new preview, with words that say no more than the server", () => {
  const line = (key: string) => ({ kind: "again", notice: { kind: "line", phrase: { key: WORDS + key, values: {} } } })
  assert.deepEqual(step(failed(409, "signing-changed")), line("changed"))
  assert.deepEqual(step(failed(409, "signing-changed"), true), line("notTaken"))
  assert.deepEqual(step(failed(409, "signing-unknown")), line("lost"))
  for (const unsure of [false, true]) {
    assert.equal(step(failed(404, "nothing-held"), unsure)?.kind, "gone")
  }
  // The server gives this type too where it cannot read what became of the decision.
  const refused = refusal(409, "/problems/signing-refused")
  const outcome = { kind: "failed", problem: refused } as const
  const earlier = { key: `${WORDS}earlier`, values: {} }
  const plain = { kind: "again", notice: { kind: "problem", problem: refused } }
  const late = { kind: "again", notice: { kind: "problem", problem: refused, first: earlier } }
  assert.deepEqual(step(outcome), plain)
  assert.deepEqual(step(outcome, true), late)
  assert.deepEqual(step({ ...outcome, afterNoAnswer: true }), late)
  const bad = refusal(400, "/problems/bad-request")
  assert.deepEqual(step({ kind: "failed", problem: bad }), { kind: "again", notice: { kind: "problem", problem: bad } })
  assert.equal(step(failed(403, "forbidden"))?.kind, "forbidden")
  assert.doesNotMatch(String(english(`${WORDS}notTaken`)), /did nothing|was not done/)
})
