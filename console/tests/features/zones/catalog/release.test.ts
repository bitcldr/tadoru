// The rules of "Release change" of a secondary catalog, features/zones/catalog/release.ts: the words
// of the question, and what it does with each answer of the server.
import assert from "node:assert/strict"
import { test } from "node:test"

import { NETWORK_PROBLEM_TYPE, type Problem } from "../../../../lib/api/problem.ts"
import { releaseStep, releaseWords } from "../../../../features/zones/catalog/release.ts"

const NAME = "catalog.partner.example"
const PLAN = { reason: "removals", serial: 9, digest: "d", adds: 1, removes: 4, changes: 2, members: 5 }
const failure = (status: number, type: string, more: Partial<Problem> = {}) => {
  const problem = { type, title: "x", status, detail: "the words of the server", ...more }
  return { problem, step: releaseStep({ ok: false, problem }, NAME) }
}

test("the question gives the counts of the plan, and says what a removal does only where there is one", () => {
  const values = { adds: 1, removes: 4, changes: 2, members: 5 }
  assert.deepEqual(releaseWords(PLAN), { key: "zones.made.releaseDescription", values })
  assert.deepEqual(releaseWords({ ...PLAN, removes: 0 }), {
    key: "zones.made.releaseDescriptionKeeps",
    values: { ...values, removes: 0 },
  })
})

test("a release that applied closes the question with the counts of the sync and its revision", () => {
  const last_sync = { at: 1, outcome: "applied", revision: 12, added: 1, removed: 4, changed: 2 }
  const phrase = { key: "zones.made.released", values: { name: NAME, added: 1, removed: 4, changed: 2 } }
  assert.deepEqual(releaseStep({ ok: true, data: { last_sync }, etag: undefined }, NAME), {
    kind: "close",
    notice: { kind: "saved", phrase, revision: 12 },
    leave: false,
  })
  const none = releaseStep({ ok: true, data: { last_sync: { ...last_sync, revision: null } }, etag: undefined }, NAME)
  assert.deepEqual(none, { kind: "close", notice: { kind: "done", phrase }, leave: false })
})

test("a plan that moved keeps the question with its line and no words of the server", () => {
  const { step } = failure(409, "/problems/catalog-moved", { held: PLAN })
  assert.deepEqual(step, { kind: "stay", problem: null, line: "moved" })
})

test("an answer that a plan moved, with no plan to read, keeps the question with the words of the server", () => {
  const { problem, step } = failure(409, "/problems/catalog-moved")
  assert.deepEqual(step, { kind: "stay", problem, line: null })
})

test("an outcome that is not known keeps the question with its line", () => {
  for (const [status, type] of [
    [0, NETWORK_PROBLEM_TYPE],
    [503, "/problems/catalog-release-unknown"],
  ] as const) {
    const { problem, step } = failure(status, type)
    assert.deepEqual(step, { kind: "stay", problem, line: "unknown" }, type)
  }
})

test("a plan that waits no more and a catalog that is gone close the question", () => {
  const close = (key: string) => ({
    kind: "close",
    notice: { kind: "info", phrase: { key, values: { name: NAME } } },
    leave: false,
  })
  assert.deepEqual(failure(409, "/problems/catalog-not-held").step, close("zones.made.releaseNotHeld"))
  const moved = failure(409, "/problems/catalog-moved", { held: null })
  assert.deepEqual(moved.step, close("zones.made.releaseNotHeld"))
  assert.deepEqual(failure(404, "/problems/zone-not-found").step, close("zones.gone"))
})

test("every other refusal keeps the question with the words of the server", () => {
  for (const [status, name] of [
    [409, "catalog-paced"],
    [409, "zone-pending"],
    [503, "refresh-busy"],
    [503, "refresh-not-running"],
    [503, "catalog-release-failed"],
    [403, "forbidden"],
  ] as const) {
    const { problem, step } = failure(status, `/problems/${name}`)
    assert.deepEqual(step, { kind: "stay", problem, line: null }, name)
  }
})
