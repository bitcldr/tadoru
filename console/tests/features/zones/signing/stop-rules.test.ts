// The rules of the form "Stop signing", features/zones/signing/stop.ts. A stop while a resolver can still have
// the DS record makes the zone fail there, so each word of the server has its text here, and only the words of a
// whole wait open the last step.
import assert from "node:assert/strict"
import { test } from "node:test"

import { isStoppable, STOP_BODY, stopPlan, stopStep } from "../../../../features/zones/signing/stop.ts"
import { NETWORK_PROBLEM_TYPE, type Problem } from "../../../../lib/api/problem.ts"
import type { Applied } from "../../../../lib/api/settings.ts"
import type { ParentSeenCode, StopWaitCode, ZoneSigning } from "../../../../lib/api/zone-signing.ts"
import type { SentOutcome } from "../../../../lib/drafts/save.ts"
import { formatHourOfDate } from "../../../../lib/format.ts"
import { english, laterWord, readFixture } from "../../../helpers.ts"

const DAY = 86_400
const AT = 1_798_452_000
const { components } = readFixture() as unknown as { components: { schemas: Record<string, { enum: string[] }> } }
const REASONS = (components.schemas.StopWaitCode?.enum ?? []) as StopWaitCode[]
const WORDS = "zones.signing.stopSigning."

const zone = (parts: Partial<ZoneSigning> = {}): ZoneSigning => ({
  zone: "example-org",
  name: "example.org.",
  state: "signed",
  keys: [],
  ds: [],
  warnings: [],
  parent_kind: "public",
  ...parts,
})
const waits = (reason: StopWaitCode, proved?: number, needed = 7): Partial<ZoneSigning> => ({
  stop_wait: proved === undefined ? { reason } : { reason, proved_seconds: proved * DAY, needed_seconds: needed * DAY },
})
const plan = (parts?: Partial<ZoneSigning>) => stopPlan(zone(parts), "en")
const linesOf = (id: string, parts?: Partial<ZoneSigning>) =>
  plan(parts).parts.find((part) => part.id === id)?.lines ?? []
const keysOf = (id: string, parts?: Partial<ZoneSigning>) =>
  linesOf(id, parts).map(({ key, tone }) => {
    assert.equal(typeof english(key), "string", key)
    return `${key.slice(WORDS.length)}${tone === null ? "" : ` ${tone}`}`
  })

test("only a signed zone can stop here", () => {
  for (const state of ["not_signed", "key_ready", "waits", "stopped", "signed", "held"] as const) {
    assert.equal(isStoppable(zone({ state })), state === "signed", state)
  }
  assert.equal(isStoppable(zone({ state: laterWord("moon") })), false)
  assert.deepEqual(STOP_BODY, { "signing.enabled": false })
})

test("only the words of a whole wait open the last step", () => {
  assert.equal(REASONS.length, 12)
  for (const reason of REASONS)
    assert.equal(plan(waits(reason, 7)).canAsk, ["over", "old_look", "not_last"].includes(reason), reason)
  assert.equal(plan(waits(laterWord("moon"), 7)).canAsk, false)
  assert.equal(plan(waits(laterWord("toString"), 7)).canAsk, false)
  assert.equal(plan().canAsk, false)
  // A whole wait in the numbers says nothing without the word.
  assert.equal(plan(waits("running", 7)).canAsk, false)
  // A server that can see no parent of the zone judges no wait, whatever its other field says.
  for (const parent_kind of ["routed", "local_use"] as const) {
    for (const reason of REASONS) assert.equal(plan({ parent_kind, ...waits(reason, 7) }).canAsk, false, parent_kind)
  }
})

test("each word says why the wait does not go on, and a word that nobody knows shows as it is", () => {
  const says: Partial<Record<StopWaitCode, string[]>> = {
    over: ["over"],
    not_seen: ["notSeen"],
    running: [],
    standing: ["standing ochre"],
    not_last: ["onceMore ochre"],
    old_look: ["onceMore ochre"],
    seen_again: ["seenAgain ochre"],
    clock: ["clock ochre"],
    facts_unknown: ["unknown ochre"],
    frozen: ["frozen ochre"],
  }
  for (const reason of REASONS) {
    if (reason === "parent_routed" || reason === "local_use") continue
    assert.deepEqual(keysOf("wait", waits(reason, 2)), ["wait", "waitAt", ...(says[reason] ?? ["none"])], reason)
  }
  assert.deepEqual(keysOf("wait"), ["wait", "least", "absent"])
  assert.deepEqual(keysOf("wait", waits(laterWord("moon"))), ["wait", "least", "other ochre"])
  assert.deepEqual(linesOf("wait", waits(laterWord("moon"))).at(-1)?.values, { word: "moon" })
  assert.deepEqual(keysOf("wait", waits(laterWord("toString"))), ["wait", "least", "other ochre"])
})

test("the text says that the wait is over only for the words that mean it", () => {
  for (const reason of REASONS) {
    const says = linesOf("wait", waits(reason, 2)).some(({ key }) => /wait is over/.test(String(english(key))))
    assert.equal(says, ["over", "not_last", "old_look", "clock"].includes(reason), reason)
  }
})

test("the days come from the answer, a part of a day does not count, and without numbers the wait is 7 days or more", () => {
  const numbers = (parts: Partial<ZoneSigning>) => linesOf("wait", parts)[1]?.values
  assert.deepEqual(numbers(waits("running", 2)), { done: "2", span: "7 days" })
  assert.deepEqual(numbers(waits("running", 2, 10)), { done: "2", span: "10 days" })
  assert.deepEqual(numbers(waits("running", 6.99)), { done: "6", span: "7 days" })
  assert.deepEqual(numbers(waits("over", 7)), { done: "7", span: "7 days" })
  assert.equal(english("zones.signing.stopSigning.least"), "The wait is 7 days or more.")
  // No other text of a public parent has a number of days.
  for (const reason of REASONS) {
    for (const { key } of plan(waits(reason)).parts.flatMap(({ lines }) => lines)) {
      if (!/\d+ days/.test(String(english(key)))) continue
      assert.equal([`${WORDS}least`, `${WORDS}waitYourself`].includes(key), true, key)
    }
  }
})

test("the first step says what the parent showed at the last look, with its time", () => {
  const at = formatHourOfDate(AT * 1000)
  const last = (seen: ParentSeenCode) => linesOf("record", { parent: { at: AT, seen } }).at(-1)
  assert.deepEqual(last("none"), { key: `${WORDS}parentNone`, values: { at }, tone: null })
  assert.deepEqual(last("this_key"), { key: `${WORDS}parentHad`, values: { at }, tone: null })
  assert.deepEqual(last("other"), { key: `${WORDS}parentHad`, values: { at }, tone: null })
  assert.deepEqual(last("unknown"), { key: `${WORDS}parentUnknown`, values: {}, tone: null })
  assert.deepEqual(last(laterWord("moon")), { key: `${WORDS}parentUnknown`, values: {}, tone: null })
  assert.deepEqual(keysOf("record"), ["remove", "tellOthers", "parentUnknown"])
})

test("each kind of a parent has its own steps, in the order in which a person does them", () => {
  const steps = (parts: Partial<ZoneSigning>) =>
    plan(parts).parts.map(({ id }) => `${id} ${keysOf(id, parts).join(" ")}`)
  const routed = ["record remove tellOthers", "wait waitYourself", "decide decideRouted"]
  const local = ["record removeLocal", "decide decideLocal"]
  assert.deepEqual(steps({ parent_kind: "routed" }), routed)
  assert.deepEqual(steps(waits("parent_routed")), routed)
  assert.deepEqual(steps({ parent_kind: "local_use" }), local)
  assert.deepEqual(steps({ parent_kind: undefined, ...waits("local_use") }), local)
  // The one that asks for more wins.
  assert.deepEqual(steps({ parent_kind: "routed", ...waits("local_use") }), routed)
  assert.deepEqual(steps({ parent_kind: "local_use", ...waits("parent_routed") }), routed)
  assert.deepEqual(steps({ parent_kind: "local_use", ...waits("frozen") }), [
    "record removeLocal",
    "decide frozen ochre decideLocal",
  ])
  // The way of an administrator with no wait, and what stands over it.
  const now = (parts: Partial<ZoneSigning>) => [
    plan(parts).now,
    plan(parts).intro.map(({ key }) => key.slice(WORDS.length)),
  ]
  assert.deepEqual(now({ parent_kind: "routed" }), ["button", ["remove", "waitYourself"]])
  assert.deepEqual(now({ parent_kind: "local_use" }), ["button", ["removeLocal"]])
  assert.deepEqual(now({ parent_kind: "public" }), ["link", ["nowPublic"]])
  for (const parent_kind of [undefined, laterWord<NonNullable<ZoneSigning["parent_kind"]>>("moon")]) {
    const parts = plan({ parent_kind, ...waits("over", 7) })
    assert.deepEqual([parts.parts.map(({ id }) => id), parts.canAsk], [["record", "wait"], true])
  }
  // A wait by hand has no read that moves it on.
  assert.equal(
    plan({ parent_kind: "routed" }).parts.some(({ reads }) => reads),
    false,
  )
  assert.equal(plan().parts.find(({ id }) => id === "wait")?.reads, true)
})

const refusal = (status: number, type: string): Problem => ({ type, title: "Title", status })
const step = (outcome: SentOutcome<Applied>) => stopStep(outcome, "example.org")

test("only a success of the server closes the form with its message", () => {
  const answer: Applied = { revision: 8, command: "c", warnings: [] }
  assert.deepEqual(step({ kind: "saved", answer }), {
    kind: "close",
    notice: { kind: "saved", phrase: { key: `${WORDS}stopped`, values: { name: "example.org" } }, revision: 8 },
    leave: false,
  })
  const early = refusal(422, "/problems/invalid-configuration")
  assert.deepEqual(step({ kind: "refused", problem: early, replay: false }), {
    kind: "stays",
    notice: { kind: "problem", problem: early },
  })
  assert.deepEqual(step({ kind: "conflict", problem: refusal(409, "/problems/stale-revision") }), {
    kind: "stays",
    notice: { kind: "moved" },
  })
  for (const problem of [refusal(409, "/problems/zone-frozen"), refusal(403, "/problems/forbidden")]) {
    assert.deepEqual(step({ kind: "failed", problem }), { kind: "stays", notice: { kind: "problem", problem } })
  }
  assert.deepEqual(step({ kind: "aborted" }), { kind: "aborted" })
  assert.deepEqual(step({ kind: "failed", problem: refusal(404, "/problems/not-found") }), {
    kind: "close",
    notice: { kind: "info", phrase: { key: "zones.gone", values: { name: "example.org" } } },
    leave: true,
  })
})

test("an answer that does not say what became of the change says so", () => {
  const network = refusal(0, NETWORK_PROBLEM_TYPE)
  assert.deepEqual(step({ kind: "unknown", problem: network }), {
    kind: "stays",
    notice: { kind: "unknown", problem: network },
  })
  for (const problem of [refusal(409, "/problems/not-settled"), refusal(500, "/problems/storage")]) {
    assert.deepEqual(step({ kind: "failed", problem }), { kind: "stays", notice: { kind: "unknown", problem } })
  }
})
