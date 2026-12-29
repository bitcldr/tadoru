// The rules of the choice in a key change (features/zones/signing/key-choice.ts): which choice the page offers, what
// the form says, the mark that goes with a send, and what each answer of the server means.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  againWords,
  CHOICE_WORDS,
  type ChoiceContext,
  choiceOffer,
  type ChoiceSent,
  choiceState,
  choiceWords,
  isChoiceClear,
  type KeyChoice,
  type KeyGoal,
  nextChoice,
} from "../../../../features/zones/signing/key-choice.ts"
import { saidStep } from "../../../../features/zones/signing/key-request.ts"
import { NETWORK_PROBLEM_TYPE, type Problem } from "../../../../lib/api/problem.ts"
import type { RolloverSaidRow, ZoneSigning } from "../../../../lib/api/zone-signing.ts"
import type { SentOutcome } from "../../../../lib/drafts/save.ts"
import type { Phrase } from "../../../../lib/phrase.ts"
import { ZONE_KEY_CHOICE_WORDS } from "../../../fixtures/words/zone-key-choice.ts"
import { english } from "../../../helpers.ts"

type Rollover = NonNullable<ZoneSigning["rollover"]>
const SEEN = "a".repeat(32)
const OTHER = "b".repeat(32)
const key = (tag: number, role: string, state: string) =>
  ({ tag, role, state, algorithm: "ecdsap256sha256", dnskey: "257 3 13 AA" }) as ZoneSigning["keys"][number]
const zone = (rollover: Partial<Rollover> = {}, parts: Partial<ZoneSigning> = {}): ZoneSigning => {
  const role = rollover.role ?? "csk"
  return {
    zone: "home",
    name: "home.example.",
    state: "signed",
    keys: [key(4711, role, "active"), key(60485, role, "incoming")],
    ds: [],
    warnings: [],
    parent_kind: "public",
    rollover: {
      seen: SEEN,
      role: "csk",
      stage: "doubled",
      goal: "finish",
      next: "waits",
      can: ["finish", "cancel"],
      look: "now",
      failing: false,
      ...rollover,
    },
    ...parts,
  }
}
// The change ended, so the key file has one key and its mark again.
const OVER = zone({}, { rollover: undefined, keys: [key(60485, "csk", "active")], key_file: "c".repeat(32) })
// The server reads the keys, the mark and the change from one file, so a file that does not read takes them all.
const UNREADABLE = zone({}, { rollover: undefined, keys: [], key_fault: "damaged" })
// The key file is away, for example with its disk. The server gives no fault then, and no mark.
const AWAY = zone({}, { rollover: undefined, keys: [], warnings: [{ code: "other_key_file" }] })
// The signing of the zone ended for good, and its keys went with it.
const LEFT = zone({}, { rollover: undefined, keys: [], state: "not_signed", warnings: [{ code: "retired_keys" }] })
const ADMIN: ChoiceContext = { changes: true, decides: true }
const OPERATOR: ChoiceContext = { changes: true, decides: false }
const text = ({ key: name, values }: Phrase) =>
  Object.entries(values).reduce(
    (all, [part, value]) => all.replace(`{{${part}}}`, String(value)),
    String(english(name)),
  )
const offered = (signing: ZoneSigning, context = ADMIN) => {
  const { goals, again, why } = choiceOffer(signing, context)
  return [...goals, ...(again ? ["again"] : []), ...(why === null ? [] : [text(why)])]
}

test("the other goal has a button, and the goal of now can start its waits again", () => {
  assert.deepEqual(offered(zone()), ["cancel", "again"])
  assert.deepEqual(offered(zone({ goal: "cancel" })), ["finish", "again"])
  assert.deepEqual(offered(zone({ goal: undefined, next: "goal" })), ["finish", "cancel"])
})

test("only a choice that the server takes is there", () => {
  assert.deepEqual(offered(zone({ can: ["confirm_server", "confirm_parent"] })), [])
  assert.deepEqual(offered(zone({ can: ["cancel"] })), ["cancel"])
  assert.deepEqual(offered(zone({ can: ["finish"] })), ["again"])
})

test("nothing is there with no change, no right, no mark, a zone that is not signed or a word that nobody knows", () => {
  assert.deepEqual(offered(OVER), [])
  assert.deepEqual(offered(UNREADABLE), [])
  assert.deepEqual(offered(zone(), { changes: false, decides: false }), [])
  assert.deepEqual(offered(zone({ seen: undefined, goal: undefined, can: [] })), [])
  for (const state of ["held", "stopped", "waits", "key_ready"] as const) {
    assert.deepEqual(offered(zone({ can: [] }, { state })), [], state)
  }
  // The block says already that the change stands still.
  assert.deepEqual(offered(zone({ role: "zsk", stage: "replaced", can: [] }, { state: "held" })), [])
  for (const word of [{ role: "wsk" }, { stage: "moon" }, { goal: "moon" }]) {
    assert.deepEqual(offered(zone(word as unknown as Partial<Rollover>)), [], JSON.stringify(word))
  }
})

test("only an administrator chooses about a key that the parent zone names", () => {
  for (const role of ["csk", "ksk"] as const) {
    assert.deepEqual(offered(zone({ role }), OPERATOR), ["Only an administrator changes this key."])
  }
  assert.deepEqual(offered(zone({ role: "zsk", stage: "published" }), OPERATOR), ["cancel", "again"])
})

test("before the version of the step and after the change of the signatures, a line says why nobody can choose", () => {
  const early = "You can choose which key stays after the version of this step is in place."
  assert.deepEqual(offered(zone({ next: "version" })), [early])
  assert.deepEqual(offered(zone({ next: "version", can: [] })), [early])
  const late = "The new key signs already, so the old one cannot come back. Start a new change after this one."
  assert.deepEqual(offered(zone({ role: "zsk", stage: "replaced", can: [] })), [late])
})

const said = (signing: ZoneSigning, goal: KeyGoal) => {
  const { lines, after } = choiceWords(signing, goal)
  return { lines: lines.map(text), after: after.map(text) }
}
const RESTART = "Each wait of this step starts again from zero, and what was stated about this step goes."
const UNTIL_LAST = "You can choose again until the server does the last step."

test("the form names both keys, and says what must not come too early", () => {
  assert.deepEqual(said(zone({ goal: "cancel" }), "finish"), {
    lines: ["The key 60485 stays, and the key 4711 goes.", RESTART, UNTIL_LAST],
    after: ["Do not change the DS records at the parent zone before this page says so."],
  })
  assert.deepEqual(said(zone(), "cancel"), {
    lines: ["The key 4711 stays, and the key 60485 goes.", RESTART, UNTIL_LAST],
    after: ["If the parent zone has the new DS record already, do not delete it now. This page says when."],
  })
})

test("a name of local use has the words about its resolvers", () => {
  const local = { parent_kind: "local_use" } as const
  assert.deepEqual(said(zone({}, local), "finish").after, [
    "Do not change the trust anchors of your resolvers before this page says so.",
  ])
  assert.deepEqual(said(zone({}, local), "cancel").after, [
    "If a resolver has the new trust anchor already, do not delete it now. This page says when.",
  ])
})

test("the key that signs the records needs nothing at the parent zone", () => {
  for (const goal of ["finish", "cancel"] as const) {
    const { lines, after } = said(zone({ role: "zsk", stage: "published" }), goal)
    assert.deepEqual(lines.slice(1), [
      RESTART,
      "The server does each step itself. Nobody changes the parent zone.",
      "You can choose again until the new key signs alone.",
    ])
    assert.deepEqual(after, [])
  }
})

test("two keys with one tag have words with no tag", () => {
  const same = { keys: [key(7, "csk", "active"), key(7, "csk", "incoming")] }
  assert.equal(said(zone({}, same), "finish").lines[0], "The new key stays, and the old key goes.")
  assert.equal(said(zone({}, same), "cancel").lines[0], "The old key stays, and the new key goes.")
})

const HELD = zone({ can: [] }, { state: "held" })
const stateOf = (choice: KeyChoice, now: ZoneSigning, { read = zone(), unsure = false, context = ADMIN } = {}) =>
  choiceState(choice, { read, now, unsure }, context)

test("the form is open for the step that the person read alone", () => {
  assert.equal(stateOf("cancel", zone()), "open")
  assert.equal(stateOf("again", zone()), "open")
  assert.equal(stateOf("cancel", zone({ seen: OTHER })), "moved")
  assert.equal(stateOf("again", zone({ seen: OTHER })), "moved")
  assert.equal(stateOf("cancel", zone({ goal: "cancel", seen: OTHER })), "made")
  assert.equal(stateOf("cancel", OVER), "ended")
  assert.equal(stateOf("cancel", HELD), "closed")
  assert.equal(stateOf("cancel", zone(), { context: OPERATOR }), "closed")
})

test("an unsure request stays open at each step, but not where the zone says what became of it", () => {
  assert.equal(stateOf("cancel", zone({ seen: OTHER }), { unsure: true }), "open")
  assert.equal(stateOf("cancel", HELD, { unsure: true }), "open")
  assert.equal(stateOf("again", zone({ seen: OTHER }), { unsure: true }), "open")
  assert.equal(stateOf("cancel", zone({ goal: "cancel", seen: OTHER }), { unsure: true }), "made")
  assert.equal(stateOf("cancel", OVER, { unsure: true }), "ended")
})

test("a key file that does not read does not say that the change ended", () => {
  assert.equal(stateOf("cancel", UNREADABLE), "closed")
  assert.equal(stateOf("cancel", UNREADABLE, { unsure: true }), "open")
})

test("a key file that is away does not say that the change ended, and a zone that is not signed any more does", () => {
  assert.equal(stateOf("cancel", AWAY), "closed")
  assert.equal(stateOf("cancel", AWAY, { unsure: true }), "open")
  for (const unsure of [false, true]) assert.equal(stateOf("cancel", LEFT, { unsure }), "ended")
  // A fault stands before the state, because the file can still hold the change.
  assert.equal(stateOf("cancel", { ...LEFT, key_fault: "refused" }, { unsure: true }), "open")
})

test("a send has the mark of the read, and a new step gets a new key", () => {
  let made = 0
  const make = () => `k${++made}`
  const first = nextChoice(null, zone(), "cancel", make)
  assert.deepEqual(first, { body: { goal: "cancel", asked: { seen: SEEN } }, key: "k1", unsure: false })
  assert.equal(nextChoice(first, zone(), "cancel", make), first)
  assert.equal(nextChoice(first, zone({ seen: OTHER }), "cancel", make)?.key, "k2")
  assert.equal(nextChoice(null, UNREADABLE, "cancel", make), null)
  const unsure = { ...first, unsure: true } as ChoiceSent
  assert.equal(nextChoice(unsure, zone({ seen: OTHER }), "cancel", make), unsure)
})

test("a start of the waits keeps the goal of now", () => {
  for (const goal of ["finish", "cancel"] as const) {
    assert.deepEqual(nextChoice(null, zone({ goal }), "again")?.body, { goal, asked: { seen: SEEN, again: true } })
  }
  assert.equal(nextChoice(null, zone({ goal: undefined }), "again"), null)
})

test("a held choice ends where the zone says what became of it", () => {
  const last = nextChoice(null, zone(), "cancel") as ChoiceSent
  const notice = { kind: "line", phrase: { key: "x", values: {} } } as const
  const held = (choice: KeyChoice) => ({ choice, last, notice, read: zone() })
  assert.equal(isChoiceClear(held("cancel"), zone({ seen: OTHER })), false)
  assert.equal(isChoiceClear(held("cancel"), zone({ goal: "cancel", seen: OTHER })), true)
  assert.equal(isChoiceClear(held("again"), zone({ seen: OTHER })), false)
  assert.equal(isChoiceClear(held("again"), OVER), true)
  assert.equal(isChoiceClear(held("cancel"), UNREADABLE), false)
  assert.equal(isChoiceClear(held("cancel"), AWAY), false)
  assert.equal(isChoiceClear(held("cancel"), LEFT), true)
})

const problemOf = (status: number, type: string): Problem => ({ type: `/problems/${type}`, title: "The title", status })
const failed = (status: number, type: string): SentOutcome<RolloverSaidRow> => ({
  kind: "failed",
  problem: problemOf(status, type),
})
const SENT: ChoiceSent = { body: { goal: "cancel", asked: { seen: SEEN } }, key: "k1", unsure: false }
const UNSURE = { ...SENT, unsure: true }
const answered = (answer: unknown) =>
  ({ kind: "saved", answer, replay: false }) as unknown as SentOutcome<RolloverSaidRow>
const shown = (outcome: SentOutcome<RolloverSaidRow>, sent = SENT) => {
  const step = saidStep(outcome, sent)
  if (step?.kind !== "stays") return step?.kind ?? null
  const { notice, last } = step
  const words = notice.kind === "problem" ? (notice.first === null ? "" : text(notice.first)) : text(notice.phrase)
  return [notice.kind, words, last?.key ?? null]
}
const UNKNOWN = ["unknown", "It is not known yet if this was done.", "k1"]
const UNREAD = ["unknown", "The server cannot say if it kept this change. It can stand.", "k1"]
const LOST = ["line", "The server cannot say how this ended. Read the log of the server.", null]
const EARLIER = "An earlier try can have worked."

const ANSWERS: [string, SentOutcome<RolloverSaidRow>, unknown, unknown][] = [
  ["no-rollover", failed(409, "no-rollover"), "ended", "ended"],
  ["not found", failed(404, "not-found"), "gone", "gone"],
  [
    "signing-changed",
    failed(409, "signing-changed"),
    ["line", "Something changed since you read this, so nothing was done.", null],
    ["line", EARLIER, null],
  ],
  ["signing-refused", failed(409, "signing-refused"), ["problem", "", null], ["problem", EARLIER, null]],
  ["not-settled", failed(409, "not-settled"), UNKNOWN, UNKNOWN],
  ["still-writing", failed(503, "still-writing"), UNKNOWN, UNKNOWN],
  ["outcome-unread", failed(500, "outcome-unread"), UNREAD, UNREAD],
  [
    "storage",
    failed(500, "storage"),
    ["line", "The server could not store this, so nothing changed. Try again.", null],
    UNKNOWN,
  ],
  ["signing-unknown", failed(409, "signing-unknown"), LOST, LOST],
  ["a right that is gone", failed(403, "forbidden"), ["line", "Your account cannot change this key.", null], UNKNOWN],
  [
    "no answer",
    { kind: "unknown", problem: { type: NETWORK_PROBLEM_TYPE, title: "No answer", status: 0 } },
    UNKNOWN,
    UNKNOWN,
  ],
]
for (const [name, outcome, first, later] of ANSWERS) {
  test(`the answer ${name} says what is known, and no more`, () => {
    assert.deepEqual(shown(outcome), first)
    assert.deepEqual(shown(outcome, UNSURE), later)
  })
}

test("a store that failed after a try with no answer does not say that nothing changed", () => {
  const outcome = { ...failed(500, "storage"), afterNoAnswer: true } as SentOutcome<RolloverSaidRow>
  assert.deepEqual(shown(outcome), UNKNOWN)
})

test("a good answer gives the words of the server, and one with no words is not known to be good", () => {
  assert.deepEqual(saidStep(answered({ said: "Kept." }), SENT), { kind: "done", said: "Kept.", late: false })
  for (const answer of [{}, { said: "" }, { said: 7 }, null]) assert.deepEqual(shown(answered(answer)), UNKNOWN)
  assert.equal(saidStep({ kind: "aborted" } as SentOutcome<RolloverSaidRow>, SENT), null)
})

test("the answer of a request that went out twice is about the request, and not about now", () => {
  const good = answered({ said: "Kept." })
  const late = { kind: "done", said: "Kept.", late: true }
  assert.deepEqual(saidStep(good, UNSURE), late)
  assert.deepEqual(saidStep({ ...good, afterNoAnswer: true } as SentOutcome<RolloverSaidRow>, SENT), late)
})

test("the question about the waits names the key that stays and the key that goes", () => {
  const start = "Each wait of this step starts again from zero, and what was stated about this step goes."
  assert.deepEqual(againWords(zone()).map(text), ["The key 60485 stays, and the key 4711 goes.", start])
  assert.deepEqual(againWords(zone({ goal: "cancel" })).map(text), [
    "The key 4711 stays, and the key 60485 goes.",
    start,
  ])
})

test("each text of the table is in common.json, and the question before a move away is one of them", () => {
  for (const [name, words] of ZONE_KEY_CHOICE_WORDS) assert.equal(english(name), words, name)
  assert.equal(
    ZONE_KEY_CHOICE_WORDS.some(([name]) => name === CHOICE_WORDS.text),
    true,
  )
})
