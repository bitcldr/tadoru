// The rules of the form "Sign zone", features/zones/signing/sign.ts.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  algorithmChoices,
  answerOf,
  canMakeKey,
  daysOf,
  denialChoices,
  endPhrase,
  isSigned,
  nextSend,
  type Sent,
  signBody,
  signOffer,
  type SignStep,
  startForm,
  stepOf,
} from "../../../../features/zones/signing/sign.ts"
import { BAD_BODY_PROBLEM_TYPE, NETWORK_PROBLEM_TYPE, type Problem } from "../../../../lib/api/problem.ts"
import type { SigningTurnedOn, ZoneSigning } from "../../../../lib/api/zone-signing.ts"
import type { SentOutcome } from "../../../../lib/drafts/save.ts"

const NONE: ZoneSigning = { zone: "home", name: "home.example.", state: "not_signed", keys: [], ds: [], warnings: [] }
const KEY = { tag: 60485, algorithm: "ed25519", role: "csk", state: "active", dnskey: "257 3 15 AA" } as const
const ALL = { changes: true, decides: true, frozen: false, enabled: true }
const FORM = { algorithm: "ecdsap256sha256", denial: "nsec", days: "30", newKey: false }
const BODY = signBody(FORM, 30, null)
const SENT: Sent = { body: BODY, key: "k1", unsure: false }
const UNSURE: Sent = { ...SENT, unsure: true }
const MARK = "0123456789abcdef0123456789abcdef"
const ENDS = { ends: [{ action: "leave", at: 1_766_900_000, command: "c1" }], more: 0 }

const refusal = (status: number, type: string, rest: Partial<Problem> = {}): Problem => ({
  type: type.includes("/") ? type : `/problems/${type}`,
  title: "Title",
  status,
  ...rest,
})
const failed = (problem: Problem, afterNoAnswer = false): SentOutcome<SigningTurnedOn> => ({
  kind: "failed",
  problem,
  ...(afterNoAnswer ? { afterNoAnswer: true as const } : {}),
})
const saved = (answer: unknown): SentOutcome<SigningTurnedOn> => ({ kind: "saved", answer: answer as SigningTurnedOn })
function stays(step: SignStep | null) {
  assert.equal(step?.kind, "stays")
  return step as Extract<SignStep, { kind: "stays" }>
}

test("only an account that can change the zone gets the button, for a zone that can start to sign", () => {
  for (const state of ["not_signed", "key_ready", "waits"] as const) {
    assert.equal(signOffer({ ...NONE, state }, ALL), "sign", state)
    assert.equal(signOffer({ ...NONE, state }, { ...ALL, changes: false }), null, state)
    assert.equal(signOffer({ ...NONE, state }, { ...ALL, frozen: true }), "thaw", state)
    assert.equal(signOffer({ ...NONE, state }, { ...ALL, enabled: false }), "turnOn", state)
    assert.equal(signOffer({ ...NONE, state }, { ...ALL, changes: false, frozen: true, enabled: false }), null, state)
  }
  for (const state of ["signed", "held", "stopped", "moon"]) {
    assert.equal(signOffer({ ...NONE, state } as ZoneSigning, ALL), null, state)
  }
})

test("a key file with a fault and a zone that the server stopped give no button, because each start gets a refusal", () => {
  const offer = (parts: object, enabled = true) => signOffer({ ...NONE, ...parts } as ZoneSigning, { ...ALL, enabled })
  for (const key_fault of ["unreadable", "refused", "later_form", "other_zone", "moon"]) {
    for (const state of ["not_signed", "key_ready", "waits"]) {
      assert.equal(offer({ state, key_fault }), null, `${state} ${key_fault}`)
      assert.equal(offer({ state, key_fault }, false), null, `${state} ${key_fault}`)
    }
  }
  const stops = ["signing_held", "signed_before", "signing_lost", "signing_owed", "signing_files", "other", "moon"]
  for (const stop of stops) assert.equal(offer({ state: "waits", stop }), null, stop)
  assert.equal(offer({ state: "waits", stop: "waits_for_signature" }), "sign")
  assert.equal(offer({ state: "waits", stop: "not_served" }), "sign")
  assert.equal(offer({ state: "waits", stop: "not_served" }, false), "turnOn")
})

test("the form starts with the values of zone.toml, the defaults, or the algorithm of the key in place", () => {
  assert.deepEqual(startForm(NONE), FORM)
  const set = { ...NONE, algorithm: "ed25519", denial: "nsec3", signature_days: 40 }
  assert.deepEqual(startForm(set), { algorithm: "ed25519", denial: "nsec3", days: "40", newKey: false })
  assert.equal(startForm({ ...NONE, algorithm: "ecdsap256sha256", keys: [KEY] }).algorithm, "ed25519")
  const broken = { ...NONE, algorithm: "ecdsap256sha256", keys: [KEY], key_fault: "damaged" as const }
  assert.equal(startForm(broken).algorithm, "ecdsap256sha256")
})

test("RSA and a value that nobody knows are choices only where the form started with them", () => {
  const values = (choices: readonly { value: string }[]) => choices.map(({ value }) => value)
  assert.deepEqual(values(algorithmChoices("ed25519")), ["ecdsap256sha256", "ed25519"])
  assert.deepEqual(values(algorithmChoices("rsasha256")), ["ecdsap256sha256", "ed25519", "rsasha256"])
  assert.deepEqual(values(denialChoices("nsec")), ["nsec", "nsec3"])
  assert.deepEqual(algorithmChoices("mldsa44").at(-1), {
    value: "mldsa44",
    label: { key: "zones.signing.sign.otherValue", values: { word: "mldsa44" } },
  })
})

test("the days are a whole number from 14 to 90", () => {
  assert.deepEqual(["13", "14", " 30 ", "90", "91", "30.5", "", "-20", "3e1", "0014", "abc"].map(daysOf), [
    null,
    14,
    30,
    90,
    null,
    null,
    null,
    null,
    null,
    null,
    null,
  ])
})

test("the body has each value that the form shows, and the mark only where it is given", () => {
  assert.deepEqual(BODY, { enabled: true, algorithm: "ecdsap256sha256", denial: "nsec", signature_days: 30 })
  assert.deepEqual(signBody({ algorithm: "rsasha256", denial: "nsec3", days: "40", newKey: false }, 40, MARK), {
    enabled: true,
    algorithm: "rsasha256",
    denial: "nsec3",
    signature_days: 40,
    old_ds_is_gone: MARK,
  })
  assert.deepEqual(signBody({ algorithm: "mldsa44", denial: "nsec5", days: "30", newKey: false }, 30, null), {
    enabled: true,
    signature_days: 30,
  })
})

test("the same values keep the key, and each changed value, also the mark, gets a new one", () => {
  const next = (body: Sent["body"], last: Sent | null = SENT) => nextSend(last, body, () => "k2").key
  assert.equal(next(BODY), "k1")
  assert.equal(next(BODY, null), "k2")
  assert.equal(next(signBody(FORM, 31, null)), "k2")
  assert.equal(next(signBody({ ...FORM, algorithm: "ed25519" }, 30, null)), "k2")
  assert.equal(next(signBody({ ...FORM, denial: "nsec3" }, 30, null)), "k2")
  assert.equal(next(signBody(FORM, 30, MARK)), "k2")
  // Nobody knows what became of the last send, so the same request goes again.
  assert.deepEqual(
    nextSend(UNSURE, signBody(FORM, 31, null), () => "k2"),
    UNSURE,
  )
})

test("a zone is signed only with no problem and a key that is in place", () => {
  for (const outcome of ["made", "in_place_before", "not_in_place", "not_known", "moon"]) {
    const key = { outcome } as SigningTurnedOn["key"]
    assert.equal(isSigned({ key }), outcome === "made" || outcome === "in_place_before", outcome)
    assert.equal(isSigned({ key, problem: "not all of the change came" }), false, outcome)
    assert.equal(isSigned({ key, problem: "" }), false, outcome)
  }
})

test("an answer that is no success keeps the form with the words of the server, and the next try has a new key", () => {
  for (const outcome of ["made", "in_place_before", "not_in_place", "not_known", "moon"]) {
    const step = stays(stepOf(saved({ key: { outcome }, problem: "the disk is full" }), SENT))
    assert.deepEqual(step.notice, { kind: "partly", text: "the disk is full", outcome, retired: null })
    assert.equal(step.isOver, true)
    assert.equal(step.last, null)
    assert.equal(step.reads, true)
  }
  assert.deepEqual(stays(stepOf(saved({ key: { outcome: "moon" } }), SENT)).notice, {
    kind: "partly",
    text: null,
    outcome: "moon",
    retired: null,
  })
  const moved = stays(stepOf(saved({ key: { outcome: "made", retired: "keys.retired-1.toml" }, problem: "x" }), SENT))
  assert.equal(moved.notice?.kind === "partly" && moved.notice.retired, "keys.retired-1.toml")
})

test("a success says whether the server changed something", () => {
  const isNew = (answer: unknown) => {
    const step = stepOf(saved(answer), SENT)
    return step?.kind === "signed" ? step.isNew : null
  }
  assert.equal(isNew({ key: { outcome: "made" }, revision: 7 }), true)
  assert.equal(isNew({ key: { outcome: "in_place_before" }, revision: 7 }), true)
  assert.equal(isNew({ key: { outcome: "in_place_before" } }), false)
})

test("a 200 that does not say what became of the key is an unknown outcome", () => {
  for (const answer of [{}, null, { key: {} }, { key: { outcome: 3 } }]) {
    const step = stays(stepOf(saved(answer), SENT))
    assert.equal(step.notice?.kind, "unknown")
    assert.deepEqual(step.last, UNSURE)
  }
})

test("no answer, not-settled, still-writing and each failure of the server repeat the same request", () => {
  const outcomes: SentOutcome<SigningTurnedOn>[] = [
    { kind: "unknown", problem: refusal(0, NETWORK_PROBLEM_TYPE) },
    { kind: "unknown", problem: refusal(503, "still-writing") },
    failed(refusal(0, BAD_BODY_PROBLEM_TYPE)),
    failed(refusal(409, "not-settled")),
    failed(refusal(500, "storage")),
    failed(refusal(503, "stopping")),
    failed(refusal(409, "signing-busy"), true),
    failed(refusal(429, "too-many-attempts"), true),
    failed(refusal(403, "forbidden"), true),
  ]
  for (const outcome of outcomes) {
    const step = stays(stepOf(outcome, SENT))
    assert.equal(step.notice?.kind, "unknown", JSON.stringify(outcome))
    assert.deepEqual(step.last, UNSURE)
    assert.equal(step.gate, "keep")
    assert.equal(step.reads, true)
  }
  // A later try that the server does not judge says nothing of the first one.
  assert.equal(stays(stepOf(failed(refusal(409, "signing-busy")), UNSURE)).notice?.kind, "unknown")
  assert.equal(stays(stepOf(failed(refusal(403, "forbidden")), UNSURE)).notice?.kind, "unknown")
})

test("already-refused and outcome-unknown read the tab again, and the next try has a new key", () => {
  for (const sent of [SENT, UNSURE]) {
    const refused = { kind: "refused" as const, problem: refusal(409, "already-refused"), replay: true }
    for (const outcome of [refused, failed(refusal(409, "outcome-unknown")), failed(refused.problem, true)]) {
      const step = stays(stepOf(outcome, sent))
      assert.equal(step.notice?.kind, "problem")
      assert.equal(step.isOver, true)
      assert.equal(step.last, null)
      assert.equal(step.gate, null)
      assert.equal(step.reads, true)
    }
  }
})

test("a refusal of the server keeps the key for the same values, also after a try with no answer", () => {
  for (const [sent, after] of [
    [SENT, false],
    [SENT, true],
    [UNSURE, false],
  ] as const) {
    const step = stays(stepOf(failed(refusal(409, "signing-refused", { detail: "an ANAME" }), after), sent))
    assert.equal(step.notice?.kind, "problem")
    assert.deepEqual(step.last, SENT)
    assert.equal(step.gate, null)
  }
  const busy = stays(stepOf(failed(refusal(409, "signing-busy")), SENT))
  assert.deepEqual([busy.notice, busy.last, busy.gate, busy.reads], [{ kind: "busy" }, SENT, "keep", false])
  assert.deepEqual(stays(stepOf(failed(refusal(429, "too-many-attempts")), SENT)).last, SENT)
  assert.equal(stays(stepOf(failed(refusal(403, "forbidden")), SENT)).last, null)
})

test("a refusal of the days goes to their field, and any other one to the top", () => {
  const of = (setting?: string) =>
    stays(stepOf({ kind: "refused", problem: refusal(422, "invalid-configuration", { setting }), replay: false }, SENT))
  assert.equal(of("signature_days").notice?.kind, "days")
  assert.equal(of("signing.signature_days").notice?.kind, "days")
  assert.equal(of("my_signature_days").notice?.kind, "problem")
  assert.equal(of("signing").notice?.kind, "problem")
  assert.equal(of().notice?.kind, "problem")
  assert.equal(of("signing.signature_days").last, null)
})

test("the earlier ends ask an administrator for the answer, and give no other account a mark", () => {
  const asks = stays(stepOf(failed(refusal(409, "signing-refused", { old_ds_ends: { ...ENDS, mark: MARK } })), UNSURE))
  assert.deepEqual(asks.gate, { ...ENDS, mark: MARK })
  assert.equal(asks.notice, null)
  assert.deepEqual(asks.last, SENT)
  const other = stays(stepOf(failed(refusal(403, "forbidden", { old_ds_ends: ENDS })), SENT))
  assert.deepEqual(other.gate, { ...ENDS, mark: null })
  // A mark counts only in the answer that asks for it.
  const odd = stays(stepOf(failed(refusal(403, "forbidden", { old_ds_ends: { ...ENDS, mark: MARK } })), SENT))
  assert.deepEqual(odd.gate, { ...ENDS, mark: null })
})

test("the mark goes only with the box, and only where the list has one", () => {
  assert.equal(answerOf({ ...ENDS, mark: MARK }, true), MARK)
  assert.equal(answerOf({ ...ENDS, mark: MARK }, false), null)
  assert.equal(answerOf({ ...ENDS, mark: null }, true), null)
  assert.equal(answerOf(null, true), null)
})

test("a page that closed gets no step", () => {
  assert.equal(stepOf({ kind: "aborted" }, SENT), null)
})

test("each earlier end says when and how, and a way that nobody knows shows as its word", () => {
  const key = (action: string) => endPhrase({ action, at: 1_766_900_000, command: "c" }).key
  assert.equal(key("leave"), "zones.signing.oldDs.end.leave")
  assert.equal(key("delete"), "zones.signing.oldDs.end.delete")
  assert.equal(key("toString"), "zones.signing.oldDs.endOther")
})

test("only an administrator can make a new key, and never for a signed zone or a held name", () => {
  const can = (parts: object, decides = true) => canMakeKey({ ...NONE, ...parts } as ZoneSigning, decides)
  const keyed = { state: "key_ready", keys: [KEY] }
  assert.deepEqual([can(keyed), can(keyed, false)], [true, false])
  const stop = "waits_for_signature"
  for (const state of ["not_signed", "key_ready", "waits", "stopped", "signed", "held", "moon"]) {
    const isLate = !["not_signed", "key_ready", "waits"].includes(state)
    assert.equal(can({ state, stop, key_fault: "damaged" }), !isLate, state)
    assert.equal(can({ state, key_fault: "damaged" }, false), false, state)
    if (state !== "key_ready") assert.equal(can({ state }), false, state)
    for (const key_fault of ["unreadable", "refused", "later_form", "other_zone", "moon"]) {
      assert.equal(can({ state, key_fault }), false, `${state} ${key_fault}`)
    }
  }
  // The server can have served such a zone signed, and then it takes no other key.
  for (const other of ["not_served", "signed_before", "moon", undefined]) {
    assert.equal(can({ state: "waits", stop: other, key_fault: "damaged" }), false, other)
  }
})

test("with a damaged key file, only an administrator gets the button", () => {
  for (const state of ["not_signed", "waits"] as const) {
    const damaged = { ...NONE, state, stop: "waits_for_signature" as const, key_fault: "damaged" as const }
    assert.equal(signOffer(damaged, ALL), "sign", state)
    assert.equal(signOffer(damaged, { ...ALL, decides: false }), null, state)
    assert.equal(signOffer(damaged, { ...ALL, frozen: true }), "thaw", state)
  }
  assert.equal(signOffer({ ...NONE, state: "signed", key_fault: "damaged" }, ALL), null)
  assert.equal(signOffer({ ...NONE, state: "held", key_fault: "damaged" }, ALL), null)
  assert.equal(signOffer({ ...NONE, state: "stopped", stop: "signed_before", key_fault: "damaged" }, ALL), null)
  // The file must come back there, but first the zone is turned on.
  const unserved = { ...NONE, state: "waits", stop: "not_served", key_fault: "damaged" } as const
  assert.equal(signOffer(unserved, ALL), null)
  assert.equal(signOffer(unserved, { ...ALL, enabled: false }), "turnOn")
})

test("the body asks for a new key only where the switch is on, and that is a changed value", () => {
  const body = signBody({ ...FORM, newKey: true }, 30, null)
  assert.equal(body.new_key, true)
  assert.equal(Object.hasOwn(BODY, "new_key"), false)
  assert.equal(nextSend(SENT, body, () => "k2").key, "k2")
})

test("a refusal of the new key goes to its switch", () => {
  const forbidden = failed(refusal(403, "forbidden"))
  assert.equal(stays(stepOf(forbidden, { ...SENT, body: { ...BODY, new_key: true } })).notice?.kind, "newKey")
  assert.equal(stays(stepOf(forbidden, SENT)).notice?.kind, "problem")
})

test("a success names the new key and the old key file", () => {
  const key = { outcome: "made", tag: 7, algorithm: "ed25519", retired: "keys.toml.damaged-1" }
  const step = stepOf(saved({ key, revision: 8 }), SENT)
  assert.deepEqual(step, { kind: "signed", isNew: true, tag: 7, retired: "keys.toml.damaged-1" })
})
