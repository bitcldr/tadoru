// The rules of "Change the key" (features/zones/signing/change-key.ts): who gets the button, what stands in its
// place, the mark that goes with a send, and what each answer of the server means.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  nextStart,
  type StartContext,
  startOffers,
  type StartSent,
  startStep,
  startWords,
} from "../../../../features/zones/signing/change-key.ts"
import { NETWORK_PROBLEM_TYPE, type Problem } from "../../../../lib/api/problem.ts"
import type { RolloverStartedRow, ZoneSigning } from "../../../../lib/api/zone-signing.ts"
import type { SentOutcome } from "../../../../lib/drafts/save.ts"
import type { Phrase } from "../../../../lib/phrase.ts"
import { ZONE_KEY_START_WORDS } from "../../../fixtures/words/zone-key-start.ts"
import { english } from "../../../helpers.ts"

const FILE = "a".repeat(32)
const OTHER_FILE = "b".repeat(32)
const key = (role: string, parts: object = {}) =>
  ({
    tag: 7,
    role,
    state: "active",
    algorithm: "ecdsap256sha256",
    dnskey: "257 3 13 AA",
    ...parts,
  }) as ZoneSigning["keys"][number]
const ds = (state: string) => ({ tag: 7, record: "7 13 2 AA", state }) as ZoneSigning["ds"][number]
const zone = (parts: Partial<ZoneSigning> = {}): ZoneSigning => ({
  zone: "home",
  name: "home.example.",
  state: "signed",
  keys: [key("csk")],
  ds: [ds("add_now")],
  warnings: [],
  parent_kind: "public",
  key_file: FILE,
  ...parts,
})
const TWO = { keys: [key("ksk"), key("zsk", { tag: 8 })] }
const ADMIN: StartContext = { changes: true, decides: true, frozen: false, enabled: true }
const text = ({ key: name }: Phrase) => String(english(name))
const offered = (signing: ZoneSigning, context: Partial<StartContext> = {}) =>
  startOffers(signing, { ...ADMIN, ...context }).map(({ role, why }) => [role, why === null ? "button" : text(why)])

test("a signed zone offers each of its keys", () => {
  assert.deepEqual(offered(zone()), [["csk", "button"]])
  assert.deepEqual(offered(zone(TWO)), [
    ["ksk", "button"],
    ["zsk", "button"],
  ])
})

test("nothing is offered with no right, in another state and while a key changes", () => {
  assert.deepEqual(offered(zone(), { changes: false }), [])
  for (const state of ["not_signed", "key_ready", "waits", "stopped", "held", "moon"]) {
    assert.deepEqual(offered(zone({ state: state as ZoneSigning["state"] })), [], state)
  }
  const rollover = { role: "csk", stage: "doubled", can: [], look: "now", failing: false } as ZoneSigning["rollover"]
  assert.deepEqual(offered(zone({ rollover })), [])
  assert.deepEqual(offered(zone({ keys: [key("wsk")] })), [])
})

test("only an administrator changes a key that the parent zone names", () => {
  assert.deepEqual(offered(zone(), { decides: false }), [["csk", "Only an administrator changes this key."]])
  assert.deepEqual(offered(zone(TWO), { decides: false }), [
    ["ksk", "Only an administrator changes the key that signs the keys."],
    ["zsk", "button"],
  ])
})

const WHY: [string, Partial<ZoneSigning>, Partial<StartContext>, RegExp][] = [
  ["a zone that is off", { ds: [ds("wait")] }, { enabled: false, frozen: true }, /^Turn on the zone first\.$/],
  ["a frozen zone", { ds: [ds("wait")] }, { frozen: true }, /^Thaw the zone first\.$/],
  [
    "a DS record that is not ready",
    { ds: [ds("wait")], key_file: undefined },
    {},
    /^The DS record of the zone is not ready now\. Its section says why/,
  ],
  ["a later state of that record", { ds: [ds("add_now"), ds("moon")] }, {}, /^The DS record of the zone is not ready/],
  ["an RSA key", { key_file: undefined, keys: [key("csk", { algorithm: "rsasha256" })] }, {}, /makes no RSA key/],
  ["a key file that does not read", { key_file: undefined }, {}, /^The server cannot read the key file/],
]
for (const [name, parts, context, words] of WHY) {
  test(`${name} stands in the place of the button`, () => {
    const [[, why] = []] = offered(zone(parts), context)
    assert.match(String(why), words)
  })
}

test("the first DS record of the zone counts for the key that signs the records too", () => {
  for (const [, why] of offered(zone({ ...TWO, ds: [ds("wait")] })))
    assert.match(String(why), /^The DS record of the zone is not ready/)
})

test("a DS record that is not ready for another reason than a wait does not count as the first one", () => {
  for (const reason of ["facts_unknown", "other_key_file", "servers", "caches"]) {
    const row = { ...ds("wait"), wait: { reason } } as ZoneSigning["ds"][number]
    const [[, why] = []] = offered(zone({ ds: [row] }))
    assert.match(String(why), /is not ready now/, reason)
    assert.doesNotMatch(String(why), /first DS record|waits/, reason)
  }
})

test("the form says what comes, and what must not come yet", () => {
  const said = (role: "csk" | "ksk" | "zsk", parent_kind: ZoneSigning["parent_kind"]) => {
    const { lines, after } = startWords(zone({ parent_kind }), role)
    return [lines.map(text).join(" "), after.map(text).join(" ")] as const
  }
  for (const role of ["csk", "ksk"] as const) {
    for (const kind of ["public", "routed", undefined] as const) {
      const [lines, after] = said(role, kind)
      assert.match(lines, /changes the DS record at the parent zone.*trust anchor.*before the last step/)
      assert.equal(after, "Do not give the new DS record to the parent zone yet.")
    }
    const local = said(role, "local_use")
    assert.doesNotMatch(local.join(), /parent/)
    assert.equal(local[1], "Do not give the new DS record to your resolvers yet.")
  }
  const [lines, after] = said("zsk", "public")
  assert.match(lines, /Nobody changes the parent zone\.$/)
  assert.equal(after, "")
})

const makeKeys = () => {
  let made = 0
  return () => `key-${(made += 1)}`
}

test("the mark of the read goes with the send, and the same request keeps its key", () => {
  const make = makeKeys()
  const first = nextStart(null, zone(), "csk", make)
  assert.deepEqual(first, { body: { role: "csk", key_file: FILE }, key: "key-1", unsure: false })
  assert.equal(nextStart(first, zone(), "csk", make), first)
  const other = nextStart(first, zone({ key_file: OTHER_FILE }), "csk", make)
  assert.deepEqual(other, { body: { role: "csk", key_file: OTHER_FILE }, key: "key-2", unsure: false })
  assert.equal(nextStart(null, zone({ key_file: undefined }), "csk", make), null)
})

test("while nobody knows what became of a send, the same request goes again, whatever the read says", () => {
  const unsure: StartSent = { body: { role: "csk", key_file: FILE }, key: "one", unsure: true }
  assert.equal(nextStart(unsure, zone({ key_file: OTHER_FILE }), "csk"), unsure)
  assert.equal(nextStart(unsure, zone({ key_file: undefined }), "csk"), unsure)
})

const SENT: StartSent = { body: { role: "csk", key_file: FILE }, key: "one", unsure: false }
const UNSURE = { ...SENT, unsure: true }
const problemOf = (status: number, type: string): Problem => ({
  type: type === "network" ? NETWORK_PROBLEM_TYPE : `/problems/${type}`,
  title: "The title",
  status,
  detail: "The words of the server.",
})
type Outcome = SentOutcome<RolloverStartedRow>
const failed = (status: number, type: string, afterNoAnswer?: true): Outcome => ({
  kind: "failed",
  problem: problemOf(status, type),
  ...(afterNoAnswer && { afterNoAnswer }),
})
const unanswered: Outcome = { kind: "unknown", problem: problemOf(0, "network") }
const saved = (answer: unknown): Outcome => ({ kind: "saved", answer: answer as RolloverStartedRow })

// What the form says, whether the same request goes again, and what comes from the server.
function shown(outcome: Outcome, sent = SENT) {
  const step = startStep(outcome, sent)
  if (step?.kind !== "stays") return step?.kind ?? null
  const { notice, last } = step
  const own = notice.kind === "problem" ? notice.first : notice.phrase
  return {
    says: own === null ? null : text(own),
    server: notice.kind === "problem",
    again: last !== null && last.unsure && last.key === sent.key && last.body === sent.body,
  }
}

test("a start that worked closes the form, and one with no first version says so", () => {
  const row = { tag: 9, algorithm: "ecdsap256sha256", words: "Next." }
  assert.equal(shown(saved(row)), "started")
  assert.equal(shown(saved({ ...row, problem: "" })), "started")
  assert.deepEqual(startStep(saved({ ...row, problem: "No room." }), SENT), { kind: "partly", text: "No room." })
  assert.equal(startStep({ kind: "aborted" }, SENT), null)
})

const CHANGED = "Something changed since you read this, so nothing was done."
const EARLIER = "An earlier try can have worked."
const UNKNOWN = "It is not known yet if this was done."
const LOST = "The server cannot say how this ended. Read the log of the server."
const FAILED = "This change failed. Look at the keys of the zone before you start again."
type Shown = ReturnType<typeof shown>
const line = (says: string): Shown => ({ says, server: false, again: false })
const server = (says: string | null = null): Shown => ({ says, server: true, again: false })
const again = (says = UNKNOWN): Shown => ({ says, server: false, again: true })

// Each answer after a first try, and after an earlier send that nobody knows the end of.
const ANSWERS: [string, Outcome, Shown, Shown][] = [
  ["rollover-runs", failed(409, "rollover-runs"), "runs", "runs"],
  ["signing-changed", failed(409, "signing-changed"), line(CHANGED), line(EARLIER)],
  ["signing-refused", failed(409, "signing-refused"), server(), server(EARLIER)],
  ["not-settled", failed(409, "not-settled"), again(), again()],
  [
    "already-refused",
    { kind: "refused", problem: problemOf(409, "already-refused"), replay: true },
    server(FAILED),
    server(FAILED),
  ],
  ["signing-unknown", failed(409, "signing-unknown"), line(LOST), line(LOST)],
  ["outcome-unknown", failed(409, "outcome-unknown"), line(LOST), line(LOST)],
  ["signing-busy", failed(503, "signing-busy"), line("The server signs other zones now. Try again."), again()],
  ["no answer", unanswered, again(), again()],
  ["still-writing", { kind: "unknown", problem: problemOf(503, "still-writing") }, again(), again()],
  ["storage", failed(500, "storage"), again(), again()],
  [
    "outcome-unread",
    failed(500, "outcome-unread"),
    again("The server cannot say if it kept this change. It can stand."),
    again("The server cannot say if it kept this change. It can stand."),
  ],
  ["a body with no tag", saved({ words: "Next." }), again(), again()],
  ["an empty body", saved(null), again(), again()],
  ["forbidden", failed(403, "forbidden"), line("Your account cannot change this key."), again()],
  ["not-permitted", failed(403, "not-permitted"), line("Your account cannot change this key."), again()],
  ["another 403", failed(403, "enrollment-needed"), server(), again()],
  ["not-found", failed(404, "not-found"), "gone", "gone"],
  ["a body that the server does not take", failed(400, "bad-request"), server(), again()],
  ["invalid", { kind: "refused", problem: problemOf(422, "invalid"), replay: false }, server(), again()],
  ["too many requests", failed(429, "too-many-requests"), server(), again()],
]
for (const [name, outcome, first, later] of ANSWERS) {
  test(`the answer ${name} says what is known, and no more`, () => {
    assert.deepEqual(shown(outcome), first)
    assert.deepEqual(shown(outcome, UNSURE), later)
  })
}

test("a refusal after a resend in the same call does not say that nothing was done", () => {
  assert.deepEqual(shown(failed(409, "signing-changed", true)), line(EARLIER))
  assert.deepEqual(shown(failed(409, "signing-refused", true)), server(EARLIER))
  assert.deepEqual(shown(failed(503, "signing-busy", true)), again())
})

test("each text of the table is in common.json", () => {
  for (const [name, words] of ZONE_KEY_START_WORDS) assert.equal(english(name), words, name)
})
