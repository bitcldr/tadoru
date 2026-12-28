// The words of the tab "Signing" (features/zones/signing/view.ts). The codes come from the API document,
// so a new code of the server fails here until it has its words.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  signingKeys,
  signingLines,
  signingSerials,
  signingWarnings,
  signingWord,
} from "../../../../features/zones/signing/view.ts"
import type {
  KeyFaultCode,
  RenewalFaultCode,
  SigningState,
  SigningStopCode,
  SigningWarningCode,
  ZoneSigning,
} from "../../../../lib/api/zone-signing.ts"
import { formatHourOfDate } from "../../../../lib/format.ts"
import { english, laterWord, readFixture } from "../../../helpers.ts"

const DAY = 86_400
const NOW = Date.UTC(2026, 11, 28)
const END = NOW / 1000 + 20 * DAY

function codesOf<T extends string>(schema: string): T[] {
  const { components } = readFixture() as unknown as { components: { schemas: Record<string, { enum: T[] }> } }
  return components.schemas[schema]?.enum ?? []
}

const KEY = { tag: 60485, algorithm: "ecdsap256sha256", role: "csk", state: "active", dnskey: "257 3 13 oJMR" }
const DS = { tag: 60485, record: "60485 13 2 D4B7", state: "add_now" } as const

const signed = (parts: Partial<ZoneSigning> = {}): ZoneSigning => ({
  zone: "example-org",
  name: "example.org.",
  state: "signed",
  keys: [KEY],
  ds: [DS],
  warnings: [],
  serial: 2026122501,
  source_serial: 2026122500,
  signatures_end: END,
  renewal: { due_at: END - 15 * DAY },
  ...parts,
})
// A zone that gives no signed answer has no serial, no end and no renewal.
const unsigned = (state: SigningState, parts: Partial<ZoneSigning> = {}) =>
  signed({
    state,
    serial: undefined,
    source_serial: undefined,
    signatures_end: undefined,
    renewal: undefined,
    ...parts,
  })

const lines = (signing: ZoneSigning, decides = false, enabled = true) =>
  signingLines(signing, NOW, { decides, enabled })
const keysOf = (signing: ZoneSigning, decides = false) => lines(signing, decides).map((line) => line.key)
const isText = (key: string) => assert.equal(typeof english(key), "string", key)

test("each state of the API document has its word and its color, and an unknown one shows as it is", () => {
  const colors: Record<SigningState, string | null> = {
    not_signed: null,
    key_ready: null,
    waits: "ochre",
    stopped: "crimson",
    signed: "pine",
    held: "crimson",
  }
  assert.deepEqual(codesOf<SigningState>("SigningState").sort(), Object.keys(colors).sort())
  for (const [state, color] of Object.entries(colors)) {
    assert.deepEqual(signingWord(state, true), { word: { key: `zones.signing.state.${state}`, values: {} }, color })
    isText(`zones.signing.state.${state}`)
  }
  for (const word of ["resting", "constructor"]) {
    assert.deepEqual(signingWord(word, true), {
      word: { key: "zones.signing.stateOther", values: { word } },
      color: null,
    })
  }
  assert.match(String(english("zones.signing.stateOther")), /\{\{word\}\}/)
})

test("each stop says why, with a zone that waits and with a stopped one, and an unknown stop shows its word", () => {
  const stops = codesOf<SigningStopCode>("SigningStopCode")
  assert.equal(stops.length >= 8, true)
  for (const state of ["waits", "stopped"] as const) {
    for (const stop of stops) {
      assert.deepEqual(keysOf(unsigned(state, { stop })), [`zones.signing.stop.${stop}`])
      isText(`zones.signing.stop.${stop}`)
    }
    assert.deepEqual(lines(unsigned(state, { stop: laterWord("moon") })), [
      { key: "zones.signing.stopOther", values: { word: "moon" }, tone: null },
    ])
  }
})

test("a zone that is turned off says that, and not that it waits for the server", () => {
  const off = (stop: SigningStopCode) => lines(unsigned("waits", { stop }), false, false).map((line) => line.key)
  assert.deepEqual(off("waits_for_signature"), ["zones.signing.off"])
  assert.deepEqual(off("not_served"), ["zones.signing.off"])
  assert.deepEqual(off("signing_lost"), ["zones.signing.stop.signing_lost"])
  assert.deepEqual(signingWord("waits", false), { word: { key: "zones.signing.stateOff", values: {} }, color: null })
  // A hold and a stop stay when the zone is turned on again, so they keep their words.
  for (const state of ["held", "stopped", "key_ready"])
    assert.deepEqual(signingWord(state, false), signingWord(state, true))
})

test("a signed zone says when the first signature ends, and promises new ones only where the server can make them", () => {
  const at = formatHourOfDate(END * 1000)
  assert.deepEqual(lines(signed()), [{ key: "zones.signing.ends", values: { at }, tone: null }])
  assert.match(String(english("zones.signing.ends")), /new ones/)
  assert.deepEqual(keysOf(signed({ renewal: { due_at: END, fault: "disk" } })), [
    "zones.signing.endsOnly",
    "zones.signing.renewal.disk",
    "zones.signing.renewalAgain",
  ])
  assert.deepEqual(keysOf(signed({ renewal: {} })), ["zones.signing.endsOnly", "zones.signing.noRenewal"])
  assert.doesNotMatch(String(english("zones.signing.endsOnly")), /new/)
  assert.deepEqual(keysOf(signed({ signatures_end: undefined, renewal: undefined })), ["zones.signing.endUnknown"])
})

const WARNS_OF_KEY = ["other_key_file", "other_policy"] as const
for (const code of WARNS_OF_KEY) {
  test(`the server makes no new signatures with the warning ${code}, whatever time it gives`, () => {
    assert.deepEqual(keysOf(signed({ warnings: [{ code }] })), ["zones.signing.endsOnly"])
  })
}

test("the server makes no new signatures with a key file that it cannot read, whatever time it gives", () => {
  assert.deepEqual(keysOf(signed({ key_fault: "damaged" })), [
    "zones.signing.endsOnly",
    "zones.signing.keyFault.damaged",
    "zones.signing.damaged.putBack",
  ])
})

test("an administrator can replace a damaged key file only where the zone was never served signed", () => {
  const last = (state: "held" | "not_signed" | "key_ready" | "stopped" | "waits", decides: boolean, stop?: string) =>
    keysOf(unsigned(state, { keys: [], ds: [], key_fault: "damaged", stop: stop as SigningStopCode }), decides).at(-1)
  for (const decides of [true, false]) {
    const replaces = decides ? "zones.signing.damaged.you" : "zones.signing.damaged.admin"
    assert.equal(last("not_signed", decides), replaces)
    assert.equal(last("key_ready", decides), replaces)
    assert.equal(last("held", decides), "zones.signing.damaged.putBack")
    assert.equal(last("waits", decides), "zones.signing.damaged.putBack")
    for (const stop of [...codesOf<SigningStopCode>("SigningStopCode"), "moon"]) {
      assert.equal(last("stopped", decides, stop), "zones.signing.damaged.putBack", stop)
      const waits = stop === "waits_for_signature" ? replaces : "zones.signing.damaged.putBack"
      assert.equal(last("waits", decides, stop), waits, stop)
    }
  }
})

test("a signature that ended is crimson, from the second of its end", () => {
  const ended = (end: number) => lines(signed({ signatures_end: end }))[0]
  assert.equal(ended(NOW / 1000)?.key, "zones.signing.ended")
  assert.equal(ended(NOW / 1000)?.tone, "crimson")
  assert.equal(ended(NOW / 1000 + 1)?.key, "zones.signing.ends")
})

test("each fault of a renewal and of the key file has its words in ochre, and an unknown one shows its word", () => {
  for (const fault of codesOf<RenewalFaultCode>("RenewalFaultCode")) {
    const line = lines(signed({ renewal: { due_at: END, fault } }))[1]
    assert.deepEqual(line, { key: `zones.signing.renewal.${fault}`, values: {}, tone: "ochre" })
    isText(`zones.signing.renewal.${fault}`)
  }
  for (const fault of codesOf<KeyFaultCode>("KeyFaultCode")) {
    const all = lines(unsigned("not_signed", { keys: [], ds: [], key_fault: fault }))
    assert.deepEqual(all[0], { key: `zones.signing.keyFault.${fault}`, values: {}, tone: "ochre" })
    assert.equal(all.length, fault === "damaged" ? 2 : 1)
    isText(`zones.signing.keyFault.${fault}`)
  }
  assert.deepEqual(lines(signed({ renewal: { due_at: END, fault: laterWord("moon") } }))[1], {
    key: "zones.signing.renewalOther",
    values: { word: "moon" },
    tone: "ochre",
  })
  assert.deepEqual(lines(unsigned("not_signed", { key_fault: laterWord("moon") })), [
    { key: "zones.signing.keyFaultOther", values: { word: "moon" }, tone: "ochre" },
  ])
})

test("a held zone says who decides, by the account", () => {
  assert.deepEqual(keysOf(unsigned("held")), ["zones.signing.held", "zones.signing.heldAdmin"])
  assert.deepEqual(keysOf(unsigned("held"), true), [
    "zones.signing.held",
    "zones.signing.heldYou",
    "zones.signing.heldNewKey",
  ])
})

test("a held zone that is turned off says to turn it on first, and gives nobody a decision", () => {
  for (const decides of [false, true]) {
    const keys = lines(unsigned("held"), decides, false).map(({ key }) => key)
    assert.deepEqual(keys, ["zones.signing.held", "zones.signing.sign.turnOn"])
  }
})

test("each warning has its words, and the two with numbers name them", () => {
  const codes = codesOf<SigningWarningCode>("SigningWarningCode")
  assert.equal(codes.length >= 7, true)
  for (const code of codes) {
    assert.deepEqual(signingWarnings(signed({ warnings: [{ code }] }), "en"), [
      { key: `zones.signing.warning.${code}`, values: {} },
    ])
    isText(`zones.signing.warning.${code}`)
  }
  const long = { code: "expire_too_long", expire: 2_419_200, at_most: 1_209_600 } as const
  assert.deepEqual(signingWarnings(signed({ retired_keys: 2, warnings: [long, { code: "retired_keys" }] }), "en"), [
    { key: "zones.signing.expireNumbers", values: { expire: 2_419_200, most: 1_209_600, span: "14 days" } },
    { key: "zones.signing.retiredCount", values: { count: 2 } },
  ])
  assert.deepEqual(signingWarnings(signed({ warnings: [{ code: laterWord("moon") }] }), "en"), [
    { key: "zones.signing.warningOther", values: { word: "moon" } },
  ])
})

test("only a zone that is served signed asks for its last key file back", () => {
  const warnings = [{ code: "other_key_file" }] as const
  const said = (signing: ZoneSigning) => String(english(signingWarnings(signing, "en")[0]?.key ?? ""))
  assert.match(said(signed({ warnings: [...warnings] })), /Put that key file back/)
  for (const state of ["held", "stopped", "waits", "key_ready", "not_signed"] as const) {
    assert.doesNotMatch(said(unsigned(state, { warnings: [...warnings] })), /back|no new signatures/, state)
  }
})

test("the serials show only where a signed version serves", () => {
  assert.deepEqual(signingSerials(signed()), {
    key: "zones.signing.serials",
    values: { serial: 2026122501, source: 2026122500 },
  })
  assert.equal(signingSerials(unsigned("key_ready")), null)
})

test("a key shows its job and its state, and an unknown word shows as it is", () => {
  const keys = signingKeys(
    signed({
      keys: [
        { ...KEY, role: "ksk" },
        { ...KEY, tag: 1, role: "zsk", state: "incoming" },
        { ...KEY, tag: 2, role: "zsk", state: "outgoing" },
        { ...KEY, tag: 3, role: "moon", state: "resting" },
      ],
    }),
    NOW,
  )
  assert.deepEqual(
    keys.map((key) => [key.job, key.state].map((phrase) => phrase.values.word ?? english(phrase.key))),
    [
      ["Signs the keys", "In use"],
      ["Signs the records", "Comes"],
      ["Signs the records", "Goes"],
      ["moon", "resting"],
    ],
  )
  assert.equal(keys[0]?.record, "example.org. IN DNSKEY 257 3 13 oJMR")
})

test("a key is in use only in a zone that is served signed, and not where another key signed the zone", () => {
  const stateOf = (signing: ZoneSigning) => english(signingKeys(signing, NOW)[0]?.state.key ?? "")
  assert.equal(stateOf(signed()), "In use")
  for (const state of ["key_ready", "waits", "stopped", "held"] as const) {
    assert.equal(stateOf(unsigned(state)), "In place", state)
  }
  assert.equal(stateOf(signed({ warnings: [{ code: "other_key_file" }] })), "Does not sign")
  // The server does not know then which key signed the zone.
  assert.equal(stateOf(signed({ warnings: [{ code: "facts_unknown" }] })), "In place")
})

test("a person takes a key away only where each DS record of its tag can go to the parent zone", () => {
  const use = (parts: Partial<ZoneSigning>) => signingKeys(signed(parts), NOW)[0]?.use
  assert.equal(use({}), "copy")
  for (const state of [...codesOf<string>("DsStateCode"), "ready", "constructor", ""]) {
    if (state !== "add_now") assert.equal(use({ ds: [{ ...DS, state: laterWord(state) }] }), "wait", state)
  }
  assert.equal(use({ ds: [DS, { ...DS, state: "wait" }] }), "wait")
  assert.equal(use({ ds: [{ ...DS, tag: 7 }] }), null)
  assert.equal(use({ warnings: [{ code: "other_key_file" }] }), "other")
  // A key of a zone whose signatures ended goes nowhere, except where the parent has its record already.
  assert.equal(use({ signatures_end: NOW / 1000 }), "wait")
  const parent = { at: NOW / 1000, seen: "this_key" as const, tags: [KEY.tag] }
  assert.equal(use({ signatures_end: NOW / 1000, parent }), "copy")
})
