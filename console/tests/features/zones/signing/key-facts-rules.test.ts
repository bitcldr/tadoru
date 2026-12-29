// The rules of the two facts that a person states about a key change (features/zones/signing/key-facts.ts): which fact
// has a button, what goes to the server, and when a form belongs to what stands no more.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { ChoiceContext } from "../../../../features/zones/signing/key-choice.ts"
import {
  FACT_WORDS,
  factCells,
  type FactSent,
  factState,
  factTitle,
  type HeldFact,
  isFactClear,
  type KeyFact,
  nextFact,
} from "../../../../features/zones/signing/key-facts.ts"
import type { ZoneSigning } from "../../../../lib/api/zone-signing.ts"
import type { Phrase } from "../../../../lib/phrase.ts"
import { ZONE_KEY_FACTS_WORDS } from "../../../fixtures/words/zone-key-facts.ts"
import { english } from "../../../helpers.ts"

type Rollover = NonNullable<ZoneSigning["rollover"]>
type FactRow = NonNullable<Rollover["facts"]>[number]
const SEEN = "a".repeat(32)
const OTHER = "b".repeat(32)
const AT = 1_798_459_200
const SERVER = "192.0.2.53:53"
const OF_SERVER: FactRow = { fact: "server_is_current", server: SERVER, words: "Ask the server first." }
const OF_PARENT: FactRow = {
  fact: "parent_names_staying_key",
  names_servers: false,
  words: "Look at the DS records first.",
}
// The words of the server also speak of the name servers.
const WITH_SERVERS: FactRow = { ...OF_PARENT, names_servers: true, words: "Look at the NS records too." }
const key = (tag: number, role: string, state: string) =>
  ({ tag, role, state, algorithm: "ecdsap256sha256", dnskey: "257 3 13 AA" }) as ZoneSigning["keys"][number]

// `can` has the word of a fact exactly where a row of it is there.
const zone = (facts: FactRow[], rollover: Partial<Rollover> = {}, parts: Partial<ZoneSigning> = {}): ZoneSigning => {
  const role = rollover.role ?? "csk"
  const has = (fact: string) => facts.some((row) => row.fact === fact)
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
      can: [
        "finish",
        "cancel",
        ...(has("server_is_current") ? (["confirm_server"] as const) : []),
        ...(has("parent_names_staying_key") ? (["confirm_parent"] as const) : []),
      ],
      look: "now",
      failing: false,
      facts,
      ...rollover,
    },
    ...parts,
  }
}
const BOTH = zone([OF_SERVER, OF_PARENT])
// The change ended, so the key file has one key and its mark again.
const OVER = zone([], {}, { rollover: undefined, keys: [key(60485, "csk", "active")], key_file: "c".repeat(32) })
const UNREADABLE = zone([], {}, { rollover: undefined, keys: [], key_fault: "damaged" })
// With a look of an earlier hour, the server gives no fact.
const OLD_LOOK = zone([], { look: "none" })
const ADMIN: ChoiceContext = { changes: true, decides: true }
const OPERATOR: ChoiceContext = { changes: true, decides: false }
const text = ({ key: name, values }: Phrase) =>
  Object.entries(values).reduce(
    (all, [part, value]) => all.replace(`{{${part}}}`, String(value)),
    String(english(name)),
  )
const cells = (signing: ZoneSigning, context = ADMIN) =>
  factCells(signing, context).map(({ fact, stated }) => [fact.server, stated === null ? "button" : text(stated)])
const factIn = (signing: ZoneSigning, server: string | null = null): KeyFact => {
  const cell = factCells(signing, ADMIN).find(({ fact }) => fact.server === server)
  assert.ok(cell)
  return cell.fact
}

test("each fact of the read has a button, and one that somebody stated has a line in its place", () => {
  assert.deepEqual(cells(BOTH), [
    [SERVER, "button"],
    [null, "button"],
  ])
  const [server, parent] = cells(zone([{ ...OF_SERVER, stated_at: AT }, OF_PARENT]))
  assert.match(String(server?.[1]), /^Stated on .*2026.*\. The next look shows what is still missing\.$/)
  assert.deepEqual(parent, [null, "button"])
  assert.deepEqual(cells(OLD_LOOK), [])
  assert.deepEqual(cells(OVER), [])
  assert.deepEqual(cells(UNREADABLE), [])
})

test("a fact that the console does not know, or that misses a part, is left out", () => {
  const rows = [
    { fact: "moon_is_full", words: "Look at the moon." },
    { ...OF_SERVER, server: undefined },
    { ...OF_PARENT, names_servers: undefined },
    { ...OF_SERVER, words: " " },
  ] as unknown as FactRow[]
  assert.deepEqual(cells(zone(rows, { can: ["confirm_server", "confirm_parent"] })), [])
})

test("only an administrator states a fact about a key that the parent zone names, or about the parent zone", () => {
  for (const role of ["csk", "ksk"] as const)
    assert.deepEqual(cells(zone([OF_SERVER, OF_PARENT], { role }), OPERATOR), [])
  const zsk = { role: "zsk", stage: "published" } as const
  assert.deepEqual(cells(zone([OF_SERVER], zsk), OPERATOR), [[SERVER, "button"]])
  assert.deepEqual(cells(zone([OF_SERVER, OF_PARENT], zsk), OPERATOR), [[SERVER, "button"]])
  assert.deepEqual(cells(zone([OF_SERVER], zsk), { changes: false, decides: false }), [])
  // Each reader sees that somebody stated it.
  assert.equal(cells(zone([{ ...OF_SERVER, stated_at: AT }]), { changes: false, decides: false }).length, 1)
})

test("nobody states a fact that the server does not take, or about a change that nobody knows", () => {
  assert.deepEqual(cells(zone([OF_SERVER, OF_PARENT], { can: ["confirm_parent"] })), [[null, "button"]])
  assert.deepEqual(cells(zone([OF_SERVER], {}, { state: "held" })), [])
  assert.deepEqual(cells(zone([OF_SERVER], { stage: "moon" } as unknown as Partial<Rollover>)), [])
})

test("the title names the server, or what stands in the place of the parent zone", () => {
  assert.equal(text(factTitle(factIn(BOTH, SERVER), BOTH)), `State that ${SERVER} is current`)
  assert.equal(text(factTitle(factIn(BOTH), BOTH)), "State what the parent zone has")
  const local = zone([OF_PARENT], {}, { parent_kind: "local_use" })
  assert.equal(text(factTitle(factIn(local), local)), "State which trust anchors your resolvers have")
})

test("exactly the fact and the mark of the read go out, with the name as the person typed it", () => {
  const sent = (signing: ZoneSigning, server: string | null, typed: string) =>
    nextFact(null, signing, factIn(signing, server), typed)?.body ?? null
  assert.deepEqual(sent(BOTH, SERVER, " Home.Example "), {
    seen: SEEN,
    fact: "server_is_current",
    server: SERVER,
    confirm: "Home.Example",
  })
  for (const row of [OF_PARENT, WITH_SERVERS]) {
    assert.deepEqual(sent(zone([row]), null, "home.example."), {
      seen: SEEN,
      fact: "parent_names_staying_key",
      names_servers: row.names_servers,
      confirm: "home.example.",
    })
  }
  for (const typed of ["", " ", ".", "home", "home.example.org", "example"])
    assert.equal(sent(BOTH, null, typed), null, typed)
})

test("a request with an unknown end goes again as it was, and each other one has a new key", () => {
  let made = 0
  const make = () => `k${++made}`
  const fact = factIn(BOTH)
  const first = nextFact(null, BOTH, fact, "home.example", make) as FactSent
  assert.equal(nextFact(first, zone([OF_PARENT], { seen: OTHER }), fact, "home.example", make)?.key, "k2")
  const unsure = { ...first, unsure: true }
  assert.equal(nextFact(unsure, zone([OF_PARENT], { seen: OTHER }), fact, "", make), unsure)
})

const stateOf = (now: ZoneSigning, { read = BOTH, unsure = false, context = ADMIN } = {}) =>
  factState(factIn(read), { read, now, unsure }, context)

test("the form is open for the step and the words that the person read alone", () => {
  assert.equal(stateOf(BOTH), "open")
  assert.equal(stateOf(zone([OF_PARENT], { seen: OTHER })), "moved")
  assert.equal(stateOf(zone([WITH_SERVERS])), "moved")
  assert.equal(stateOf(zone([{ ...OF_PARENT, words: "Look at another record." }])), "moved")
  assert.equal(stateOf(zone([{ ...OF_PARENT, stated_at: AT }])), "made")
  assert.equal(stateOf(zone([OF_SERVER])), "closed")
  assert.equal(stateOf(OLD_LOOK), "closed")
  assert.equal(stateOf(UNREADABLE), "closed")
  assert.equal(stateOf(BOTH, { context: OPERATOR }), "closed")
  assert.equal(stateOf(OVER), "ended")
})

test("an unsure request stays open in its step, whatever the look of now says", () => {
  for (const now of [BOTH, OLD_LOOK, UNREADABLE, zone([OF_SERVER]), zone([WITH_SERVERS])]) {
    assert.equal(stateOf(now, { unsure: true }), "open")
  }
  assert.equal(stateOf(zone([{ ...OF_PARENT, stated_at: AT }]), { unsure: true }), "made")
  assert.equal(stateOf(OVER, { unsure: true }), "ended")
  assert.equal(stateOf(zone([OF_PARENT], { seen: OTHER }), { unsure: true }), "moved")
  assert.equal(stateOf(zone([], { seen: OTHER }), { unsure: true }), "closed")
})

test("a held statement ends where it stands or where its step is over", () => {
  const fact = factIn(BOTH)
  const last = nextFact(null, BOTH, fact, "home.example") as FactSent
  const held: HeldFact = {
    fact,
    last,
    notice: { kind: "line", phrase: { key: "x", values: {} } },
    read: BOTH,
    typed: "home.example",
  }
  for (const now of [BOTH, OLD_LOOK, UNREADABLE, zone([{ ...OF_SERVER, stated_at: AT }, OF_PARENT])]) {
    assert.equal(isFactClear(held, now), false)
  }
  // The server cannot read the step now, so it gives no mark.
  assert.equal(isFactClear(held, zone([], { seen: undefined, goal: undefined, can: [], look: "none" })), false)
  assert.equal(isFactClear(held, zone([{ ...OF_PARENT, stated_at: AT }])), true)
  assert.equal(isFactClear(held, zone([], { seen: OTHER })), true)
  assert.equal(isFactClear(held, OVER), true)
})

test("each text of the table is in common.json, and the question before a move away is one of them", () => {
  for (const [name, words] of ZONE_KEY_FACTS_WORDS) assert.equal(english(name), words, name)
  assert.equal(
    ZONE_KEY_FACTS_WORDS.some(([name]) => name === FACT_WORDS.text),
    true,
  )
})
