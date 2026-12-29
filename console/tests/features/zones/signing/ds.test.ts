// The DS records of the tab "Signing" (features/zones/signing/ds.ts). A record that goes to the parent zone
// too early makes the zone fail for each resolver that checks signatures, so each word of the server has
// its text here, and no word but `add_now` gives the record away.
import assert from "node:assert/strict"
import { test } from "node:test"

import { type DsView, signingDs } from "../../../../features/zones/signing/ds.ts"
import type {
  DsWaitCode,
  LastLookRow,
  ParentSeenCode,
  ServerDoubtCode,
  ServerOriginCode,
  StopWaitCode,
  ZoneSigning,
} from "../../../../lib/api/zone-signing.ts"
import { formatHourOfDate } from "../../../../lib/format.ts"
import { english, laterWord, readFixture } from "../../../helpers.ts"

const DAY = 86_400
const AT = Date.UTC(2026, 11, 28, 10) / 1000
const TIME = formatHourOfDate(AT * 1000)

function codesOf<T extends string>(schema: string): T[] {
  const { components } = readFixture() as unknown as { components: { schemas: Record<string, { enum: T[] }> } }
  return components.schemas[schema]?.enum ?? []
}

const TAG = 60485
const RECORD = `${TAG} 13 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A`
type Ds = ZoneSigning["ds"][number]
type Wait = NonNullable<Ds["wait"]>
type Parent = NonNullable<ZoneSigning["parent"]>

const zone = (ds: Partial<Ds>, parts: Partial<ZoneSigning> = {}): ZoneSigning => ({
  zone: "example-org",
  name: "example.org.",
  state: "signed",
  keys: [],
  ds: [{ tag: TAG, record: RECORD, state: "add_now", ...ds }],
  warnings: [],
  parent_kind: "public",
  ...parts,
})
const NOW = (AT + 3_600) * 1000
const only = (signing: ZoneSigning): DsView => {
  const [view] = signingDs(signing, NOW, "en")
  assert.ok(view)
  return view
}
const adds = (parts: Partial<ZoneSigning> = {}) => only(zone({}, parts))
const waits = (wait: Partial<Wait> = {}, parts: Partial<ZoneSigning> = {}) =>
  only(zone({ state: "wait", wait: { reason: "caches", ...wait } }, parts))
const parent = (seen: string, tags?: number[]): Partial<ZoneSigning> => ({
  parent: { at: AT, seen: laterWord(seen) as Parent["seen"], tags },
})
const look = (parts: Partial<LastLookRow> = {}): LastLookRow => ({
  at: AT,
  more: false,
  whole: true,
  unconfirmed: [{ server: "192.0.2.53:53", reason: "silent", origin: "delegation" }],
  ...parts,
})

// Every text of a record as a person reads it.
function said(view: DsView): string {
  const fill = ({ key, values }: { key: string; values: Record<string, unknown> }) => {
    const text = english(key)
    assert.equal(typeof text, "string", key)
    return String(text).replace(/\{\{(\w+)(?:, number)?\}\}/g, (_, name: string) => String(values[name]))
  }
  const { look: seen } = view
  const looked = seen === null ? [] : [seen.head, ...seen.servers.flatMap((s) => [s.origin, s.answer]), ...seen.notes]
  return [view.title, ...view.before, ...looked, ...view.after].map(fill).join(" ")
}
const colors = (view: DsView) => [...view.before, ...view.after].filter((line) => line.tone !== null)
const title = (view: DsView) => english(view.title.key)
const WAIT_TITLE = "Do not add the DS record yet"
const ADD_TITLE = "Add the DS record at the parent zone"
const LEAVE = "If you added the record already, leave it there."
const STOPPING =
  "If somebody is stopping the signing of this zone, do not add the record. If the parent zone has it, delete it there."
const FOLLOW = 'If somebody is stopping the signing of this zone, follow the steps of "Stop signing" instead.'

// A text that asks a person to give the record to the parent zone. "If you added" asks for nothing.
const ASKS = /\bAdd (the DS|this) record|Give the (DS )?record to each|give the key/

const WAITS = codesOf<DsWaitCode>("DsWaitCode")

test("any word but add_now is a wait, with no text that asks for the record and nothing to copy", () => {
  const letters = "abcdefghijklmnopqrstuvwxyz_-ADN 0"
  let seed = 7
  const next = (below: number) => (seed = (seed * 48_271) % 2_147_483_647) % below
  const random = Array.from({ length: 300 }, () => Array.from({ length: next(12) }, () => letters[next(33)]).join(""))
  const known = ["wait", "", "add", "add_now ", "ADD_NOW", "add_later", "constructor", "__proto__"]
  for (const state of [...known, ...random].filter((word) => word !== "add_now")) {
    for (const parts of [{}, parent("none"), parent("other"), { parent_kind: "local_use" }]) {
      const view = only(zone({ state: laterWord(state) }, parts))
      assert.equal(title(view), WAIT_TITLE, state)
      assert.notEqual(view.give, "copy", state)
      assert.equal(view.parts, null, state)
      assert.doesNotMatch(said(view), ASKS, state)
    }
  }
  assert.match(said(only(zone({ state: laterWord("later") }))), /It gives this reason: later\./)
})

const REASONS: Record<DsWaitCode, RegExp> = {
  caches: /Old answers must leave each cache first/,
  servers: /A server of the zone does not show the signatures yet/,
  server_list: /does not know each name server that the parent zone names/,
  parent_routed: /A forwarder or a stub zone covers the parent zone.*For a private name, that is no fault/,
  not_served: /gives no signed answer now\. Correct its state first/,
  other_key_file: /is not the one that signed the zone last.*Put that key file back/,
  key_change: /A key of the zone changes\. The steps of that change say what the parent zone needs/,
  other_key: /The wait for this key did not begin yet/,
  facts_unknown: /Read the log of the server/,
}

test("the reasons of the API document are the nine of this file", () => {
  assert.deepEqual([...WAITS].sort(), Object.keys(REASONS).sort())
})

for (const [reason, words] of Object.entries(REASONS) as [DsWaitCode, RegExp][]) {
  test(`the wait ${reason} says why, and says to leave a record that is there already`, () => {
    const view = waits({ reason, last_look: reason === "servers" ? look() : undefined })
    assert.equal(title(view), WAIT_TITLE)
    assert.match(said(view), words)
    assert.equal(said(view).split(LEAVE).length, 2)
    assert.equal(said(view).split(FOLLOW).length, 2)
    assert.equal(said(view).includes("Correct the server in the list"), reason === "servers")
    assert.equal(view.parts, null)
    assert.equal(view.text, `example.org. IN DS ${RECORD}`)
  })
}

test("while the key of the records changes, the record of the other key has a reason of its own", () => {
  const rollover = { role: "zsk", stage: "published", can: [], look: "now", failing: false } as const
  const view = waits({ reason: "key_change" }, { rollover: { ...rollover, can: [] } })
  assert.match(said(view), /The key that signs the records changes\. This record waits until that ends\./)
  assert.doesNotMatch(said(view), /steps of that change/)
  assert.ok(said(view).includes(LEAVE))
  assert.equal(view.give, "wait")
  assert.match(
    said(waits({ reason: "key_change" }, { rollover: { ...rollover, can: [], role: "ksk" } })),
    /steps of that/,
  )
})

test("an unknown reason shows its word, and the record still waits", () => {
  for (const word of ["moon", "constructor"]) {
    const view = waits({ reason: laterWord(word) })
    assert.equal(title(view), WAIT_TITLE)
    assert.match(said(view), new RegExp(`must wait\\. It gives this reason: ${word}\\. ${LEAVE}`))
    assert.equal(view.give, "wait")
  }
})

// The box gives "Copy" before the server says add_now. So it is there only where the server can never end the
// wait of a private name.
const GIVES: Record<DsWaitCode, [open: string, localUse: string]> = {
  servers: ["private", "wait"],
  parent_routed: ["private", "private"],
  other_key_file: ["other", "other"],
  caches: ["wait", "wait"],
  server_list: ["wait", "wait"],
  not_served: ["wait", "wait"],
  key_change: ["wait", "wait"],
  other_key: ["wait", "wait"],
  facts_unknown: ["wait", "wait"],
}
for (const [reason, [open, localUse]] of Object.entries(GIVES) as [DsWaitCode, [string, string]][]) {
  for (const kind of ["public", "routed", "local_use", "moon", undefined]) {
    test(`the wait ${reason} of a name with the parent ${kind ?? "absent"} gives its record as it must`, () => {
      for (const last_look of [undefined, look(), look({ unconfirmed: [] })]) {
        const numbers = { proved_seconds: 2 * DAY, needed_seconds: 7 * DAY }
        const view = waits({ reason, last_look, ...numbers }, { parent_kind: kind })
        assert.equal(view.give, kind === "local_use" ? localUse : open)
      }
    })
  }
}

test("the box asks for the time of the server, and for 7 days where it gives none", () => {
  assert.equal(waits({ reason: "servers" }).span, "7 days")
  assert.equal(waits({ reason: "servers", proved_seconds: 0, needed_seconds: 10 * DAY }).span, "10 days")
})

test("a zone whose signatures ended gives no record away, but a record that is in place stays so", () => {
  const ended = { signatures_end: NOW / 1000 }
  for (const parts of [{}, parent("none"), parent("other"), parent("this_key", [7]), { parent_kind: "local_use" }]) {
    const view = adds({ ...ended, ...parts })
    assert.equal(title(view), WAIT_TITLE)
    assert.match(said(view), /The signatures of the zone ended\. Do not add the record until the zone has new ones\./)
    assert.equal(view.give, "wait")
    assert.doesNotMatch(said(view), ASKS)
  }
  assert.equal(title(adds({ ...ended, ...parent("this_key", [TAG]) })), "The DS record is in place")
  assert.equal(title(adds({ signatures_end: NOW / 1000 + 1 })), ADD_TITLE)
})

test("a zone that has a key and no signature is to be signed first", () => {
  const view = waits({ reason: "not_served" }, { state: "key_ready" })
  assert.match(said(view), /The zone is not signed yet\. Sign it first\./)
  assert.doesNotMatch(said(view), /Correct its state/)
})

test("a wait with numbers says how far it is, from the numbers of the server", () => {
  const at = (proved_seconds?: number, needed_seconds?: number, reason: DsWaitCode = "caches") =>
    /The wait is at (.*?)\. /.exec(said(waits({ reason, proved_seconds, needed_seconds })))?.[1]
  assert.equal(at(2 * DAY, 7 * DAY), "2 of 7 days")
  assert.equal(at(2 * DAY, 10 * DAY), "2 of 10 days")
  assert.equal(at(0, 7 * DAY), "0 of 7 days")
  // The two numbers are the same only where the whole wait is over.
  assert.equal(at(7 * DAY - 1, 7 * DAY), "6 of 7 days")
  assert.equal(at(7 * DAY, 7 * DAY), "7 of 7 days")
  assert.equal(at(9 * DAY, 7 * DAY), "7 of 7 days")
  assert.equal(at(7 * DAY, 7 * DAY + 3_600), "7 of 8 days")
  assert.equal(at(3_600, 5 * 3_600), "1 of 5 hours")
  assert.equal(at(), undefined)
  assert.equal(at(DAY), undefined)
  assert.equal(at(0, 0), undefined)
})

test("the time of a wait stands still only while a server does not show the signatures", () => {
  const numbers = { proved_seconds: 2 * DAY, needed_seconds: 7 * DAY }
  assert.match(said(waits({ reason: "servers", ...numbers })), /2 of 7 days\. It stands still/)
  assert.match(said(waits({ reason: "servers", ...numbers, last_look: look() })), /2 of 7 days\. It stands still/)
  const clean = said(waits({ reason: "servers", ...numbers, last_look: look({ unconfirmed: [] }) }))
  assert.match(clean, /2 of 7 days\./)
  assert.doesNotMatch(clean, /stands still/)
  assert.doesNotMatch(said(waits({ reason: "caches", ...numbers })), /stands still/)
})

test("the last look names each server with who names it and what it answered, in the order of the server", () => {
  const doubts = codesOf<ServerDoubtCode>("ServerDoubtCode")
  const origins = codesOf<ServerOriginCode>("ServerOriginCode")
  assert.equal(doubts.length >= 5 && origins.length >= 4, true)
  const unconfirmed = [
    ...doubts.map((reason, index) => ({ server: `192.0.2.${index}:53`, reason, origin: "ns" as const })),
    ...origins.map((origin, index) => ({ server: `[2001:db8::${index}]:53`, reason: "silent" as const, origin })),
    {
      server: "192.0.2.99:53",
      reason: laterWord("moon") as ServerDoubtCode,
      origin: laterWord("sun") as ServerOriginCode,
    },
  ]
  const servers = waits({ reason: "servers", last_look: look({ unconfirmed }) }).look?.servers ?? []
  assert.deepEqual(
    servers.map((row) => row.server),
    unconfirmed.map((row) => row.server),
  )
  for (const [index, code] of doubts.entries())
    assert.equal(servers[index]?.answer.key, `zones.signing.ds.doubt.${code}`)
  for (const [index, code] of origins.entries()) {
    assert.equal(servers[doubts.length + index]?.origin.key, `zones.signing.ds.origin.${code}`)
  }
  assert.equal(servers.at(-1)?.answer.values.word, "moon")
  assert.equal(servers.at(-1)?.origin.values.word, "sun")
  assert.equal(new Set(servers.map((row) => row.id)).size, servers.length)
  said(waits({ reason: "servers", last_look: look({ unconfirmed }) }))
})

test("the last look says what its list leaves out", () => {
  const notes = (parts: Partial<LastLookRow>, reason: DsWaitCode = "servers") =>
    waits({ reason, last_look: look(parts) }).look?.notes.map((note) => note.key.replace("zones.signing.ds.", ""))
  assert.deepEqual(notes({}), [])
  assert.deepEqual(notes({ more: true, withheld: 2, whole: false }), ["more", "withheldMore", "notWhole"])
  assert.deepEqual(notes({ withheld: 2, unconfirmed: [] }), ["withheld"])
  assert.deepEqual(notes({ whole: false, unconfirmed: [] }), ["notWholeEmpty"])
  assert.deepEqual(notes({ whole: false }, "server_list"), ["notWhole"])
  assert.equal(waits({ reason: "servers" }).look, null)
  assert.match(said(waits({ reason: "servers" })), /The server did not look at the servers of the zone yet\./)
})

test("a look that each server confirmed names no server that needs a correction", () => {
  const clean = waits({ reason: "servers", last_look: look({ unconfirmed: [] }) })
  assert.match(said(clean), /Each server of the zone showed the signatures at the last look\. The next look decides/)
  assert.doesNotMatch(said(clean), /does not show the signatures yet|Correct the server/)
  for (const parts of [{ more: true }, { withheld: 1 }, { whole: false }]) {
    const view = waits({ reason: "servers", last_look: look({ unconfirmed: [], ...parts }) })
    assert.match(said(view), /A server of the zone does not show the signatures yet/)
    assert.doesNotMatch(said(view), /The next look decides|Correct the server/)
  }
})

test("a record that can go to the parent has its four parts and its whole line", () => {
  const view = adds()
  assert.equal(title(view), ADD_TITLE)
  assert.equal(view.give, "copy")
  assert.deepEqual(view.parts, { tag: "60485", algorithm: "13", digestType: "2", digest: RECORD.slice(11) })
  assert.equal(view.text, `example.org. IN DS ${RECORD}`)
  assert.match(said(view), /If the parent zone has the record already, leave it there\. If you lowered a TTL/)
  assert.equal(said(view).split(STOPPING).length, 2)
  // A digest in two pieces is one digest, and a text of another form has its line alone.
  assert.equal(only(zone({ record: "1 13 2 AB CD" })).parts?.digest, "ABCD")
  assert.equal(only(zone({ record: "1 13 2" })).parts, null)
})

test("a record of a key that does not sign the zone goes to no parent, whatever its state is", () => {
  const warnings: ZoneSigning["warnings"] = [{ code: "other_key_file" }]
  const view = adds({ warnings })
  assert.equal(title(view), WAIT_TITLE)
  assert.equal(view.give, "other")
  assert.equal(waits({ reason: "not_served" }, { warnings }).give, "other")
})

test("the record is in place only where the tag of this very key is in the list of the parent", () => {
  const view = adds(parent("this_key", [7, TAG]))
  assert.equal(title(view), "The DS record is in place")
  assert.match(
    said(view),
    new RegExp(`${TIME}, each server of the parent zone had the record of the key 60485\\. Nobody`),
  )
  assert.doesNotMatch(said(view), ASKS)
  assert.equal(said(view).includes(STOPPING), false)
  const not = [{}, parent("this_key"), parent("this_key", []), parent("this_key", [7])]
  for (const parts of [...not, ...["none", "other", "unknown", "moon"].map((seen) => parent(seen, [TAG]))]) {
    assert.notEqual(title(adds(parts)), "The DS record is in place", JSON.stringify(parts))
    assert.equal(said(adds(parts)).includes("Nobody has to add"), false)
    assert.equal(said(adds(parts)).split(STOPPING).length, 2, JSON.stringify(parts))
  }
})

test("each thing that the parent showed has its text, and what is not known says so", () => {
  const cases: [Partial<ZoneSigning>, string, RegExp][] = [
    [parent("none"), ADD_TITLE, new RegExp(`${TIME}, the parent zone showed no DS record`)],
    [parent("other"), "Correct the DS record at the parent zone", /a DS record of another key.*Add this record first/],
    [parent("this_key", [7]), ADD_TITLE, /the records? of (another key|other keys) of this zone, with the tags? 7/],
    [parent("this_key"), ADD_TITLE, /The server does not say which one/],
    [parent("unknown"), ADD_TITLE, /The server does not know what the parent zone shows/],
    [parent("moon"), ADD_TITLE, /The server does not know what the parent zone shows/],
    [{}, ADD_TITLE, /The server does not know what the parent zone shows/],
  ]
  for (const [parts, head, text] of cases) {
    assert.equal(title(adds(parts)), head)
    assert.match(said(adds(parts)), text)
  }
  assert.deepEqual(codesOf<ParentSeenCode>("ParentSeenCode").sort(), ["none", "other", "this_key", "unknown"])
  assert.equal(
    colors(adds(parent("other"))).every((line) => line.tone === "crimson"),
    true,
  )
  assert.equal(colors(adds(parent("other"))).length, 2)
  assert.equal(colors(adds(parent("none"))).length, 0)
})

test("a record that must wait shows what the parent had and asks for nothing", () => {
  for (const reason of WAITS) {
    for (const seen of [parent("this_key", [TAG]), parent("this_key", [7]), parent("none"), parent("other")]) {
      const view = waits({ reason }, seen)
      assert.equal(title(view), WAIT_TITLE)
      assert.match(said(view), new RegExp(`At the last look, on ${TIME}`))
      assert.doesNotMatch(said(view), ASKS)
      assert.equal(said(view).includes(STOPPING), false)
      assert.equal(said(view).includes("before a stop"), false)
    }
    assert.equal(colors(waits({ reason }, parent("other"))).length, 1)
  }
  // With no look, nothing is known of the parent.
  assert.doesNotMatch(said(waits({ reason: "caches" })), /parent zone shows|At the last look/)
})

test("during a stop, a zone whose parent has no record says how far that wait is", () => {
  const stop = (reason: string, proved_seconds?: number, needed_seconds?: number): Partial<ZoneSigning> => ({
    stop_wait: { reason: laterWord(reason) as StopWaitCode, proved_seconds, needed_seconds },
  })
  const text = "The wait before a stop is at 2 of 7 days. A new DS record starts it again."
  for (const reason of [...codesOf<StopWaitCode>("StopWaitCode"), "moon"]) {
    assert.equal(said(adds({ ...parent("none"), ...stop(reason, 2 * DAY, 7 * DAY) })).includes(text), true, reason)
    assert.equal(said(adds({ ...parent("none"), ...stop(reason) })).includes("before a stop"), false, reason)
  }
  for (const seen of ["other", "unknown", "this_key"]) {
    assert.equal(said(adds({ ...parent(seen), ...stop("running", 2 * DAY, 7 * DAY) })).includes("before a stop"), false)
  }
  // No row of the wait says nothing of the stop, and the line about a stop stays.
  assert.equal(said(adds(parent("none"))).includes(STOPPING), true)
})

test("a zone that waits for its servers can be a private name, and only that wait says so", () => {
  const says =
    /If this is a private name with no public parent, such as corp\.lan, the state stays here.*wait (.*?)\. Then/
  for (const kind of ["public", undefined, "moon"]) {
    assert.equal(says.exec(said(waits({ reason: "servers" }, { parent_kind: kind })))?.[1], "7 days", kind)
  }
  assert.equal(
    says.exec(said(waits({ reason: "servers", proved_seconds: 0, needed_seconds: 10 * DAY })))?.[1],
    "10 days",
  )
  for (const kind of ["local_use", "routed"]) {
    assert.doesNotMatch(said(waits({ reason: "servers" }, { parent_kind: kind })), says, kind)
  }
  for (const reason of WAITS) {
    if (reason !== "servers") assert.doesNotMatch(said(waits({ reason })), says, reason)
  }
})

test("a name of local use gives its record to resolvers, with no word on a parent", () => {
  const parts = { parent_kind: "local_use", ...parent("other"), stop_wait: { reason: "local_use" as const } }
  const view = adds(parts)
  assert.equal(title(view), "Give the DS record to your resolvers")
  assert.match(
    said(view),
    /no public parent zone\. Give the record to each resolver that checks this zone, as a trust anchor/,
  )
  assert.equal(view.give, "copy")
  assert.equal(colors(view).length, 0)
  assert.doesNotMatch(said(view), /At the last look|parent zone shows/)
  assert.doesNotMatch(said(waits({}, parts)), /At the last look|parent zone shows/)
  for (const each of [view, waits({}, parts), waits({ reason: "servers" }, parts)]) {
    assert.equal(said(each).split(FOLLOW).length, 2)
  }
})

test("two records name their keys, and each has a state of its own", () => {
  const signing = zone({})
  const second = { tag: 7, record: "7 13 2 AB", state: "wait" as const, wait: { reason: "other_key" as const } }
  const views = signingDs({ ...signing, ds: [...signing.ds, second] }, NOW, "en")
  assert.deepEqual(
    views.map((view) => [view.tag, view.give]),
    [
      [TAG, "copy"],
      [7, "wait"],
    ],
  )
  assert.notEqual(views[0]?.id, views[1]?.id)
})
