// The steps of a key change on the tab "Signing" (features/zones/signing/steps.ts). A DS record that comes or
// goes too early makes the zone fail for each resolver that checks signatures. So each case looks at what the
// page asks a person to do, and at what it must not ask.
import assert from "node:assert/strict"
import { test } from "node:test"

import { type EditItem, keyChange, type KeyChangeView } from "../../../../features/zones/signing/steps.ts"
import { isInKeyChange } from "../../../../features/zones/signing/view.ts"
import type { ZoneSigning } from "../../../../lib/api/zone-signing.ts"
import { formatHourOfDate } from "../../../../lib/format.ts"
import type { Phrase } from "../../../../lib/phrase.ts"
import { ZONE_KEY_STEPS_WORDS } from "../../../fixtures/words/zone-key-steps.ts"
import { laterWord, readFixture } from "../../../helpers.ts"

type Rollover = NonNullable<ZoneSigning["rollover"]>
type Wait = NonNullable<Rollover["waits"]>[number]
type Edits = NonNullable<Rollover["parent_edits"]>
type Missing = NonNullable<Rollover["missing"]>[number]

const DAY = 86_400
const AT = Date.UTC(2026, 11, 28, 14, 20) / 1000
const TIME = formatHourOfDate(AT * 1000)
const OLD = 4711
const NEW = 60485
const digest = (letter: string) => letter.repeat(64)
const NEW_DS = `${NEW} 13 2 ${digest("A")}`
const OLD_DS = `${OLD} 13 2 ${digest("B")}`
const OLD_DS_4 = `${OLD} 13 4 ${digest("C")}`

const codesOf = (schema: string): string[] => {
  const { components } = readFixture() as unknown as { components: { schemas: Record<string, { enum: string[] }> } }
  const codes = components.schemas[schema]?.enum ?? []
  assert.notEqual(codes.length, 0, schema)
  return codes
}

const key = (tag: number, role: string, state: string) =>
  ({ tag, role, state, algorithm: "ECDSAP256SHA256", dnskey: `257 3 13 ${tag}` }) as ZoneSigning["keys"][number]

const rollover = (parts: Partial<Rollover> = {}): Rollover => ({
  seen: "0".repeat(32),
  role: "csk",
  stage: "doubled",
  goal: "finish",
  can: [],
  look: "now",
  failing: false,
  looked_at: AT,
  ...parts,
})
const zone = (parts: Partial<Rollover> = {}, more: Partial<ZoneSigning> = {}): ZoneSigning => {
  const { role, stage } = rollover(parts)
  return {
    zone: "example-org",
    name: "example.org.",
    state: "signed",
    keys:
      stage === "replaced"
        ? [key(OLD, role, "outgoing"), key(NEW, role, "active")]
        : [key(OLD, role, "active"), key(NEW, role, "incoming")],
    ds: [],
    warnings: [],
    parent_kind: "public",
    rollover: rollover(parts),
    ...more,
  }
}
const viewOf = (signing: ZoneSigning, frozen = false): KeyChangeView => {
  const view = keyChange(signing, { frozen, lang: "en" })
  assert.ok(view)
  return view
}
const view = (parts: Partial<Rollover> = {}, more: Partial<ZoneSigning> = {}) => viewOf(zone(parts, more))
const wait = (kind: string, parts: Partial<Wait> = {}): Wait => ({
  kind: laterWord(kind) as Wait["kind"],
  proved_seconds: 2 * DAY,
  needed_seconds: 7 * DAY,
  running: true,
  over: false,
  ...parts,
})
const over = (kind: string) => wait(kind, { proved_seconds: 7 * DAY, running: false, over: true })

// The words are in the table of the steps. The names of the origins are those of the last look.
const WORDS = new Map(ZONE_KEY_STEPS_WORDS)
const used = new Set<string>()
function text({ key: name, values }: Phrase): string {
  if (name.startsWith("zones.signing.ds.")) return name
  const form = values.count === 1 && WORDS.has(`${name}_one`) ? `${name}_one` : name
  const words = WORDS.get(form)
  assert.ok(words, name)
  used.add(form)
  return words.replace(/\{\{(\w+)(?:, number)?\}\}/g, (_, value: string) => {
    assert.ok(value in values, `${name} has no ${value}`)
    return String(values[value])
  })
}
const texts = (phrases: readonly Phrase[]) => phrases.map(text)
const marks = ({ steps }: KeyChangeView) => steps.map(({ mark }) => mark)
const present = (shown: KeyChangeView) => marks(shown).indexOf("now") + 1
const itemText = (item: EditItem): string[] => {
  if (item.kind === "add") return [text(item.title), item.record.text]
  const own =
    item.kind === "delete"
      ? [text(item.title), ...item.records.map((one) => one.text)]
      : item.known.map((one) => one.text)
  return [...own, text(item.first), item.present.text, ...texts(item.notes)]
}
const said = (shown: KeyChangeView): string =>
  [
    text(shown.head),
    ...(shown.chosen === null ? [] : [text(shown.chosen)]),
    ...texts(shown.steps.map((step) => step.text)),
    ...texts(shown.lines),
    ...shown.waits.flatMap(({ lines }) => texts(lines)),
    ...(shown.missing === null
      ? []
      : [
          ...texts(shown.missing.causes),
          ...shown.missing.servers.flatMap(({ origin, answer }) => texts([origin, answer])),
          ...texts(shown.missing.notes),
        ]),
    ...(shown.edits === null
      ? []
      : [
          text(shown.edits.title),
          ...texts(shown.edits.before),
          ...shown.edits.items.flatMap(itemText),
          ...texts(shown.edits.after),
        ]),
  ].join("\n")

const ADD = { action: "add", records: [NEW_DS] } as const
const TAKE = { action: "withdraw", records: [OLD_DS], only_after: NEW_DS } as const
const edits = (parts: Partial<Edits> = {}): Edits => ({
  parent_seen: true,
  look_at_set: false,
  steps: [
    { ...ADD, records: [...ADD.records] },
    { ...TAKE, records: [...TAKE.records] },
  ],
  ...parts,
})
const editsView = (parts: Partial<Edits> = {}, more: Partial<ZoneSigning> = {}) =>
  view({ next: "parent", parent_edits: edits(parts) }, more).edits
const kinds = (shown: KeyChangeView["edits"]) => shown?.items.map(({ kind }) => kind)

test("a zone with no change of a key has no steps", () => {
  assert.equal(keyChange({ ...zone(), rollover: undefined }, { frozen: false, lang: "en" }), null)
})

test("the head names the key that comes, the one that stays and the one that goes", () => {
  assert.equal(text(view().head), "The key 60485 comes, and the key 4711 goes.")
  assert.equal(text(view({ goal: "cancel" }).head), "The key 4711 stays, and the key 60485 goes.")
  // After the second step of a ZSK, the old key is the outgoing one, and the new one is in use.
  assert.equal(text(view({ role: "zsk", stage: "replaced" }).head), "The key 60485 comes, and the key 4711 goes.")
  assert.equal(
    text(view({ goal: undefined, next: "goal" }).head),
    "The zone has the keys 4711 and 60485, and nobody chose which one stays.",
  )
  assert.equal(text(view({ goal: undefined, seen: undefined }).head), "The zone has the keys 4711 and 60485.")
  assert.equal(text(view({}, { keys: [key(OLD, "csk", "active")] }).head), "A key of this zone changes.")
})

test("the head takes the two keys of the job that changes, and no other key of the zone", () => {
  const keys = [key(1, "ksk", "active"), key(OLD, "zsk", "active"), key(NEW, "zsk", "incoming")]
  assert.equal(
    text(view({ role: "zsk", stage: "published" }, { keys }).head),
    "The key 60485 comes, and the key 4711 goes.",
  )
})

test("the time of the choice shows where a person chose", () => {
  assert.equal(view().chosen, null)
  const { chosen } = view({ goal_since: AT })
  assert.ok(chosen)
  assert.equal(text(chosen), `Chosen on ${TIME}`)
})

// The present step, for each answer of the server that names one.
const PRESENT: [string, Partial<Rollover>, number, number][] = [
  ["a key set that is not forgotten", { next: "waits", waits: [wait("ds"), wait("dnskey")] }, 1, 4],
  ["edits at the parent", { next: "parent", waits: [wait("ds")], parent_edits: edits() }, 2, 4],
  ["an old DS record", { next: "waits", waits: [wait("ds"), over("dnskey")] }, 3, 4],
  ["old signatures alone", { next: "waits", waits: [over("ds"), over("dnskey"), wait("signature")] }, 3, 4],
  ["nothing more", { next: "last_step", waits: [over("ds")] }, 4, 4],
  ["the old key of a cancel", { goal: "cancel", next: "waits", waits: [wait("ds"), wait("old_key")] }, 1, 4],
  ["edits of a cancel", { goal: "cancel", next: "parent", waits: [wait("ds")], parent_edits: edits() }, 2, 4],
  ["the new DS record of a cancel", { goal: "cancel", next: "waits", waits: [wait("ds"), over("old_key")] }, 3, 4],
  ["nothing more of a cancel", { goal: "cancel", next: "last_step", waits: [over("ds")] }, 4, 4],
]
for (const role of ["csk", "ksk"]) {
  test(`the present step of a ${role} follows what the server says comes next`, () => {
    for (const [name, parts, step, count] of PRESENT) {
      const shown = view({ role, ...parts })
      assert.deepEqual([present(shown), shown.steps.length], [step, count], name)
      assert.equal(marks(shown).filter((mark) => mark === "now").length, 1, name)
    }
  })
}

test("the present step of a ZSK follows what the server says comes next", () => {
  const zsk = (parts: Partial<Rollover>) => view({ role: "zsk", stage: "published", ...parts })
  assert.equal(present(zsk({ next: "waits", waits: [wait("dnskey")] })), 1)
  // The wait is over, and the server lets the new key sign. No key goes yet.
  assert.equal(present(zsk({ next: "last_step", waits: [over("dnskey")] })), 2)
  assert.equal(present(zsk({ stage: "replaced", next: "waits", waits: [wait("signature")] })), 2)
  assert.equal(present(zsk({ stage: "replaced", next: "last_step", waits: [over("signature")] })), 3)
  assert.equal(present(zsk({ goal: "cancel", next: "waits", waits: [wait("signature")] })), 1)
  assert.equal(present(zsk({ goal: "cancel", next: "last_step" })), 2)
})

test("no step is the present one where the server does not say what comes", () => {
  const cases: Partial<Rollover>[] = [
    { next: undefined },
    { next: "version" },
    { next: laterWord("holiday") },
    { next: "waits", waits: [] },
    { next: "waits", waits: [wait("moon")] },
    { role: "zsk", stage: "published", next: "parent" },
    { role: "zsk", stage: "published", next: "waits", waits: [wait("signature")] },
    { look: "none", next: undefined, waits: [wait("dnskey")] },
  ]
  for (const parts of cases) {
    const shown = view(parts)
    assert.ok(shown.steps.length > 0)
    assert.deepEqual(new Set(marks(shown)), new Set([null]), JSON.stringify(parts))
  }
})

test("each step before the present one is done, but for one with something open", () => {
  assert.deepEqual(marks(view({ next: "last_step", waits: [over("ds")] })), ["done", "done", "done", "now"])
  assert.deepEqual(marks(view({ next: "waits", waits: [wait("ds")] })), ["done", "done", "now", null])
  // The server can take the new key away while the old one still waits. It gives no edit before that wait is over, so
  // nobody can say that the parent zone names the old key alone.
  const early = view({ goal: "cancel", next: "last_step", waits: [over("ds"), wait("old_key")] })
  assert.deepEqual(marks(early), [null, null, "done", "now"])
  const needs = view({
    next: "last_step",
    waits: [over("ds")],
    parent_edits: edits({ steps: [{ action: "add", records: [NEW_DS] }] }),
  })
  assert.deepEqual(marks(needs), ["done", null, "done", "now"])
  assert.deepEqual(kinds(needs.edits), ["add"])
})

test("the step of the parent zone is done only where the wait for the DS record that goes counts or is over", () => {
  // A server of the parent that is silent, that nobody can judge or that has too many records gets no edit. It can
  // still have the old record.
  for (const role of ["csk", "ksk"]) {
    for (const reason of ["too_many", "silent", "unjudged"]) {
      const shown = view({
        role,
        next: "waits",
        waits: [wait("ds", { running: false }), over("dnskey")],
        missing: [missing("parent", reason, { server: "198.51.100.7:53" })],
      })
      assert.deepEqual(marks(shown), ["done", null, "now", null], reason)
    }
    // The row of that server can be one that this account does not see.
    const hidden = view({ role, next: "waits", waits: [wait("ds", { running: false }), over("dnskey")], hidden: 1 })
    assert.deepEqual(marks(hidden), ["done", null, "now", null])
    assert.deepEqual(marks(view({ role, next: "last_step" })), ["done", null, "done", "now"])
  }
})

test("an edit that the console does not know leaves no step as the one of now", () => {
  const later: Edits["steps"][number] = { action: laterWord("replace"), records: [OLD_DS] }
  const add: Edits["steps"][number] = { action: "add", records: [NEW_DS] }
  for (const steps of [[later], [add, later], [{ action: "withdraw", records: [OLD_DS] }]] as Edits["steps"][]) {
    const shown = view({ next: "parent", waits: [wait("ds")], parent_edits: edits({ steps }) })
    assert.deepEqual(marks(shown), ["done", null, null, null])
    assert.match(said(shown), /Do nothing more at the parent zone/)
  }
})

test("a goal, a job or a stage that nobody knows gives no steps", () => {
  for (const [parts, word] of [
    [{ goal: laterWord("pause") }, "pause"],
    [{ role: "wsk" }, "wsk"],
    [{ stage: laterWord("halved") }, "halved"],
  ] as [Partial<Rollover>, string][]) {
    const shown = view({ next: "last_step", ...parts })
    assert.deepEqual(shown.steps, [], word)
    assert.match(said(shown), new RegExp(`The server calls it: ${word}\\.`))
  }
  assert.deepEqual(view({ goal: undefined, next: "goal" }).steps, [])
  const asks = said(view({ goal: undefined, next: "goal" }))
  assert.doesNotMatch(asks, /does not know/)
  assert.match(asks, /Do not change the DS records at the parent zone before that/)
})

const lineOf = (signing: ZoneSigning, frozen = false) =>
  viewOf(signing, frozen).lines.map((one) => [text(one), one.tone])

test("the lines say what comes, and when the last look ended", () => {
  assert.deepEqual(lineOf(zone({ next: "last_step" })), [[`The last look at the servers ended on ${TIME}.`, null]])
  assert.match(said(view({ next: "version", look: "none", looked_at: undefined })), /not in place yet/)
  assert.ok(
    lineOf(zone({ goal: undefined, next: "goal" })).some(
      ([words]) => words === "An administrator has to choose which key stays.",
    ),
  )
  assert.match(said(view({ failing: true })), /^This step is due, but the last tries failed\./m)
})

test("without a look of now, nobody changes the parent zone", () => {
  const LEAVE = /Do not change the DS records at the parent zone before that/
  const none = view({ look: "none", looked_at: undefined })
  assert.match(said(none), /did not look at this step yet/)
  for (const look of ["none", laterWord<Rollover["look"]>("half")] as const) {
    const old = said(view({ look }))
    assert.match(old, new RegExp(`The last look, on ${TIME}, does not count any more`))
    assert.match(old, LEAVE)
  }
  const stopped = said(view({ look: "stopped" }))
  assert.match(stopped, /start the server again/)
  assert.match(stopped, LEAVE)
  assert.doesNotMatch(stopped, /within an hour/)
})

test("each state with no edit to trust says once to leave the parent zone alone", () => {
  const unseen = { look: "none", looked_at: undefined } as const
  const cases: [string, Partial<Rollover>, Partial<ZoneSigning>?][] = [
    ["after a restore, before the first look", { ...unseen, goal: undefined, next: "goal" }],
    ["right after a choice", { ...unseen, goal: "cancel" }],
    ["after a restart", { ...unseen, goal: "finish" }],
    ["an older look", { look: "none" }],
    ["no look any more", { look: "stopped" }],
    ["no look any more, and no goal", { look: "stopped", goal: undefined, next: "goal" }],
    ["no goal", { goal: undefined, next: "goal" }],
    ["a version that is not there", { next: "version" }],
    ["a version that is not there, and no look", { ...unseen, next: "version" }],
    ["a step that the server cannot read", { ...unseen, seen: undefined, goal: undefined }],
    ["a held zone", {}, { state: "held" }],
    ["a stopped zone with no look", { ...unseen }, { state: "stopped" }],
  ]
  for (const [name, parts, more] of cases) {
    for (const [parent_kind, words] of [
      ["public", "Do not change the DS records at the parent zone before that."],
      ["local_use", "Do not change the trust anchors of your resolvers before that."],
    ] as const) {
      const lines = texts(view(parts, { ...more, parent_kind }).lines)
      assert.equal(lines.filter((one) => one === words).length, 1, `${name}, ${parent_kind}`)
      // "Before that" is about the line right before it.
      assert.ok(lines.indexOf(words) > 0, name)
      assert.doesNotMatch(lines[lines.indexOf(words) - 1] ?? "", /^The last look at the servers ended/, name)
    }
  }
  assert.doesNotMatch(said(view()), /before that/)
})

test("a ZSK never speaks of the parent zone, also where the server sends an edit", () => {
  for (const look of ["now", "none", "stopped"] as const) {
    for (const goal of ["finish", "cancel"] as const) {
      const shown = view({
        role: "zsk",
        stage: "published",
        goal,
        look,
        waits: [wait("dnskey")],
        parent_edits: edits(),
      })
      assert.equal(shown.edits, null)
      assert.doesNotMatch(said(shown), /parent|DS record|trust anchor/)
    }
  }
})

test("a zone that is not served signed says first that its state has to be right", () => {
  const lines = lineOf(zone({ look: "none", failing: true }, { state: "held" }))
  assert.deepEqual(lines, [
    ["This step is due, but the last tries failed. Read the log of the server.", "crimson"],
    ["The change stands still. Correct the state of the zone first.", "crimson"],
    ["Do not change the DS records at the parent zone before that.", "crimson"],
  ])
})

test("a step that the server cannot read says so, and names no choice", () => {
  const shown = view({ seen: undefined, goal: undefined, look: "none", looked_at: undefined })
  assert.match(said(shown), /cannot read how far this change is/)
  assert.doesNotMatch(said(shown), /nobody chose|Choose which key/)
  // Another look does not make the step readable.
  assert.doesNotMatch(said(shown), /within an hour|says what comes next/)
})

test("a wait says how much of its time went by", () => {
  const only = (one: Wait, parts: Partial<Rollover> = {}, frozen = false) =>
    texts(viewOf(zone({ next: "waits", ...parts, waits: [one] }), frozen).waits[0]?.lines ?? [])
  const AT_2 = "The wait for the DS record that goes is at 2 of 7 days."
  const STANDS = "The time stands still until each server confirms it."
  assert.deepEqual(only(wait("ds")), [AT_2])
  assert.deepEqual(only(wait("ds", { running: false })), [AT_2, STANDS])
  assert.deepEqual(only(over("ds")), ["The wait for the DS record that goes is over."])
  // In a freeze, the line of the freeze says why. Of an older look, nobody knows if the time counts.
  assert.deepEqual(only(wait("ds", { running: false }), {}, true), [AT_2])
  assert.deepEqual(only(wait("ds", { running: false }), { look: "none" }), [AT_2])
  const due = wait("ds", { proved_seconds: 7 * DAY, running: false })
  const AT_7 = "The wait for the DS record that goes is at 7 of 7 days."
  assert.deepEqual(only(due), [AT_7, "The time is over. The next look decides."])
  assert.deepEqual(only(due, { look: "stopped" }), [AT_7])
  assert.deepEqual(only(due, {}, true), [AT_7])
  assert.deepEqual(
    only(wait("ds", { needed_seconds: 0, proved_seconds: 0 }), { look: "none" })[0],
    "The wait for the DS record that goes is not over.",
  )
})

test("where no look asks the parent, a person starts the wait for the DS record that goes", () => {
  const linesAt = (parent_kind: ZoneSigning["parent_kind"], running = false) => {
    const waits = [wait("ds", { running }), wait("dnskey", { running })]
    return view({ next: "waits", waits }, { parent_kind }).waits.map(({ lines }) => texts(lines).join(" "))
  }
  for (const [kind, words] of [
    ["local_use", /states that your resolvers have the right trust anchors\.$/],
    ["routed", /states that the parent zone has the right DS records\.$/],
    ["public", /still until each server confirms it\.$/],
  ] as const) {
    assert.match(linesAt(kind)[0] ?? "", words, kind)
    assert.match(linesAt(kind)[1] ?? "", /still until each server confirms it\./, kind)
    assert.doesNotMatch(linesAt(kind, true).join(), /states that|stands still/, kind)
  }
})

test("a name of local use has no text about the servers of a parent zone", () => {
  const missing: Missing[] = [{ of: "parent", reason: "server_list" }]
  const causes = (parent_kind: ZoneSigning["parent_kind"]) =>
    texts(view({ missing }, { parent_kind }).missing?.causes ?? [])
  assert.deepEqual(causes("local_use"), ["This server cannot see the trust anchors of your resolvers."])
  assert.deepEqual(causes("routed"), ["This server does not know the servers of the parent zone."])
})

test("while the parent zone must wait, the wait says it", () => {
  const FIRST = "Do not change the DS records at the parent zone before this wait is over."
  const linesFor = (one: Wait, parts: Partial<Rollover> = {}) => said(view({ next: "waits", ...parts, waits: [one] }))
  assert.ok(linesFor(wait("dnskey")).includes(FIRST))
  assert.ok(linesFor(wait("old_key"), { goal: "cancel" }).includes(FIRST))
  for (const one of [over("dnskey"), over("old_key"), wait("ds"), wait("signature")]) {
    assert.ok(!linesFor(one).includes(FIRST), one.kind)
  }
})

test("each wait of the API document has its words, and a later one shows its own", () => {
  for (const kind of [...codesOf("RolloverWaitCode"), "moon"]) {
    for (const one of [wait(kind), over(kind), wait(kind, { needed_seconds: 0 })]) {
      const shown = said(view({ waits: [one] }))
      assert.equal(shown.includes("moon"), kind === "moon", kind)
    }
  }
})

test("a frozen zone says that no step comes, and keeps the edits", () => {
  const shown = viewOf(zone({ next: "parent", parent_edits: edits() }), true)
  assert.match(said(shown), /The zone is frozen, so no step comes before the thaw\./)
  assert.deepEqual(kinds(shown.edits), ["add", "delete"])
})

const missing = (of: string, reason: string, parts: Partial<Missing> = {}): Missing => ({
  of: of as Missing["of"],
  reason: laterWord(reason) as Missing["reason"],
  ...parts,
})

test("who does not confirm: a cause of no single server is a sentence, and a server is a row", () => {
  const shown = view({
    missing: [
      missing("zone", "server_list"),
      missing("zone", "behind", { server: "192.0.2.53:53", origin: "ns" }),
      missing("parent", "names_leaving", { server: "198.51.100.7:53" }),
      missing("parent", "silent", { server: "203.0.113.1:53" }),
    ],
    more: 1,
    hidden: 2,
  }).missing
  assert.ok(shown)
  assert.deepEqual(texts(shown.causes), ["This server does not know each name server of the zone."])
  assert.deepEqual(
    shown.servers.map(({ server, origin, answer }) => [server, text(origin), text(answer)]),
    [
      ["192.0.2.53:53", "zones.signing.ds.origin.ns", "An older version of the zone"],
      ["198.51.100.7:53", "The parent zone", "Still a DS record of the key that goes"],
      // The server that says who serves the parent is one of the zone above it.
      ["203.0.113.1:53", "The parent zone or the zone above it", "No answer"],
    ],
  )
  assert.deepEqual(texts(shown.notes), [
    "1 more entry is not in this list, because the list is full.",
    "2 servers are not in this list, because this account cannot see them or no setting names them any more.",
  ])
})

test("nobody missing gives no list, and hidden servers alone give a count", () => {
  assert.equal(view().missing, null)
  const shown = view({ hidden: 1, more: 3 }).missing
  assert.deepEqual([shown?.causes, shown?.servers, shown?.notes.length], [[], [], 2])
  assert.match(said(view({ hidden: 1, more: 3 })), /^3 more entries.*\n1 server is not in this list/m)
})

test("each reason of the API document has its words on one side or on both", () => {
  const isRaw = (of: string, reason: string) => {
    const [row] = view({ missing: [missing(of, reason, { server: "192.0.2.53:53" })] }).missing?.servers ?? []
    assert.ok(row)
    texts([row.origin])
    return text(row.answer) === reason
  }
  for (const reason of codesOf("RolloverMissingCode")) {
    const [zoneRaw, parentRaw] = [isRaw("zone", reason), isRaw("parent", reason)]
    assert.ok(!zoneRaw || !parentRaw, reason)
    assert.ok(isRaw("moon", reason), reason)
  }
  assert.ok(isRaw("zone", "eclipse"))
  assert.ok(isRaw("zone", "names_leaving"))
  assert.match(
    said(
      view({
        missing: [missing("parent", "server_list"), missing("parent", "not_ended"), missing("zone", "not_ended")],
      }),
    ),
    /parent zone did not end/,
  )
})

test("the edits stand in the order of the server, each with what has to be there first", () => {
  const shown = editsView()
  assert.deepEqual(kinds(shown), ["add", "delete"])
  const [add, take] = shown?.items ?? []
  assert.ok(add?.kind === "add" && take?.kind === "delete")
  assert.deepEqual(add.record, {
    data: NEW_DS,
    parts: { tag: "60485", algorithm: "13", digestType: "2", digest: digest("A") },
    text: `example.org. IN DS ${NEW_DS}`,
  })
  assert.equal(take.present.data, NEW_DS)
  assert.deepEqual(
    take.records.map(({ data }) => data),
    [OLD_DS],
  )
  assert.equal(text(take.title), "Delete this DS record at the parent zone")
  assert.deepEqual(take.notes, [])
})

test("the order of the edits is the order of the answer, also for other tags and more edits", () => {
  const steps: Edits["steps"] = [OLD_DS_4, OLD_DS, `9 13 2 ${digest("D")}`].map((data) => ({
    action: "withdraw",
    records: [data],
    only_after: NEW_DS,
  }))
  for (const order of [steps, steps.toReversed()]) {
    const items = editsView({ steps: order })?.items ?? []
    assert.deepEqual(
      items.map((item) => (item.kind === "delete" ? item.records[0]?.data : item.kind)),
      order.map(({ records }) => records[0]),
    )
  }
})

test("records of one edit go in one change", () => {
  const [item] =
    editsView({ steps: [{ action: "withdraw", records: [OLD_DS_4, OLD_DS], only_after: NEW_DS }] })?.items ?? []
  assert.ok(item?.kind === "delete")
  assert.deepEqual(
    item.records.map(({ data }) => data),
    [OLD_DS_4, OLD_DS],
  )
  assert.deepEqual(
    [text(item.title), ...texts(item.notes)],
    ["Delete these DS records at the parent zone", "Delete all of these in one change."],
  )
})

test("an edit that nobody can show safely ends the list, and nothing goes after it", () => {
  const later = laterWord<Edits["steps"][number]["action"]>("replace")
  const add: Edits["steps"][number] = { action: "add", records: [NEW_DS] }
  const take: Edits["steps"][number] = { action: "withdraw", records: [OLD_DS], only_after: NEW_DS }
  const cases: [Edits["steps"], string[]][] = [
    [[add, { action: later, records: [OLD_DS] }, take], ["add"]],
    [[{ action: later, records: [OLD_DS] }, add, take], []],
    [[add, { action: "withdraw", records: [OLD_DS] }], ["add"]],
    [[add, { action: "withdraw", records: [], only_after: NEW_DS }], ["add"]],
    [[{ action: "add", records: [NEW_DS, OLD_DS] }], []],
    // A record that goes before another one comes is an order that the console does not trust.
    [[take, add], []],
  ]
  for (const [steps, expected] of cases) {
    for (const parts of [{}, { look_at_set: true }, { look_at_types: NEW_DS }]) {
      const shown = editsView({ steps, ...parts })
      assert.deepEqual(kinds(shown), expected)
      assert.deepEqual(texts(shown?.after ?? []), [
        "The server gives an edit that this console does not know. Do nothing more at the parent zone, and use a newer console.",
      ])
    }
  }
})

test("a set that nobody judged is work by hand, in place of each edit that deletes", () => {
  for (const look_at_types of [undefined, NEW_DS]) {
    const steps: Edits["steps"] = [
      { action: "add", records: [NEW_DS] },
      { action: "withdraw", records: [OLD_DS_4], only_after: NEW_DS },
      { action: "withdraw", records: [OLD_DS], only_after: NEW_DS },
    ]
    const shown = editsView({ steps, look_at_set: true, look_at_types })
    assert.deepEqual(kinds(shown), ["add", "look"])
    const look = shown?.items[1]
    assert.ok(look?.kind === "look")
    assert.equal(look.present.data, NEW_DS)
    assert.match(text(look.first), /Delete nothing before each of them shows this DS record:$/)
    const [types = "", last = ""] = texts(look.notes)
    assert.match(
      types,
      /digest type other than the one of this record.*key 4711.*all records of that type in one change/,
    )
    assert.match(last, /^Last, delete the records of the key 4711/)
    assert.deepEqual(
      look.known.map(({ data }) => data),
      [OLD_DS_4, OLD_DS],
    )
  }
})

test("the work by hand names the key that goes, and no tag where the server shows none", () => {
  const byHand = (goal: "finish" | "cancel" | undefined, more: Partial<ZoneSigning> = {}) =>
    said(view({ goal, next: "parent", parent_edits: edits({ look_at_set: true }) }, more))
  assert.match(byHand("cancel"), /Last, delete the records of the key 60485/)
  assert.match(byHand("finish", { keys: [] }), /Last, delete the records of the key that goes/)
  assert.match(byHand(undefined), /a record of the key that goes/)
})

test("two keys with one tag: no text tells them apart by the tag, and the record to keep is named", () => {
  const keys = [key(OLD, "csk", "active"), { ...key(OLD, "csk", "incoming"), dnskey: "257 3 13 other" }]
  for (const goal of ["finish", "cancel"] as const) {
    const shown = view({ goal, next: "parent", parent_edits: edits({ look_at_set: true }) }, { keys })
    assert.equal(text(shown.head), "A key of this zone changes.")
    assert.doesNotMatch(said(shown), /the key 4711/)
    const last = shown.edits?.items.flatMap((item) => (item.kind === "look" ? texts(item.notes) : [])).at(-1)
    assert.equal(
      last,
      "Last, delete the records of the key that goes in the digest type of this record. Keep the record above.",
    )
  }
  assert.equal(text(view({ goal: undefined, next: "goal" }, { keys }).head), "A key of this zone changes.")
  assert.match(
    said(view({ next: "parent", parent_edits: edits({ look_at_set: true }) })),
    /records of the key 4711 in the digest type of this record\. Keep the record above\./,
  )
})

test("where no look reaches a public parent zone, the page says that an administrator can state the change", () => {
  const STATE = "If this server still cannot see the parent zone then, an administrator has to state the change."
  const at = (parent_seen: boolean, can: Rollover["can"], parent_kind: ZoneSigning["parent_kind"] = "public") =>
    said(
      view(
        { next: "parent", can, waits: [wait("ds", { running: false })], parent_edits: edits({ parent_seen }) },
        { parent_kind },
      ),
    )
  const unseen = at(false, ["cancel", "confirm_parent"])
  assert.ok(unseen.includes(`within an hour.\n`) && unseen.includes(STATE))
  assert.match(unseen, /still until each server confirms it, or until an administrator states the change\./)
  for (const shown of [
    at(true, ["confirm_parent"]),
    at(false, ["cancel"]),
    at(false, ["confirm_parent"], "routed"),
    at(false, ["confirm_parent"], "local_use"),
  ]) {
    assert.ok(!shown.includes(STATE))
    assert.doesNotMatch(shown, /or until an administrator/)
  }
})

test("the edits send a person who stops the signing to the steps of the stop", () => {
  for (const parent_kind of ["public", "routed", "local_use"] as const) {
    const before = view({ next: "parent", parent_edits: edits() }, { parent_kind }).edits?.before ?? []
    assert.equal(before.filter(({ key: name }) => name === "zones.signing.ds.followStop").length, 1, parent_kind)
  }
})

test("a digest type that the server cannot compute goes whole, before the other records", () => {
  const shown = editsView({ look_at_types: NEW_DS })
  assert.deepEqual(kinds(shown), ["add", "look", "delete"])
  assert.match(
    said(view({ parent_edits: edits({ look_at_types: NEW_DS }) })),
    /delete all records of that type in one change/,
  )
  const alone = editsView({ steps: [], look_at_types: NEW_DS })
  assert.deepEqual(kinds(alone), ["look"])
  assert.equal(editsView({ steps: [] }), null)
})

test("only a record to add has a form to copy", () => {
  for (const parts of [{}, { look_at_set: true }, { look_at_types: NEW_DS }]) {
    for (const item of editsView(parts)?.items ?? []) assert.equal("record" in item, item.kind === "add")
  }
})

const FOLLOW_STOP = "zones.signing.ds.followStop"
test("a parent zone that nobody saw says first that it can be right already", () => {
  const first = (parts: Partial<Edits>, more: Partial<ZoneSigning> = {}) => {
    const before = editsView(parts, more)?.before ?? []
    const [one] = before.filter(({ key: name }) => name !== FOLLOW_STOP)
    assert.ok(one)
    return [text(one), one.tone] as const
  }
  assert.match(first({})[0], /^Read this page again/)
  const [unseen, tone] = first({ parent_seen: false })
  assert.match(unseen, /did not see the parent zone\. It can be right already/)
  assert.equal(tone, "ochre")
  // The console cannot tell if a covered parent is a public one, so the text has both ways.
  const [routed] = first({ parent_seen: false }, { parent_kind: "routed" })
  assert.match(routed, /covers the parent zone.*trust anchors of your resolvers/)
})

test("a name with no public parent speaks of the resolvers and not of the parent zone", () => {
  for (const goal of ["finish", "cancel"] as const) {
    for (const role of ["csk", "ksk"]) {
      for (const parts of [{}, { look_at_set: true }, { look_at_types: NEW_DS }]) {
        for (const look of ["now", "none", "stopped"] as const) {
          const shown = view(
            {
              role,
              goal,
              look,
              waits: [wait("dnskey"), wait("old_key")],
              parent_edits: edits({ parent_seen: false, ...parts }),
            },
            { parent_kind: "local_use" },
          )
          const words = said(shown).replaceAll("This name has no public parent zone.", "")
          assert.doesNotMatch(words, /parent/)
          assert.match(words, /trust anchor/)
          assert.match(words, /an administrator has to state it/)
        }
      }
    }
  }
  const later = laterWord<Edits["steps"][number]["action"]>("replace")
  const steps: Edits["steps"] = [{ action: later, records: [OLD_DS] }]
  assert.match(
    said(view({ parent_edits: edits({ steps }) }, { parent_kind: "local_use" })),
    /Do nothing more at your resolvers/,
  )
  const many: Edits["steps"] = [{ action: "withdraw", records: [OLD_DS_4, OLD_DS], only_after: NEW_DS }]
  assert.match(
    said(view({ parent_edits: edits({ steps: many }) }, { parent_kind: "local_use" })),
    /Delete these DS records from each resolver/,
  )
})

test("a DS record that waits for the change has no section of its own", () => {
  type Ds = ZoneSigning["ds"][number]
  const ds = (parts: Partial<Ds>): Ds => ({ tag: NEW, record: NEW_DS, state: "wait", ...parts })
  const waits = ds({ wait: { reason: "key_change" } })
  assert.equal(isInKeyChange(zone(), waits), true)
  assert.equal(isInKeyChange({ ...zone(), rollover: undefined }, waits), false)
  assert.equal(isInKeyChange(zone({ role: "ksk" }), waits), true)
  // The steps of a ZSK name no parent zone, so the record of the KSK keeps its section.
  assert.equal(isInKeyChange(zone({ role: "zsk", stage: "published" }), waits), false)
  assert.equal(isInKeyChange(zone(), ds({ wait: { reason: "caches" } })), false)
  assert.equal(isInKeyChange(zone(), ds({ state: "add_now" })), false)
})

// The page itself uses these.
const OF_THE_PAGE = ["title", "now", "done", "stepsTitle", "waitsTitle", "noServer", "read", "missingTitle", "known"]
test("each text of the table is in use", () => {
  for (const role of ["csk", "ksk", "zsk"]) {
    for (const goal of ["finish", "cancel"] as const) said(view({ role, goal }))
  }
  const unused = [...WORDS.keys()]
    .filter((name) => !used.has(name))
    .map((name) => name.replace("zones.signing.steps.", ""))
  assert.deepEqual(unused, OF_THE_PAGE)
})
