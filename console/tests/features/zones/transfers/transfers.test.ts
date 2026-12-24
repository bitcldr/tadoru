import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../../lib/api/problem.ts"
import type { Applied, ServerSettings } from "../../../../lib/api/settings.ts"
import type { ReplicationRow, ZoneRow } from "../../../../lib/api/zones.ts"
import { keyFor } from "../../../../lib/drafts/key.ts"
import type { SentOutcome } from "../../../../lib/drafts/save.ts"
import type { Role } from "../../../../lib/session/store.ts"
import {
  CHOICE_WORDS,
  type Choice,
  canChangeTransfers,
  dnsEntries,
  dnsView,
  EMPTY_RULE,
  notifyChoice,
  readsDnsSettings,
  rowOfPlace,
  ROW_LABELS,
  SERIAL_LABELS,
  serialLines,
  showsPanel,
  transferChoice,
  type TransfersBody,
  transfersBody,
  transfersClash,
  transfersEdit,
  transfersEdited,
  transfersErrors,
  type TransfersInputs,
  transfersInputs,
  transfersLimits,
  transfersLines,
  transfersNote,
  transfersPendingAfter,
  transfersPlace,
  transfersRebase,
  transfersReview,
  transfersSaveBody,
  TRANSFERS_ROWS,
  transfersStep,
} from "../../../../features/zones/transfers/transfers.ts"
import { ZONE_TRANSFERS_WORDS } from "../../../fixtures/words/zone-transfers.ts"
import { english, readFixture } from "../../../helpers.ts"

const fixture = readFixture()

function zone(parts: Partial<ZoneRow> = {}): ZoneRow {
  return { id: "home-arpa", name: "home.arpa.", kind: "primary", enabled: true, state: "static", ...parts }
}

test("the panel has its four rows in their order", () => {
  assert.deepEqual(TRANSFERS_ROWS, ["transfer", "notify", "servedSerial", "firstSerial"])
})

test("transferChoice gives the rules of the DNS settings, nobody, or the rules of the zone", () => {
  assert.equal(transferChoice(null), "dns")
  assert.equal(transferChoice({ allow: [] }), "nobody")
  assert.equal(
    transferChoice({
      allow: [
        { from: ["192.0.2.53"], encrypted: false },
        { from: ["198.51.100.0/28"], encrypted: false },
      ],
    }),
    "these",
  )
})

test("notifyChoice gives the list of the DNS settings, nobody, or the servers of the zone", () => {
  assert.equal(notifyChoice(null), "dns")
  assert.equal(notifyChoice([]), "nobody")
  assert.equal(notifyChoice(["192.0.2.53:53", "[2001:db8::53]:5300"]), "these")
})

const RULES = [
  { from: ["192.0.2.53", "2001:db8::53"], encrypted: false },
  { from: ["198.51.100.0/28"], encrypted: false },
]

// The words of a rule of networks alone, as a line shows it.
const fromWords = (networks: string) => [{ key: "settings.table.ruleFrom", values: { networks } }]
const RULE_WORDS = [fromWords("192.0.2.53, 2001:db8::53"), fromWords("198.51.100.0/28")]

test("transfersLines gives each row of the read with its choice and the entries of the zone", () => {
  assert.deepEqual(
    transfersLines(["transfer", "notify"], {
      transfer: { allow: RULES },
      notify: ["192.0.2.53:53"],
      notify_key: null,
      primary_key: null,
    }),
    [
      { row: "transfer", choice: "these", entries: RULE_WORDS },
      { row: "notify", choice: "these", entries: ["192.0.2.53:53"] },
    ],
  )
  assert.deepEqual(
    transfersLines(["transfer", "notify"], {
      transfer: { allow: [] },
      notify: [],
      notify_key: null,
      primary_key: null,
    }),
    [
      { row: "transfer", choice: "nobody", entries: [] },
      { row: "notify", choice: "nobody", entries: [] },
    ],
  )
  assert.deepEqual(
    transfersLines(["transfer", "notify"], { transfer: null, notify: null, notify_key: null, primary_key: null }),
    [
      { row: "transfer", choice: "dns", entries: [] },
      { row: "notify", choice: "dns", entries: [] },
    ],
  )
})

test("transfersLines keeps only the rows that the schema gives", () => {
  const replication = { transfer: null, notify: [], notify_key: null, primary_key: null }
  assert.deepEqual(
    transfersLines(["notify"], replication).map((line) => line.row),
    ["notify"],
  )
  assert.deepEqual(
    transfersLines(["transfer", "servedSerial", "firstSerial"], replication).map((line) => line.row),
    ["transfer"],
  )
  assert.deepEqual(transfersLines([], replication), [])
})

test("a read without replication gives no row", () => {
  assert.deepEqual(transfersLines(["transfer", "notify"], undefined), [])
})

test("the panel reads the DNS settings only where a row takes the value of [zones]", () => {
  const lines = (replication: ZoneRow["replication"]) => transfersLines(["transfer", "notify"], replication)
  assert.equal(readsDnsSettings(lines({ transfer: null, notify: [], notify_key: null, primary_key: null })), true)
  assert.equal(
    readsDnsSettings(lines({ transfer: { allow: [] }, notify: null, notify_key: null, primary_key: null })),
    true,
  )
  assert.equal(
    readsDnsSettings(
      lines({ transfer: { allow: RULES }, notify: ["192.0.2.53:53"], notify_key: null, primary_key: null }),
    ),
    false,
  )
  assert.equal(
    readsDnsSettings(lines({ transfer: { allow: [] }, notify: [], notify_key: null, primary_key: null })),
    false,
  )
  assert.equal(readsDnsSettings([]), false)
})

test("dnsEntries gives the rules and the servers of [zones], and none where the DNS settings name none", () => {
  const settings: ServerSettings = { zones: { transfer: { allow: RULES }, notify: ["[2001:db8::53]:5300"] } }
  assert.deepEqual(dnsEntries("transfer", settings), RULE_WORDS)
  assert.deepEqual(dnsEntries("notify", settings), ["[2001:db8::53]:5300"])
  for (const empty of [{}, { zones: null }, { zones: {} }, { zones: { transfer: null, notify: [] } }]) {
    assert.deepEqual(dnsEntries("transfer", empty), [], JSON.stringify(empty))
    assert.deepEqual(dnsEntries("notify", empty), [], JSON.stringify(empty))
  }
  assert.deepEqual(dnsEntries("transfer", { zones: { transfer: { allow: null } } }), [])
})

test("dnsView gives the entries of a read that worked, and a gray line while the first read runs", () => {
  const settings: ServerSettings = { zones: { transfer: { allow: RULES }, notify: [] } }
  assert.deepEqual(dnsView("transfer", { data: { settings }, error: null }), {
    kind: "entries",
    entries: RULE_WORDS,
  })
  assert.deepEqual(dnsView("notify", { data: { settings }, error: null }), { kind: "entries", entries: [] })
  assert.deepEqual(dnsView("transfer", { data: undefined, error: null }), { kind: "loading" })
})

test("dnsView names a first read that failed, and keeps the old entries of a later read that failed as stale", () => {
  const problem = { type: "about:blank", title: "Bad Gateway", status: 502 }
  assert.deepEqual(dnsView("transfer", { data: undefined, error: problem }), { kind: "failed" })
  const settings: ServerSettings = { zones: { transfer: { allow: RULES } } }
  assert.deepEqual(dnsView("transfer", { data: { settings }, error: problem }), {
    kind: "stale",
    entries: RULE_WORDS,
  })
})

test("each label and each word of a choice is a row of ZONE_TRANSFERS_WORDS", () => {
  const keys = new Set(ZONE_TRANSFERS_WORDS.map(([key]) => key))
  const words = [
    ...Object.values(ROW_LABELS),
    ...Object.values(CHOICE_WORDS).flatMap((choices) => Object.values(choices)),
    ...Object.values(SERIAL_LABELS).flatMap(({ label, info }) => [label, info]),
  ]
  for (const key of words) assert.ok(keys.has(key), key)
})

test("serialLines gives each serial of the read, in the order of the panel", () => {
  const rows = ["transfer", "notify", "servedSerial", "firstSerial"] as const
  assert.deepEqual(serialLines(rows, zone({ served_serial: 2026102104, first_serial: 2026010101 })), [
    { row: "servedSerial", serial: 2026102104 },
    { row: "firstSerial", serial: 2026010101 },
  ])
  // The served serial can be ahead of the serial of the zone. The row shows
  // it as the server gives it.
  assert.deepEqual(serialLines(rows, zone({ serial: 7, served_serial: 9, first_serial: 7 })), [
    { row: "servedSerial", serial: 9 },
    { row: "firstSerial", serial: 7 },
  ])
  // 0 is a serial, not a missing one.
  assert.deepEqual(serialLines(["servedSerial"], zone({ served_serial: 0, first_serial: 0 })), [
    { row: "servedSerial", serial: 0 },
  ])
})

test("a read without its serials, such as a zone that never served, gives a dash in each row", () => {
  assert.deepEqual(serialLines(["servedSerial", "firstSerial"], zone({ enabled: true })), [
    { row: "servedSerial", serial: null },
    { row: "firstSerial", serial: null },
  ])
})

test("serialLines keeps only the serial rows that it is given", () => {
  const read = zone({ served_serial: 9, first_serial: 7 })
  assert.deepEqual(serialLines(["transfer", "notify"], read), [])
  assert.deepEqual(serialLines(["transfer", "firstSerial"], read), [{ row: "firstSerial", serial: 7 }])
  assert.deepEqual(serialLines(TRANSFERS_ROWS, read), [
    { row: "servedSerial", serial: 9 },
    { row: "firstSerial", serial: 7 },
  ])
})

test("the panel shows where the read fills a row, and a serial row with a dash alone gives no panel", () => {
  const lines = transfersLines(["transfer"], { transfer: null, notify: null, notify_key: null, primary_key: null })
  const served = serialLines(["servedSerial"], zone({ served_serial: 9 }))
  const dash = serialLines(["servedSerial", "firstSerial"], zone())
  assert.equal(showsPanel(lines, dash), true)
  assert.equal(showsPanel([], served), true)
  assert.equal(showsPanel([], dash), false)
  assert.equal(showsPanel([], []), false)
})

const ANAMES: NonNullable<ZoneRow["anames"]> = [{ owner: "home.arpa.", state: "fresh" }]

test("transfersNote names a zone that is off, a zone that is stopped, and a zone with ANAME records", () => {
  assert.deepEqual(transfersNote(zone({ serving: "off", enabled: false })), { key: "zones.transfers.off", values: {} })
  assert.deepEqual(transfersNote(zone({ serving: "stopped", reason: "witness-fenced: x" })), {
    key: "zones.transfers.stopped",
    values: {},
  })
  assert.deepEqual(transfersNote(zone({ anames: ANAMES })), { key: "zones.transfers.aname", values: {} })
})

test("a zone that is off and holds ANAME records gives the line of the zone that is off", () => {
  assert.deepEqual(transfersNote(zone({ serving: "off", enabled: false, anames: ANAMES })), {
    key: "zones.transfers.off",
    values: {},
  })
})

test("transfersNote names a secondary zone with no copy that it serves", () => {
  const noCopy = { key: "zones.transfers.noCopy", values: {} }
  assert.deepEqual(transfersNote(zone({ kind: "secondary", serving: "unloaded" })), noCopy)
  assert.deepEqual(transfersNote(zone({ kind: "secondary", serving: "expired" })), noCopy)
  // A zone that is off says so first.
  assert.deepEqual(transfersNote(zone({ kind: "secondary", serving: "off" })), {
    key: "zones.transfers.off",
    values: {},
  })
})

test("a zone at its files, an unsettled zone and a zone that serves as usual give no line", () => {
  assert.equal(transfersNote(zone({ serving: "at_files", reason: "x" })), null)
  assert.equal(transfersNote(zone({ serving: "unsettled", reason: "x" })), null)
  assert.equal(transfersNote(zone()), null)
  assert.equal(transfersNote(zone({ anames: [] })), null)
})

test("each key that transfersNote gives is a row of ZONE_TRANSFERS_WORDS", () => {
  const keys = new Set(ZONE_TRANSFERS_WORDS.map(([key]) => key))
  const notes = [
    zone({ serving: "off" }),
    zone({ serving: "stopped" }),
    zone({ serving: "unloaded" }),
    zone({ anames: ANAMES }),
  ].map(transfersNote)
  for (const note of notes) {
    assert.ok(note !== null && keys.has(note.key), String(note?.key))
  }
})

const ROLES: readonly (Role | null)[] = ["admin", "operator", "viewer", null]

test("an operator and an admin change the transfers of a primary zone that is not frozen", () => {
  const expected: Record<string, boolean> = { admin: true, operator: true, viewer: false, null: false }
  for (const role of ROLES) {
    assert.equal(canChangeTransfers(zone(), role), expected[String(role)], String(role))
    assert.equal(canChangeTransfers(zone({ state: "dynamic" }), role), expected[String(role)], String(role))
  }
})

test("a zone that is off keeps its Edit", () => {
  assert.equal(canChangeTransfers(zone({ enabled: false, serving: "off" }), "operator"), true)
  assert.equal(transfersEdit(zone({ enabled: false, serving: "off" }), "operator"), "edit")
})

test("an operator and an admin change the transfers of a secondary zone and of a secondary catalog", () => {
  const expected: Record<string, boolean> = { admin: true, operator: true, viewer: false, null: false }
  for (const role of ROLES) {
    for (const kind of ["secondary", "secondary_catalog"] as const) {
      assert.equal(canChangeTransfers(zone({ kind, state: "static" }), role), expected[String(role)], String(role))
      assert.equal(transfersEdit(zone({ kind, state: "static" }), role), expected[String(role)] ? "edit" : "none")
    }
    // A member of a secondary catalog has no panel, so nobody changes its transfers there.
    assert.equal(canChangeTransfers(zone({ kind: "secondary", made_by: "cat" }), role), false, String(role))
  }
})

test("nobody changes the transfers of a frozen zone or of a stub", () => {
  for (const role of ROLES) {
    assert.equal(canChangeTransfers(zone({ state: "frozen" }), role), false, String(role))
    assert.equal(canChangeTransfers(zone({ kind: "stub" }), role), false, String(role))
  }
})

test("a writer of a frozen zone gets the line Thaw the zone first, and a viewer gets no line", () => {
  const frozen = zone({ state: "frozen", frozen_since: 1 })
  assert.equal(transfersEdit(frozen, "operator"), "thawFirst")
  assert.equal(transfersEdit(frozen, "admin"), "thawFirst")
  assert.equal(transfersEdit(frozen, "viewer"), "none")
  assert.equal(transfersEdit(frozen, null), "none")
  assert.equal(transfersEdit(zone(), "viewer"), "none")
  assert.equal(transfersEdit(zone(), "admin"), "edit")
})

test("a stub gets no Edit and no line, whoever asks", () => {
  for (const role of ROLES) {
    assert.equal(transfersEdit(zone({ kind: "stub" }), role), "none", String(role))
    assert.equal(transfersEdit(zone({ kind: "stub", state: "frozen" }), role), "none", String(role))
  }
})

// The drawer: its checks, its body, its step after each answer, and its key.

const READ_RULES: ReplicationRow = {
  transfer: { allow: RULES },
  notify: ["192.0.2.53:53"],
  notify_key: null,
  primary_key: null,
}
const READ_DNS: ReplicationRow = { transfer: null, notify: null, notify_key: null, primary_key: null }
const READ_NOBODY: ReplicationRow = { transfer: { allow: [] }, notify: [], notify_key: null, primary_key: null }

// The inputs of a read, with the choices given.
function choose(read: ReplicationRow, transfer: Choice, notify: Choice): TransfersInputs {
  const inputs = transfersInputs(read)
  return { transfer: { ...inputs.transfer, choice: transfer }, notify: { ...inputs.notify, choice: notify } }
}

// The inputs of "Only these rules" and "Only these servers" with the text given.
function these(rules: readonly string[], servers: string): TransfersInputs {
  return {
    transfer: {
      choice: "these",
      rules: rules.map((networks) => ({ networks, keys: "", pins: "", encrypted: false, others: {} })),
    },
    notify: { choice: "these", servers },
  }
}

const lines = (count: number, make: (index: number) => string) =>
  Array.from({ length: count }, (_, index) => make(index)).join("\n")

test("transfersInputs gives the choice of the read, one network or server on each line", () => {
  assert.deepEqual(transfersInputs(READ_RULES), {
    transfer: {
      choice: "these",
      rules: [
        { networks: "192.0.2.53\n2001:db8::53", keys: "", pins: "", encrypted: false, others: {} },
        { networks: "198.51.100.0/28", keys: "", pins: "", encrypted: false, others: {} },
      ],
    },
    notify: { choice: "these", servers: "192.0.2.53:53" },
  })
})

test("Only these rules from another choice starts with one empty rule", () => {
  for (const read of [READ_DNS, READ_NOBODY]) {
    const inputs = transfersInputs(read)
    assert.deepEqual(inputs.transfer.rules, [EMPTY_RULE])
    assert.equal(inputs.notify.servers, "")
  }
  assert.equal(transfersInputs(READ_DNS).transfer.choice, "dns")
  assert.equal(transfersInputs(READ_NOBODY).transfer.choice, "nobody")
})

test("the fixture gives 16 rules, 64 networks, 8 keys and 8 pins in a rule, and 16 servers", () => {
  assert.deepEqual(transfersLimits(fixture), { rules: 16, networks: 64, keys: 8, pins: 8, servers: 16 })
  assert.deepEqual(transfersLimits({}), {})
})

test("transfersErrors names a rule with no network, and no rule under Only these rules", () => {
  const limits = transfersLimits(fixture)
  assert.deepEqual(transfersErrors(these(["192.0.2.53", " \n "], "192.0.2.53"), limits), {
    "rules.1": { key: "zones.transfers.noNetwork", values: {} },
  })
  const none = these([], "192.0.2.53")
  assert.deepEqual(transfersErrors(none, limits), { rules: { key: "zones.transfers.noRule", values: {} } })
})

test("transfersErrors names Only these servers with no server", () => {
  assert.deepEqual(transfersErrors(these(["192.0.2.53"], "\n  \n"), transfersLimits(fixture)), {
    servers: { key: "zones.transfers.noServer", values: {} },
  })
})

test("transfersErrors names 17 rules, 65 networks and 17 servers against the limits of the fixture", () => {
  const limits = transfersLimits(fixture)
  const most = (key: string, count: number) => ({ key: `zones.transfers.${key}`, values: { count } })
  const rules = Array.from({ length: 17 }, (_, index) => `192.0.2.${index}`)
  assert.deepEqual(transfersErrors(these(rules, "192.0.2.53"), limits), { rules: most("tooManyRules", 16) })
  assert.deepEqual(transfersErrors(these(rules.slice(0, 16), "192.0.2.53"), limits), {})
  const networks = lines(65, (index) => `10.0.0.${index}`)
  assert.deepEqual(transfersErrors(these([networks], "192.0.2.53"), limits), { "rules.0": most("tooManyNetworks", 64) })
  const sixtyFour = lines(64, (index) => `10.0.0.${index}`)
  assert.deepEqual(transfersErrors(these([sixtyFour], "192.0.2.53"), limits), {})
  const servers = lines(17, (index) => `192.0.2.${index}`)
  assert.deepEqual(transfersErrors(these(["192.0.2.53"], servers), limits), { servers: most("tooManyServers", 16) })
})

test("without limits in the schema, transfersErrors leaves the counts to the server", () => {
  const rules = Array.from({ length: 17 }, () => lines(65, (index) => `10.0.0.${index}`))
  assert.deepEqual(transfersErrors(these(rules, lines(17, String)), {}), {})
})

test("transfersErrors checks only the choice that shows", () => {
  const limits = transfersLimits(fixture)
  for (const choice of ["dns", "nobody"] as const) {
    const inputs = these(["", ""], "")
    const hidden = { transfer: { ...inputs.transfer, choice }, notify: { ...inputs.notify, choice } }
    assert.deepEqual(transfersErrors(hidden, limits), {}, choice)
  }
})

test("each key that transfersErrors gives has a text", () => {
  const limits = { rules: 1, networks: 1, servers: 1 }
  const inputs = [these([], ""), these(["", "a\nb"], "a\nb"), these(["a", "b"], "a")]
  const keys = inputs.flatMap((input) => Object.values(transfersErrors(input, limits)).map((phrase) => phrase.key))
  assert.deepEqual(
    new Set(keys),
    new Set([
      "zones.transfers.noRule",
      "zones.transfers.noServer",
      "zones.transfers.noNetwork",
      "zones.transfers.tooManyRules",
      "zones.transfers.tooManyNetworks",
      "zones.transfers.tooManyServers",
    ]),
  )
  for (const key of keys) assert.equal(typeof english(key), "string", key)
})

// The value of each choice in the body, for each choice of the read.
const READS: Record<Choice, ReplicationRow> = { dns: READ_DNS, nobody: READ_NOBODY, these: READ_RULES }
const NEW_RULES = [{ from: ["203.0.113.7"] }]
const NEW_SERVERS = ["203.0.113.7"]

function inputsOf(transfer: Choice, notify: Choice): TransfersInputs {
  return {
    transfer: {
      choice: transfer,
      rules: [{ networks: "203.0.113.7", keys: "", pins: "", encrypted: false, others: {} }],
    },
    notify: { choice: notify, servers: "203.0.113.7" },
  }
}

const VALUES: { transfer: Record<Choice, TransfersBody["transfer.allow"]>; notify: Record<Choice, string[] | null> } = {
  transfer: { dns: null, nobody: [], these: NEW_RULES },
  notify: { dns: null, nobody: [], these: NEW_SERVERS },
}

test("transfersBody gives each choice from each choice of the read: a list, [] and null", () => {
  const choices: readonly Choice[] = ["dns", "nobody", "these"]
  for (const from of choices) {
    for (const to of choices) {
      const body = transfersBody(READS[from], inputsOf(to, to))
      const expected: TransfersBody =
        from === to && to !== "these" ? {} : { "transfer.allow": VALUES.transfer[to], notify: VALUES.notify[to] }
      assert.deepEqual(body, expected, `${from} to ${to}`)
    }
  }
})

test("a choice that did not change leaves its key out", () => {
  const notifyOnly = choose(READ_RULES, "these", "nobody")
  assert.deepEqual(transfersBody(READ_RULES, notifyOnly), { notify: [] })
  const transferOnly = choose(READ_RULES, "dns", "these")
  assert.deepEqual(transfersBody(READ_RULES, transferOnly), { "transfer.allow": null })
  assert.deepEqual(transfersBody(READ_RULES, transfersInputs(READ_RULES)), {})
})

test("transfersBody maps replication.transfer.allow to the PATCH key transfer.allow", () => {
  const inputs = transfersInputs(READ_RULES)
  const rules = [
    ...inputs.transfer.rules,
    { networks: "203.0.113.0/24", keys: "", pins: "", encrypted: false, others: {} },
  ]
  assert.deepEqual(transfersBody(READ_RULES, { ...inputs, transfer: { choice: "these", rules } }), {
    "transfer.allow": [
      { from: ["192.0.2.53", "2001:db8::53"] },
      { from: ["198.51.100.0/28"] },
      { from: ["203.0.113.0/24"] },
    ],
  })
})

test("a list equal by text to the read is no change, and the spaces and empty lines of a text area go", () => {
  const inputs = these(["  192.0.2.53\n\n2001:db8::53  ", "198.51.100.0/28\n"], "\n192.0.2.53:53\n")
  assert.deepEqual(transfersBody(READ_RULES, inputs), {})
  // The server compares the checked lists, so this changes nothing there.
  assert.deepEqual(transfersBody(READ_RULES, { ...inputs, notify: { choice: "these", servers: "192.0.2.53" } }), {
    notify: ["192.0.2.53"],
  })
})

test("a rule that is not encrypted sends no encrypted, and an encrypted one sends it back", () => {
  const read: ReplicationRow = {
    transfer: {
      allow: [
        { from: ["192.0.2.53"], encrypted: true },
        { from: ["198.51.100.7"], encrypted: false },
      ],
    },
    notify: null,
    notify_key: null,
    primary_key: null,
  }
  const inputs = transfersInputs(read)
  assert.deepEqual(transfersBody(read, inputs), {})
  const added = { networks: "203.0.113.7", keys: "", pins: "", encrypted: false, others: {} }
  const body = transfersBody(read, {
    ...inputs,
    transfer: { choice: "these", rules: [...inputs.transfer.rules, added] },
  })
  assert.deepEqual(body, {
    "transfer.allow": [
      { from: ["192.0.2.53"], encrypted: true },
      { from: ["198.51.100.7"] },
      { from: ["203.0.113.7"] },
    ],
  })
})

test("a rule with a member that the console does not know keeps it, and the body sends it back as it came", () => {
  const read = {
    transfer: { allow: [{ from: ["192.0.2.53"], encrypted: false, later: "x" }] },
    notify: null,
  } as unknown as ReplicationRow
  const inputs = transfersInputs(read)
  assert.deepEqual(inputs.transfer.rules, [
    { networks: "192.0.2.53", keys: "", pins: "", encrypted: false, others: { later: "x" } },
  ])
  assert.deepEqual(transfersBody(read, inputs), {})
  const changed = {
    ...inputs,
    transfer: { choice: "these" as const, rules: [{ ...inputs.transfer.rules[0]!, networks: "192.0.2.54" }] },
  }
  assert.deepEqual(transfersBody(read, changed), { "transfer.allow": [{ later: "x", from: ["192.0.2.54"] }] })
})

test("transfersReview gives each changed setting with its old value and its new value", () => {
  const notify = { ...transfersInputs(READ_RULES), notify: { choice: "nobody" as const, servers: "192.0.2.53:53" } }
  assert.deepEqual(transfersReview(["transfer", "notify"], READ_RULES, notify), [
    {
      old: { row: "notify", choice: "these", entries: ["192.0.2.53:53"] },
      new: { row: "notify", choice: "nobody", entries: [] },
    },
  ])
  const both = {
    ...notify,
    transfer: {
      choice: "these" as const,
      rules: [{ networks: "203.0.113.0/24", keys: "", pins: "", encrypted: false, others: {} }],
    },
  }
  assert.deepEqual(transfersReview(["transfer", "notify"], READ_RULES, both)[0], {
    old: { row: "transfer", choice: "these", entries: RULE_WORDS },
    new: { row: "transfer", choice: "these", entries: [fromWords("203.0.113.0/24")] },
  })
  // The order is that of the drawer, and a row that the drawer does not
  // show gives no line.
  assert.deepEqual(
    transfersReview(["transfer", "notify"], READ_RULES, both).map((change) => change.new.row),
    ["transfer", "notify"],
  )
  assert.deepEqual(
    transfersReview(["notify"], READ_RULES, both).map((change) => change.new.row),
    ["notify"],
  )
  // A row of the panel that is not a setting of the drawer, such as a
  // serial, gives no line.
  assert.deepEqual(
    transfersReview(["notify", "servedSerial"], READ_RULES, both).map((change) => change.new.row),
    ["notify"],
  )
})

test("transfersReview gives no line for no change", () => {
  assert.deepEqual(transfersReview(["transfer", "notify"], READ_RULES, transfersInputs(READ_RULES)), [])
})

// The read after a 409: another user turned the rules of the zone into the
// rules of the DNS settings, and left the notify list alone.
const READ_OTHER: ReplicationRow = { transfer: null, notify: ["192.0.2.53:53"], notify_key: null, primary_key: null }

test("after a 409, a change of the notify list alone sends and reviews the notify list alone", () => {
  const inputs = { ...transfersInputs(READ_RULES), notify: { choice: "nobody" as const, servers: "192.0.2.53:53" } }
  // The control: the inputs of the first read would send the old rules back
  // over the change of the other user.
  assert.ok(Object.hasOwn(transfersBody(READ_OTHER, inputs), "transfer.allow"))
  const rebased = transfersRebase(READ_RULES, READ_OTHER, inputs)
  assert.equal(rebased.transfer.choice, "dns")
  assert.deepEqual(rebased.notify, inputs.notify)
  assert.deepEqual(transfersSaveBody(["transfer", "notify"], READ_OTHER, rebased, null), { notify: [] })
  assert.deepEqual(transfersReview(["transfer", "notify"], READ_OTHER, rebased), [
    {
      old: { row: "notify", choice: "these", entries: ["192.0.2.53:53"] },
      new: { row: "notify", choice: "nobody", entries: [] },
    },
  ])
})

test("after a 409, a setting that the user changed keeps the inputs, and the review shows the new read", () => {
  const other: ReplicationRow = { transfer: { allow: RULES }, notify: [], notify_key: null, primary_key: null }
  const inputs = { ...transfersInputs(READ_RULES), notify: { choice: "these" as const, servers: "192.0.2.54" } }
  const rebased = transfersRebase(READ_RULES, other, inputs)
  assert.deepEqual(rebased, inputs)
  assert.deepEqual(transfersReview(["transfer", "notify"], other, rebased), [
    {
      old: { row: "notify", choice: "nobody", entries: [] },
      new: { row: "notify", choice: "these", entries: ["192.0.2.54"] },
    },
  ])
  // A read with no change of the other user keeps every input.
  assert.deepEqual(transfersRebase(READ_RULES, READ_RULES, inputs), inputs)
})

test("after a 409, a setting that the user changed and changed back takes the new read", () => {
  const other: ReplicationRow = { transfer: { allow: RULES }, notify: [], notify_key: null, primary_key: null }
  // The user typed a server, then took it out again.
  const inputs = { ...transfersInputs(READ_RULES), notify: { choice: "these" as const, servers: "192.0.2.53:53\n" } }
  const rebased = transfersRebase(READ_RULES, other, inputs)
  assert.deepEqual(rebased, transfersInputs(other))
  assert.deepEqual(transfersSaveBody(["transfer", "notify"], other, rebased, null), {})
})

test("transfersSaveBody holds only the rows of the drawer", () => {
  const both = {
    transfer: { choice: "nobody" as const, rules: [EMPTY_RULE] },
    notify: { choice: "nobody" as const, servers: "" },
  }
  assert.deepEqual(transfersSaveBody(["notify"], READ_RULES, both, null), { notify: [] })
  assert.deepEqual(transfersSaveBody(["transfer", "notify"], READ_RULES, both, null), {
    "transfer.allow": [],
    notify: [],
  })
})

test("after an unknown outcome, transfersSaveBody sends the same body, also to a read that holds it", () => {
  const sent = { notify: [] }
  const holds: ReplicationRow = { transfer: { allow: RULES }, notify: [], notify_key: null, primary_key: null }
  const inputs = { ...transfersInputs(READ_RULES), notify: { choice: "nobody" as const, servers: "" } }
  assert.deepEqual(transfersSaveBody(["transfer", "notify"], holds, inputs, null), {})
  assert.deepEqual(transfersSaveBody(["transfer", "notify"], holds, inputs, sent), sent)
})

test("transfersEdited: a change of the choice is a change", () => {
  assert.equal(transfersEdited(READ_RULES, transfersInputs(READ_RULES)), false)
  assert.equal(transfersEdited(READ_RULES, choose(READ_RULES, "nobody", "these")), true)
  assert.equal(transfersEdited(READ_RULES, choose(READ_RULES, "these", "dns")), true)
  // "Only these rules" with every rule removed sends what "Nobody" sends, and
  // is still a change, which transfersErrors refuses.
  const removed = { ...transfersInputs(READ_NOBODY), transfer: { choice: "these" as const, rules: [] } }
  assert.equal(transfersEdited(READ_NOBODY, removed), true)
  assert.equal(
    transfersEdited(READ_RULES, these(["192.0.2.53\n2001:db8::53", "203.0.113.0/24"], "192.0.2.53:53")),
    true,
  )
})

test("transfersEdited: a change that the user takes back is none", () => {
  const typed = these(["192.0.2.53\n2001:db8::53", "198.51.100.0/28\n203.0.113.9"], "192.0.2.53:53")
  assert.equal(transfersEdited(READ_RULES, typed), true)
  const back = these(["192.0.2.53\n2001:db8::53", "198.51.100.0/28"], "192.0.2.53:53")
  assert.equal(transfersEdited(READ_RULES, back), false)
  assert.equal(transfersEdited(READ_RULES, choose(READ_RULES, "these", "these")), false)
})

test("transfersEdited: text typed under a choice that does not show is none", () => {
  const typed: TransfersInputs = {
    transfer: { choice: "dns", rules: [{ networks: "203.0.113.7", keys: "", pins: "", encrypted: false, others: {} }] },
    notify: { choice: "dns", servers: "203.0.113.7" },
  }
  assert.equal(transfersEdited(READ_DNS, typed), false)
  assert.deepEqual(transfersBody(READ_DNS, typed), {})
  const nobody = {
    transfer: { ...typed.transfer, choice: "nobody" as const },
    notify: { ...typed.notify, choice: "nobody" as const },
  }
  assert.equal(transfersEdited(READ_NOBODY, nobody), false)
})

function problem(status: number, type: string, parts: Partial<Problem> = {}): Problem {
  return { type, title: "Refused", status, ...parts }
}

const APPLIED: Applied = { command: "api:1", revision: 45, warnings: [] }

test("transfersStep: a save closes the drawer with the toast that links to the revision", () => {
  assert.deepEqual(transfersStep({ kind: "saved", answer: APPLIED }, "home.arpa"), {
    kind: "close",
    notice: {
      kind: "saved",
      phrase: { key: "zones.transfers.saved", values: { name: "home.arpa", revision: 45 } },
      revision: 45,
    },
    leave: false,
  })
})

test("transfersStep: a 409 stale-revision stays on the form with the line of the move", () => {
  const stale = problem(409, "/problems/stale-revision", { current_revision: 46 })
  assert.deepEqual(transfersStep({ kind: "conflict", problem: stale }, "home.arpa"), { kind: "moved", revision: 46 })
  const bare = problem(409, "/problems/stale-revision")
  assert.deepEqual(transfersStep({ kind: "conflict", problem: bare }, "home.arpa"), { kind: "moved", revision: null })
})

test("transfersStep: a 409 zone-frozen closes with the failed toast Thaw the zone first", () => {
  const frozen = problem(409, "/problems/zone-frozen")
  assert.deepEqual(transfersStep({ kind: "failed", problem: frozen }, "home.arpa"), {
    kind: "close",
    notice: { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
    leave: false,
  })
})

test("transfersStep: a 404 closes with the toast of a zone that is gone, and goes to the list", () => {
  const gone = problem(404, "/problems/not-found")
  assert.deepEqual(transfersStep({ kind: "failed", problem: gone }, "home.arpa"), {
    kind: "close",
    notice: { kind: "info", phrase: { key: "zones.gone", values: { name: "home.arpa" } } },
    leave: true,
  })
})

test("transfersStep: a 422 with transfer.allow[1].from gives rule 2", () => {
  const refusal = problem(422, "/problems/invalid-setting", { setting: "transfer.allow[1].from" })
  assert.deepEqual(transfersStep({ kind: "refused", problem: refusal, replay: false }, "home.arpa"), {
    kind: "form",
    problem: refusal,
    place: { kind: "rule", index: 1 },
  })
  const deeper = problem(422, "/problems/invalid-setting", { setting: "transfer.allow[0].from[3]" })
  const step = transfersStep({ kind: "refused", problem: deeper, replay: false }, "home.arpa")
  assert.deepEqual(step.kind === "form" && step.place, { kind: "rule", index: 0 })
})

test("transfersStep: a 422 with notify or notify[i] shows under the servers", () => {
  for (const setting of ["notify", "notify[2]"]) {
    const refusal = problem(422, "/problems/invalid-setting", { setting })
    assert.deepEqual(
      transfersStep({ kind: "refused", problem: refusal, replay: false }, "home.arpa"),
      { kind: "form", problem: refusal, place: { kind: "servers" } },
      setting,
    )
  }
})

test("transfersStep: another 422, a replay, a 400 and a 403 show above the fields", () => {
  const above = (outcome: SentOutcome<Applied>, label: string) => {
    const step = transfersStep(outcome, "home.arpa")
    assert.deepEqual(step.kind === "form" && step.place, { kind: "above" }, label)
  }
  for (const setting of [undefined, "transfer.allow", "default_ttl", "notifyx", "notify.port"]) {
    const refusal = problem(422, "/problems/invalid-setting", setting === undefined ? {} : { setting })
    above({ kind: "refused", problem: refusal, replay: false }, String(setting))
  }
  const replay = problem(409, "/problems/already-refused", { setting: "transfer.allow[1].from" })
  above({ kind: "refused", problem: replay, replay: true }, "replay")
  above({ kind: "failed", problem: problem(400, "/problems/bad-body") }, "400")
  above({ kind: "failed", problem: problem(403, "/problems/forbidden") }, "403")
})

test("transfersStep: any other failed keeps the drawer, with the words above the fields", () => {
  for (const status of [0, 408, 409, 429, 500, 503]) {
    const failure = problem(status, status === 409 ? "/problems/zone-state" : "/problems/other")
    assert.deepEqual(
      transfersStep({ kind: "failed", problem: failure }, "home.arpa"),
      { kind: "form", problem: failure, place: { kind: "above" } },
      String(status),
    )
  }
})

test("transfersStep: unknown stays with the line of a form, and aborted shows nothing", () => {
  const lost = problem(0, "console/network")
  assert.deepEqual(transfersStep({ kind: "unknown", problem: lost }, "home.arpa"), { kind: "unknown", problem: lost })
  assert.deepEqual(transfersStep({ kind: "aborted" }, "home.arpa"), { kind: "aborted" })
})

test("each key that transfersStep gives has a text", () => {
  const outcomes: SentOutcome<Applied>[] = [
    { kind: "saved", answer: APPLIED },
    { kind: "failed", problem: problem(409, "/problems/zone-frozen") },
    { kind: "failed", problem: problem(404, "/problems/not-found") },
  ]
  for (const outcome of outcomes) {
    const step = transfersStep(outcome, "home.arpa")
    assert.ok(step.kind === "close" && step.notice.kind !== "failed")
    assert.equal(typeof english(step.notice.phrase.key), "string", step.notice.phrase.key)
  }
})

const BODY: TransfersBody = { notify: [] }

test("transfersPendingAfter: after a 409 zone-frozen, the same body takes a new key", () => {
  const pending = { key: "first", body: BODY }
  const frozen = problem(409, "/problems/zone-frozen")
  const after = transfersPendingAfter({ kind: "failed", problem: frozen }, pending)
  assert.equal(after, null)
})

test("transfersPendingAfter: after unknown, aborted and a 503, the key stays", () => {
  const pending = { key: "first", body: BODY }
  const outcomes: SentOutcome<Applied>[] = [
    { kind: "unknown", problem: problem(0, "console/network") },
    { kind: "aborted" },
    { kind: "failed", problem: problem(503, "/problems/busy") },
    { kind: "failed", problem: problem(503, "/problems/recovery-owed") },
    { kind: "failed", problem: problem(0, "console/network") },
    { kind: "failed", problem: problem(408, "/problems/body-too-slow") },
    { kind: "failed", problem: problem(429, "/problems/too-many-attempts") },
  ]
  for (const outcome of outcomes) {
    const after = transfersPendingAfter(outcome, pending)
    assert.equal(after, pending, JSON.stringify(outcome))
    assert.equal(keyFor(after, BODY), "first")
  }
})

test("transfersPendingAfter: every other outcome takes a new key", () => {
  const pending = { key: "first", body: BODY }
  const outcomes: SentOutcome<Applied>[] = [
    { kind: "saved", answer: APPLIED },
    { kind: "conflict", problem: problem(409, "/problems/stale-revision") },
    { kind: "refused", problem: problem(422, "/problems/invalid-setting"), replay: false },
    { kind: "refused", problem: problem(409, "/problems/already-refused"), replay: true },
    { kind: "failed", problem: problem(404, "/problems/not-found") },
    { kind: "failed", problem: problem(400, "/problems/bad-body") },
    { kind: "failed", problem: problem(500, "/problems/internal") },
  ]
  for (const outcome of outcomes) assert.equal(transfersPendingAfter(outcome, pending), null, JSON.stringify(outcome))
})

// The rules that name TSIG keys: a rule names its networks, its keys or both. GET
// /api/zones/{id} leaves `from` out where the rule names no network, and GET /api/server gives it
// as null. The drawer edits the keys as it edits the networks, and a rule needs one of them.
const KEY_ONLY: ReplicationRow = {
  transfer: { allow: [{ key: ["xfr.example"], encrypted: false }] },
  notify: null,
  notify_key: null,
  primary_key: null,
}
const BOTH: ReplicationRow = {
  transfer: { allow: [{ from: ["192.0.2.53"], key: ["a.example", "b.example"], encrypted: false }] },
  notify: null,
  notify_key: null,
  primary_key: null,
}
const keyWords = (keys: string, count: number) => [{ key: "settings.table.ruleKey", values: { keys, count } }]

// The inputs of a read with its first rule changed.
function withRule(read: ReplicationRow, change: Partial<TransfersInputs["transfer"]["rules"][number]>) {
  const inputs = transfersInputs(read)
  const [first, ...rest] = inputs.transfer.rules
  return { ...inputs, transfer: { choice: "these" as const, rules: [{ ...first!, ...change }, ...rest] } }
}

test("a rule of the zone with a key and no network shows its key, and opens with it in Keys", () => {
  assert.deepEqual(transfersLines(["transfer"], KEY_ONLY), [
    { row: "transfer", choice: "these", entries: [keyWords("xfr.example", 1)] },
  ])
  const inputs = transfersInputs(KEY_ONLY)
  assert.deepEqual(inputs.transfer.rules, [
    { networks: "", keys: "xfr.example", pins: "", encrypted: false, others: {} },
  ])
  // No network is no error where the rule holds a key, and the drawer opens with no change.
  assert.deepEqual(transfersErrors(inputs, transfersLimits(fixture)), {})
  assert.deepEqual(transfersBody(KEY_ONLY, inputs), {})
  assert.equal(transfersEdited(KEY_ONLY, inputs), false)
})

test("a save beside a rule of a key alone sends the rule with no from, as the server takes it", () => {
  const inputs = transfersInputs(KEY_ONLY)
  const rules = [
    ...inputs.transfer.rules,
    { networks: "203.0.113.7", keys: "", pins: "", encrypted: false, others: {} },
  ]
  const next = { ...inputs, transfer: { choice: "these" as const, rules } }
  const body = transfersSaveBody(["transfer", "notify"], KEY_ONLY, next, null)
  assert.deepEqual(body, { "transfer.allow": [{ key: ["xfr.example"] }, { from: ["203.0.113.7"] }] })
  // The server refuses `from: []` with 422 (transfer.allow[0].from), so the rule holds no `from`,
  // and a rule of networks alone holds no `key`.
  assert.equal(Object.hasOwn(body["transfer.allow"]![0]!, "from"), false)
  assert.equal(Object.hasOwn(body["transfer.allow"]![1]!, "key"), false)
  assert.deepEqual(transfersReview(["transfer"], KEY_ONLY, next), [
    {
      old: { row: "transfer", choice: "these", entries: [keyWords("xfr.example", 1)] },
      new: { row: "transfer", choice: "these", entries: [keyWords("xfr.example", 1), fromWords("203.0.113.7")] },
    },
  ])
})

test("a key added to a rule of networks goes in the body with its networks", () => {
  const next = withRule(READ_RULES, { keys: " xfr.example \n\n b.example " })
  assert.equal(transfersEdited(READ_RULES, next), true)
  assert.deepEqual(transfersBody(READ_RULES, next), {
    "transfer.allow": [
      { from: ["192.0.2.53", "2001:db8::53"], key: ["xfr.example", "b.example"] },
      { from: ["198.51.100.0/28"] },
    ],
  })
  assert.deepEqual(transfersReview(["transfer"], READ_RULES, next)[0]?.new.entries, [
    [
      { key: "settings.table.ruleFrom", values: { networks: "192.0.2.53, 2001:db8::53" } },
      { key: "settings.table.ruleAndKey", values: { keys: "xfr.example, b.example", count: 2 } },
    ],
    fromWords("198.51.100.0/28"),
  ])
})

test("a key changed in a rule replaces the keys of the rule", () => {
  assert.deepEqual(transfersBody(KEY_ONLY, withRule(KEY_ONLY, { keys: "other.example" })), {
    "transfer.allow": [{ key: ["other.example"] }],
  })
  assert.deepEqual(transfersBody(BOTH, withRule(BOTH, { keys: "a.example" })), {
    "transfer.allow": [{ from: ["192.0.2.53"], key: ["a.example"] }],
  })
})

test("a key removed from a rule with networks leaves no key in the body", () => {
  const body = transfersBody(BOTH, withRule(BOTH, { keys: " \n " }))
  assert.deepEqual(body, { "transfer.allow": [{ from: ["192.0.2.53"] }] })
  assert.equal(Object.hasOwn(body["transfer.allow"]![0]!, "key"), false)
  assert.deepEqual(transfersReview(["transfer"], BOTH, withRule(BOTH, { keys: "" }))[0]?.new.entries, [
    fromWords("192.0.2.53"),
  ])
})

test("a rule with networks and keys shows both, and keeps its keys through a change of its networks", () => {
  const both = [
    { key: "settings.table.ruleFrom", values: { networks: "192.0.2.53" } },
    { key: "settings.table.ruleAndKey", values: { keys: "a.example, b.example", count: 2 } },
  ]
  assert.deepEqual(transfersLines(["transfer"], BOTH), [{ row: "transfer", choice: "these", entries: [both] }])
  const inputs = transfersInputs(BOTH)
  assert.deepEqual(inputs.transfer.rules, [
    { networks: "192.0.2.53", keys: "a.example\nb.example", pins: "", encrypted: false, others: {} },
  ])
  assert.deepEqual(transfersBody(BOTH, inputs), {})
  assert.deepEqual(transfersSaveBody(["transfer"], BOTH, withRule(BOTH, { networks: "192.0.2.54" }), null), {
    "transfer.allow": [{ from: ["192.0.2.54"], key: ["a.example", "b.example"] }],
  })
  // With its networks taken out, the rule of its keys alone sends no from.
  const keysAlone = withRule(BOTH, { networks: " \n " })
  assert.deepEqual(transfersSaveBody(["transfer"], BOTH, keysAlone, null), {
    "transfer.allow": [{ key: ["a.example", "b.example"] }],
  })
  assert.deepEqual(transfersErrors(keysAlone, transfersLimits(fixture)), {})
  assert.deepEqual(transfersReview(["transfer"], BOTH, keysAlone)[0]?.new.entries, [
    keyWords("a.example, b.example", 2),
  ])
})

test("a rule of the DNS settings with from null and a key shows its key", () => {
  const settings = {
    zones: {
      transfer: {
        allow: [
          { from: null, key: ["xfr.example"] },
          { from: ["192.0.2.53"], key: null },
        ],
      },
    },
  } as unknown as ServerSettings
  const entries = [keyWords("xfr.example", 1), fromWords("192.0.2.53")]
  assert.deepEqual(dnsEntries("transfer", settings), entries)
  assert.deepEqual(dnsView("transfer", { data: { settings }, error: null }), { kind: "entries", entries })
  // The zone takes those rules with no change.
  const inherited: ReplicationRow = { transfer: null, notify: null, notify_key: null, primary_key: null }
  assert.deepEqual(transfersBody(inherited, transfersInputs(inherited)), {})
})

test("a rule with no network and no key asks for one, and 9 keys pass the limit of 8", () => {
  const limits = transfersLimits(fixture)
  const empty = withRule(KEY_ONLY, { keys: " \n " })
  assert.deepEqual(transfersErrors(empty, limits), { "rules.0": { key: "zones.transfers.noNetwork", values: {} } })
  const nine = withRule(KEY_ONLY, { keys: lines(9, (index) => `k${index}.example`) })
  assert.deepEqual(transfersErrors(nine, limits), {
    "rules.0.keys": { key: "zones.transfers.tooManyKeys", values: { count: 8 } },
  })
  assert.deepEqual(transfersErrors(withRule(KEY_ONLY, { keys: lines(8, (index) => `k${index}.example`) }), limits), {})
  assert.deepEqual(transfersErrors(nine, {}), {})
})

test("transfersStep: a 422 with transfer.allow[i].key shows under the Keys of rule i", () => {
  const refused = (setting: string): SentOutcome<Applied> => ({
    kind: "refused",
    problem: problem(422, "/problems/invalid-configuration", { setting }),
    replay: false,
  })
  for (const setting of ["transfer.allow[1].key", "transfer.allow[1].key[0]"]) {
    const step = transfersStep(refused(setting), "home.arpa")
    assert.deepEqual(step.kind === "form" ? step.place : null, { kind: "keys", index: 1 }, setting)
  }
  const step = transfersStep(refused("transfer.allow[1]"), "home.arpa")
  assert.deepEqual(step.kind === "form" ? step.place : null, { kind: "rule", index: 1 })
})

// The rules of pins and of TLS or QUIC. GET /api/zones/{id} leaves `client_certificate` out where
// the rule names no pin, and always says `encrypted`. A rule of pins alone is a rule.
const PIN = "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="
const OTHER_PIN = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
const PINS_ONLY: ReplicationRow = {
  transfer: { allow: [{ client_certificate: [PIN, OTHER_PIN], encrypted: false }] },
  notify: null,
  notify_key: null,
  primary_key: null,
}
const SECURED: ReplicationRow = {
  transfer: {
    allow: [{ from: ["192.0.2.53"], key: ["xfr.example"], client_certificate: [PIN], encrypted: true }],
  },
  notify: null,
  notify_key: null,
  primary_key: null,
}

test("a rule of pins alone shows its pins, opens with them, and sends no from", () => {
  assert.deepEqual(transfersLines(["transfer"], PINS_ONLY), [
    {
      row: "transfer",
      choice: "these",
      entries: [[{ key: "settings.table.rulePin", values: { pins: `${PIN}, ${OTHER_PIN}`, count: 2 } }]],
    },
  ])
  const inputs = transfersInputs(PINS_ONLY)
  assert.deepEqual(inputs.transfer.rules, [
    { networks: "", keys: "", pins: `${PIN}\n${OTHER_PIN}`, encrypted: false, others: {} },
  ])
  assert.deepEqual(transfersErrors(inputs, transfersLimits(fixture)), {})
  assert.deepEqual(transfersBody(PINS_ONLY, inputs), {})
  assert.equal(transfersEdited(PINS_ONLY, inputs), false)
  // One pin taken out sends the rule of the other pin alone: no from, no key, no encrypted.
  const one = withRule(PINS_ONLY, { pins: ` ${OTHER_PIN} \n\n` })
  assert.deepEqual(transfersSaveBody(["transfer"], PINS_ONLY, one, null), {
    "transfer.allow": [{ client_certificate: [OTHER_PIN] }],
  })
  // A new rule of pins alone, beside a rule of networks.
  const added = { ...EMPTY_RULE, pins: PIN }
  const next = { ...inputs, transfer: { choice: "these" as const, rules: [...inputs.transfer.rules, added] } }
  assert.deepEqual(transfersBody(PINS_ONLY, next)["transfer.allow"]?.[1], { client_certificate: [PIN] })
})

test("a rule with networks, a key, a pin and TLS or QUIC shows each, and keeps each through a change", () => {
  assert.deepEqual(transfersLines(["transfer"], SECURED)[0]?.entries, [
    [
      { key: "settings.table.ruleFrom", values: { networks: "192.0.2.53" } },
      { key: "settings.table.ruleAndKey", values: { keys: "xfr.example", count: 1 } },
      { key: "settings.table.ruleAndPin", values: { pins: PIN, count: 1 } },
      { key: "settings.table.ruleEncrypted", values: {} },
    ],
  ])
  const inputs = transfersInputs(SECURED)
  assert.deepEqual(inputs.transfer.rules, [
    { networks: "192.0.2.53", keys: "xfr.example", pins: PIN, encrypted: true, others: {} },
  ])
  assert.deepEqual(transfersBody(SECURED, inputs), {})
  assert.deepEqual(transfersSaveBody(["transfer"], SECURED, withRule(SECURED, { networks: "192.0.2.54" }), null), {
    "transfer.allow": [{ from: ["192.0.2.54"], key: ["xfr.example"], client_certificate: [PIN], encrypted: true }],
  })
})

test("the switch of TLS or QUIC is a change, sends true, and leaves encrypted out when it is off", () => {
  const on = withRule(READ_RULES, { encrypted: true })
  assert.equal(transfersEdited(READ_RULES, on), true)
  assert.deepEqual(transfersBody(READ_RULES, on), {
    "transfer.allow": [{ from: ["192.0.2.53", "2001:db8::53"], encrypted: true }, { from: ["198.51.100.0/28"] }],
  })
  const review = transfersReview(["transfer"], READ_RULES, on)[0]
  assert.deepEqual(review?.new.entries[0], [
    ...fromWords("192.0.2.53, 2001:db8::53"),
    { key: "settings.table.ruleEncrypted", values: {} },
  ])
  assert.deepEqual(review?.old.entries[0], fromWords("192.0.2.53, 2001:db8::53"))
  // Off again is no change, and off on an encrypted rule sends no encrypted.
  assert.equal(transfersEdited(READ_RULES, withRule(READ_RULES, { encrypted: false })), false)
  assert.deepEqual(transfersBody(SECURED, withRule(SECURED, { encrypted: false })), {
    "transfer.allow": [{ from: ["192.0.2.53"], key: ["xfr.example"], client_certificate: [PIN] }],
  })
})

test("transfersErrors: the switch of TLS or QUIC is no rule alone, and 9 pins pass the limit of 8", () => {
  const limits = transfersLimits(fixture)
  assert.deepEqual(transfersErrors(withRule(KEY_ONLY, { keys: "", encrypted: true }), limits), {
    "rules.0": { key: "zones.transfers.noNetwork", values: {} },
  })
  const pins = (count: number) => lines(count, (index) => String(index))
  assert.deepEqual(transfersErrors(withRule(PINS_ONLY, { pins: pins(9) }), limits), {
    "rules.0.pins": { key: "zones.transfers.tooManyPins", values: { count: 8 } },
  })
  assert.deepEqual(transfersErrors(withRule(PINS_ONLY, { pins: pins(8) }), limits), {})
  assert.deepEqual(transfersErrors(withRule(PINS_ONLY, { pins: pins(9) }), {}), {})
})

test("transfersStep: a 422 with transfer.allow[i].client_certificate shows under the pins of rule i", () => {
  const refused = (setting: string): SentOutcome<Applied> => ({
    kind: "refused",
    problem: problem(422, "/problems/invalid-configuration", { setting }),
    replay: false,
  })
  for (const setting of ["transfer.allow[1].client_certificate", "transfer.allow[1].client_certificate[1]"]) {
    const step = transfersStep(refused(setting), "home.arpa")
    assert.deepEqual(step.kind === "form" ? step.place : null, { kind: "pins", index: 1 }, setting)
  }
  const step = transfersStep(refused("transfer.allow[0].encrypted"), "home.arpa")
  assert.deepEqual(step.kind === "form" ? step.place : null, { kind: "rule", index: 0 })
})

test("each key of the words of a rule and of its checks is a row of ZONE_TRANSFERS_WORDS", () => {
  const table = new Map(ZONE_TRANSFERS_WORDS)
  const settings = {
    zones: {
      transfer: {
        allow: [
          { from: ["192.0.2.53"] },
          { key: ["a.example"] },
          { key: ["a.example", "b.example"] },
          ...BOTH.transfer!.allow,
          { client_certificate: [PIN] },
          { client_certificate: [PIN, OTHER_PIN] },
          { from: ["192.0.2.53"], client_certificate: [PIN], encrypted: true },
          { from: ["192.0.2.53"], client_certificate: [PIN, OTHER_PIN] },
        ],
      },
    },
  } as unknown as ServerSettings
  const phrases = dnsEntries("transfer", settings).flatMap((entry) => (typeof entry === "string" ? [] : entry))
  const checks = Object.values(
    transfersErrors(withRule(KEY_ONLY, { keys: lines(9, String), pins: lines(9, String) }), { keys: 8, pins: 8 }),
  )
  const one = Object.values(transfersErrors(withRule(KEY_ONLY, { keys: "a\nb", pins: "a\nb" }), { keys: 1, pins: 1 }))
  for (const { key, values } of [...phrases, ...checks, ...one]) {
    const plural = typeof values.count === "number" && values.count === 1 ? `${key}_one` : key
    assert.equal(table.get(plural), english(plural), plural)
    assert.equal(typeof table.get(plural), "string", plural)
  }
})

test("a refusal of a check has the place of the same refusal of a save, and each place has its row", () => {
  const refusal = (setting: string | undefined, status = 422): Problem => ({ type: "x", title: "x", status, setting })
  const place = (setting: string | undefined, status?: number) => transfersPlace(refusal(setting, status))
  assert.deepEqual(place("transfer.allow[1].from"), { kind: "rule", index: 1 })
  assert.deepEqual(place("transfer.allow[0].key[0]"), { kind: "keys", index: 0 })
  assert.deepEqual(place("notify[2]"), { kind: "servers" })
  assert.deepEqual(place(undefined), { kind: "above" })
  // A 409 of the zone names no value of the form.
  assert.deepEqual(place("notify[2]", 409), { kind: "above" })
  assert.deepEqual(
    [place("transfer.allow[1]"), place("transfer.allow[1].client_certificate[0]"), place("notify"), place("other")].map(
      rowOfPlace,
    ),
    ["transfer", "transfer", "notify", null],
  )
})

test("a newer read clashes where it holds another value for a list that the user changed", () => {
  const opened: ReplicationRow = {
    transfer: { allow: RULES },
    notify: ["192.0.2.53:53"],
    notify_key: null,
    primary_key: null,
  }
  const inputs = transfersInputs(opened)
  const lessRules = { ...inputs, transfer: { ...inputs.transfer, rules: inputs.transfer.rules.slice(1) } }
  const otherRules = { ...opened, transfer: { allow: RULES.slice(0, 1) } }
  const otherNotify = { ...opened, notify: ["192.0.2.54:53"] }
  assert.equal(transfersClash(opened, otherRules, lessRules), true)
  assert.equal(transfersClash(opened, otherNotify, lessRules), false)
  assert.equal(transfersClash(opened, structuredClone(opened), lessRules), false)
  // Another change that brought the value of the user leaves nothing to write over.
  assert.equal(transfersClash(opened, { ...opened, transfer: { allow: RULES.slice(1) } }, lessRules), false)
  const nobody = { ...inputs, notify: { ...inputs.notify, choice: "nobody" as const } }
  assert.equal(transfersClash(opened, otherNotify, nobody), true)
  assert.equal(transfersClash(opened, otherRules, nobody), false)
  assert.equal(transfersClash(opened, otherRules, inputs), false)
})
