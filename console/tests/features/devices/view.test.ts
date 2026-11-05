import assert from "node:assert/strict"
import { test } from "node:test"

import type { DevicePolicy } from "../../../lib/api/devices.ts"
import type { BlockingSettings } from "../../../lib/api/settings.ts"
import { groupEdited, groupInputs, groupOf } from "../../../features/devices/entries.ts"
import {
  aboutRules,
  BUILT_IN,
  BUILT_IN_ENTRY,
  DEVICE_LISTS,
  deviceRows,
  devicesOf,
  formStep,
  groupChoices,
  groupRemoval,
  groupRowId,
  groupRows,
  isUnnamed,
  patternsNaming,
  questionPatterns,
  refusedRowId,
  removes,
  takenNames,
  undoAllowed,
} from "../../../features/devices/view.ts"
import { keyMaker } from "../../../lib/drafts/list-changes.ts"
import {
  addEntry,
  afterListsSave,
  draftOf as listOf,
  editEntry,
  entryChanges,
  initialLists,
  type ListsState,
  refusalAbove,
  removeEntry,
  startListsSave,
  undoRemove,
  waitingLists,
  withListsRead,
} from "../../../lib/drafts/lists-draft.ts"
import { listsOfRead } from "../../../lib/drafts/lists-read.ts"
import { laterWord } from "../../helpers.ts"

type Group = DevicePolicy["groups"][number]

function group(parts: Partial<Group> = {}): Group {
  return {
    name: "default",
    sources: "all",
    resolved_sources: ["hagezi-pro", "oisd"],
    blocking: true,
    blocks: 0,
    allows: 0,
    ...parts,
  }
}

const POLICY: DevicePolicy = {
  clients: [
    { name: "default", group: "default", addresses: [], subnets: [], arrived_on: [] },
    { name: "kids-tablet", group: "kids", addresses: ["192.168.1.20"], subnets: [], arrived_on: [] },
    { name: "laptop", group: "default", addresses: ["2001:db8::7"], subnets: ["192.168.20.0/24"], arrived_on: [] },
    { name: "iot", group: "default", addresses: [], subnets: [], arrived_on: ["10.0.5.53"] },
  ],
  file: {
    client: [
      { name: "kids-tablet", group: "kids", addresses: ["192.168.1.20"], subnets: null, arrived_on: null },
      { name: "laptop", group: null, addresses: ["2001:DB8::7"], subnets: ["192.168.20.0/24"], arrived_on: null },
      { name: "iot", group: null, addresses: null, subnets: null, arrived_on: ["10.0.5.53"] },
    ],
    group: [
      {
        name: "kids",
        sources: ["hagezi-pro"],
        blocking: null,
        allow: ["school.example"],
        block: ["games.example", "video.example"],
        mode: "nxdomain",
        block_v4: null,
        block_v6: null,
        cname_blocking: true,
        canary: null,
        private_relay: "block",
      },
    ],
  },
  groups: [
    group(),
    group({
      name: "kids",
      sources: "named",
      resolved_sources: ["hagezi-pro"],
      blocks: 2,
      allows: 1,
      mode: "nxdomain",
      cname_blocking: true,
      private_relay: "block",
    }),
  ],
}

// The draft of a read, with the keys d-1, d-2, and so on, in the order of
// the file: the devices first, then the groups.
function draftOf(policy: DevicePolicy): ListsState {
  const read = listsOfRead(DEVICE_LISTS, policy.file as Readonly<Record<string, unknown>>)
  return withListsRead(initialLists(DEVICE_LISTS, "clients"), read, '"7.0123"', keyMaker("d")).state
}

const DRAFT = draftOf(POLICY)

function policyOf(groups: Group[], file: DevicePolicy["file"] = {}): DevicePolicy {
  return { clients: [{ name: "default", group: "default", addresses: [], subnets: [], arrived_on: [] }], file, groups }
}

function onlyGroup(parts: Partial<Group>) {
  const policy = policyOf([group(parts)])
  const row = groupRows(draftOf(policy), policy)[0]
  assert.ok(row)
  return row
}

// The row of one group of the file, after the read.
function fileGroup(entry: Record<string, unknown>, read: Partial<Group> = {}) {
  const policy = policyOf([group(), group({ name: "g", ...read })], {
    group: [{ name: "g", sources: "all", ...entry }],
  })
  const row = groupRows(draftOf(policy), policy)[1]
  assert.ok(row)
  return row
}

test("the two lists of clients.toml are never reordered, and a group keeps its name", () => {
  assert.deepEqual(
    DEVICE_LISTS.map((spec) => [spec.name, spec.moves, spec.id]),
    [
      ["client", false, undefined],
      ["group", false, "name"],
    ],
  )
  assert.equal(DEVICE_LISTS[0]?.nameOf({ name: "laptop" }), "laptop")
})

test("deviceRows keeps the order of the file and puts every other device last", () => {
  const rows = deviceRows(DRAFT, POLICY)
  assert.deepEqual(
    rows.map((row) => (row.kind === "named" ? [row.key, row.name, row.group, row.mark] : [row.kind, row.group])),
    [
      ["d-1", "kids-tablet", "kids", null],
      ["d-2", "laptop", "default", null],
      ["d-3", "iot", "default", null],
      ["every-other", "default"],
    ],
  )
})

test("deviceRows gives the addresses, the subnets and the listening addresses of the file", () => {
  const [, laptop, iot] = deviceRows(DRAFT, POLICY)
  assert.ok(laptop?.kind === "named" && iot?.kind === "named")
  assert.deepEqual(laptop.subnets, ["192.168.20.0/24"])
  assert.deepEqual(laptop.arrivedOn, [])
  assert.deepEqual(iot.addresses, [])
  assert.deepEqual(iot.arrivedOn, ["10.0.5.53"])
})

test("each address that the read holds links to its queries, in the form of the read", () => {
  const [tablet, laptop] = deviceRows(DRAFT, POLICY)
  assert.ok(tablet?.kind === "named" && laptop?.kind === "named")
  assert.deepEqual(tablet.addresses, [{ value: "192.168.1.20", link: "192.168.1.20" }])
  assert.deepEqual(laptop.addresses, [{ value: "2001:DB8::7", link: "2001:db8::7" }])
})

test("an address that the file writes in another form links to the form of the read", () => {
  const policy: DevicePolicy = {
    ...POLICY,
    file: {
      client: [{ name: "laptop", group: null, addresses: ["2001:0DB8:0:0::7"], subnets: null, arrived_on: null }],
    },
  }
  const [laptop] = deviceRows(draftOf(policy), policy)
  assert.ok(laptop?.kind === "named")
  assert.deepEqual(laptop.addresses, [{ value: "2001:0DB8:0:0::7", link: "2001:db8::7" }])
})

test("a new or changed device has no link until the save, and a removed one keeps its links", () => {
  const next = keyMaker("n")
  let draft = addEntry(DRAFT, "client", { name: "phone", addresses: ["192.168.1.40"] }, next)
  draft = editEntry(draft, "client", "d-1", {
    name: "kids-tablet",
    group: "kids",
    addresses: ["192.168.1.20", "192.168.1.21"],
  })
  draft = removeEntry(draft, "client", "d-2")
  const rows = deviceRows(draft, POLICY)
  const named = rows.flatMap((row) => (row.kind === "named" ? [row] : []))
  assert.deepEqual(
    named.map((row) => [row.name, row.mark, row.addresses.map((address) => address.link)]),
    [
      ["kids-tablet", "changed", [null, null]],
      ["laptop", "removed", ["2001:db8::7"]],
      ["iot", null, []],
      ["phone", "new", [null]],
    ],
  )
})

test("an address that the read does not hold for the device has no link", () => {
  const policy = { ...POLICY, clients: POLICY.clients.filter((client) => client.name !== "kids-tablet") }
  const [tablet] = deviceRows(draftOf(policy), policy)
  assert.ok(tablet?.kind === "named")
  assert.deepEqual(tablet.addresses, [{ value: "192.168.1.20", link: null }])
})

test("groupRows gives default first, then the groups of the file, with the count of devices of the draft", () => {
  const rows = groupRows(DRAFT, POLICY)
  assert.deepEqual(
    rows.map((row) => [row.name, row.key, row.devices]),
    [
      ["default", null, 3],
      ["kids", "d-4", 1],
    ],
  )
  const moved = editEntry(DRAFT, "client", "d-2", { name: "laptop", group: "kids", subnets: ["192.168.20.0/24"] })
  assert.deepEqual(
    groupRows(removeEntry(moved, "client", "d-3"), POLICY).map((row) => [row.name, row.devices]),
    [
      ["default", 1],
      ["kids", 2],
    ],
  )
})

test("groupRows takes the built-in policy of the read where the file holds no group default", () => {
  const [builtIn] = groupRows(DRAFT, POLICY)
  assert.deepEqual(builtIn, {
    name: "default",
    key: null,
    mark: null,
    refused: null,
    devices: 3,
    blocking: { key: "devices.blockingOn", values: {}, color: null },
    lists: { label: { key: "devices.allLists", values: {} }, ids: ["hagezi-pro", "oisd"] },
    rules: { key: "devices.noRules", values: {} },
    answer: { mode: { key: "devices.mode.default", values: {} }, addresses: [] },
    also: [],
  })
})

test("groupRows takes the group default of the file, first, where the file holds one", () => {
  const policy = policyOf([group({ blocking: false }), group({ name: "kids" })], {
    group: [
      { name: "kids", sources: "all" },
      { name: "default", sources: ["oisd"], blocking: false },
    ],
  })
  const rows = groupRows(draftOf(policy), policy)
  assert.deepEqual(
    rows.map((row) => [row.name, row.key, row.blocking.key, row.lists.ids]),
    [
      ["default", "d-2", "devices.blockingOff", ["oisd"]],
      ["kids", "d-1", "devices.blockingOn", ["hagezi-pro", "oisd"]],
    ],
  )
})

test("groupRows gives the policy of a group of the file, from the draft", () => {
  const [, kids] = groupRows(DRAFT, POLICY)
  assert.deepEqual(kids, {
    name: "kids",
    key: "d-4",
    mark: null,
    refused: null,
    devices: 1,
    blocking: { key: "devices.blockingOn", values: {}, color: null },
    lists: { label: null, ids: ["hagezi-pro"] },
    rules: { key: "devices.ownRules", values: { blocks: 2, allows: 1 } },
    answer: { mode: { key: "devices.mode.nxdomain", values: {} }, addresses: [] },
    also: [
      { key: "devices.part.cnameOn", values: {} },
      { key: "devices.part.relayBlock", values: {} },
    ],
  })
})

test("groupRows marks a new, a changed and a removed group", () => {
  const next = keyMaker("n")
  let draft = addEntry(DRAFT, "group", { name: "guests", sources: [], blocking: false }, next)
  draft = editEntry(draft, "group", "d-4", { name: "kids", sources: "all", mode: "address", block_v4: "0.0.0.0" })
  const rows = groupRows(draft, POLICY)
  assert.deepEqual(
    rows.map((row) => [row.name, row.mark]),
    [
      ["default", null],
      ["kids", "changed"],
      ["guests", "new"],
    ],
  )
  const [, kids, guests] = rows
  assert.deepEqual(kids?.lists, { label: { key: "devices.allLists", values: {} }, ids: [] }, "the read named lists")
  assert.deepEqual(kids?.answer, { mode: { key: "devices.mode.address", values: {} }, addresses: ["0.0.0.0"] })
  assert.deepEqual(guests?.lists, { label: { key: "devices.noLists", values: {} }, ids: [] })
  assert.deepEqual(guests?.blocking, { key: "devices.blockingOff", values: {}, color: "ochre" })
  const removed = groupRows(removeEntry(DRAFT, "group", "d-4"), POLICY)
  assert.deepEqual(
    removed.map((row) => [row.name, row.mark]),
    [
      ["default", null],
      ["kids", "removed"],
    ],
  )
})

test("groupRows gives the ids of a group on all that the read resolves", () => {
  assert.deepEqual(fileGroup({}, { resolved_sources: ["ours"] }).lists, {
    label: { key: "devices.allLists", values: {} },
    ids: ["ours"],
  })
})

test("groupRows gives the word of the file for sources that it does not know", () => {
  assert.deepEqual(fileGroup({ sources: "some" }, { sources: laterWord("some"), resolved_sources: [] }).lists, {
    label: null,
    ids: ["some"],
  })
})

test("groupRows gives blocking on, and off in ochre", () => {
  assert.deepEqual(onlyGroup({ blocking: true }).blocking, { key: "devices.blockingOn", values: {}, color: null })
  assert.deepEqual(onlyGroup({ blocking: false }).blocking, {
    key: "devices.blockingOff",
    values: {},
    color: "ochre",
  })
  assert.equal(fileGroup({ blocking: null }).blocking.key, "devices.blockingOn")
})

test("groupRows gives the ids of named lists, and no lists for an empty list", () => {
  assert.deepEqual(onlyGroup({ sources: "named", resolved_sources: ["oisd"] }).lists, { label: null, ids: ["oisd"] })
  assert.deepEqual(onlyGroup({ sources: "named", resolved_sources: [] }).lists, {
    label: { key: "devices.noLists", values: {} },
    ids: [],
  })
  assert.deepEqual(onlyGroup({ sources: laterWord("some"), resolved_sources: ["oisd"] }).lists, {
    label: null,
    ids: ["oisd"],
  })
})

test("groupRows gives the own rules of a group, or none", () => {
  assert.deepEqual(onlyGroup({ blocks: 0, allows: 3 }).rules, {
    key: "devices.ownRules",
    values: { blocks: 0, allows: 3 },
  })
  assert.deepEqual(onlyGroup({ blocks: 0, allows: 0 }).rules, { key: "devices.noRules", values: {} })
  assert.deepEqual(fileGroup({ block: ["a.example"], allow: null }).rules, {
    key: "devices.ownRules",
    values: { blocks: 1, allows: 0 },
  })
  assert.deepEqual(fileGroup({ block: [], allow: null }).rules, { key: "devices.noRules", values: {} })
})

test("groupRows gives default as the answer of a group with no mode", () => {
  const empty = { mode: { key: "devices.mode.default", values: {} }, addresses: [] }
  assert.deepEqual(onlyGroup({}).answer, empty)
  assert.deepEqual(onlyGroup({ mode: laterWord(null) }).answer, empty)
  assert.deepEqual(fileGroup({ mode: null }).answer, empty)
})

test("groupRows gives the answer of each mode", () => {
  for (const mode of ["zero", "nodata", "nxdomain"] as const) {
    assert.deepEqual(onlyGroup({ mode, block_v4: "0.0.0.0" }).answer, {
      mode: { key: `devices.mode.${mode}`, values: {} },
      addresses: [],
    })
    assert.deepEqual(fileGroup({ mode, block_v4: "0.0.0.0" }).answer.mode.key, `devices.mode.${mode}`)
  }
})

test("groupRows gives the addresses of the address mode", () => {
  assert.deepEqual(onlyGroup({ mode: "address", block_v4: "192.0.2.1", block_v6: "2001:db8::1" }).answer, {
    mode: { key: "devices.mode.address", values: {} },
    addresses: ["192.0.2.1", "2001:db8::1"],
  })
  assert.deepEqual(fileGroup({ mode: "address", block_v4: null, block_v6: "::" }).answer, {
    mode: { key: "devices.mode.address", values: {} },
    addresses: ["::"],
  })
})

test("groupRows gives the word of the server for a mode that it does not know", () => {
  assert.deepEqual(onlyGroup({ mode: laterWord("refuse") }).answer, {
    mode: { key: "devices.mode.other", values: { mode: "refuse" } },
    addresses: [],
  })
})

test("groupRows names no extra part when the group sets none", () => {
  assert.deepEqual(onlyGroup({}).also, [])
  assert.deepEqual(onlyGroup({ cname_blocking: null, canary: null, private_relay: laterWord(null) }).also, [])
  assert.deepEqual(fileGroup({ cname_blocking: null, canary: null, private_relay: null }).also, [])
})

test("groupRows names each extra part that the group sets, on and off", () => {
  assert.deepEqual(onlyGroup({ cname_blocking: true, canary: true, private_relay: "block" }).also, [
    { key: "devices.part.cnameOn", values: {} },
    { key: "devices.part.canaryOn", values: {} },
    { key: "devices.part.relayBlock", values: {} },
  ])
  assert.deepEqual(fileGroup({ cname_blocking: false, canary: false, private_relay: "allow" }).also, [
    { key: "devices.part.cnameOff", values: {} },
    { key: "devices.part.canaryOff", values: {} },
    { key: "devices.part.relayAllow", values: {} },
  ])
})

test("groupRows gives the word of the server for a Private Relay value that it does not know", () => {
  assert.deepEqual(onlyGroup({ private_relay: laterWord("ask") }).also, [
    { key: "devices.part.relayOther", values: { value: "ask" } },
  ])
})

test("isUnnamed is true when the draft holds no device", () => {
  assert.equal(isUnnamed(draftOf(policyOf([group()]))), true)
  assert.equal(isUnnamed(initialLists(DEVICE_LISTS, "clients")), true)
})

test("isUnnamed is false when the draft holds a device, also one that it removed or added", () => {
  assert.equal(isUnnamed(DRAFT), false)
  const policy = policyOf([group()], { client: [{ name: "laptop", addresses: ["192.168.1.30"] }] })
  assert.equal(isUnnamed(removeEntry(draftOf(policy), "client", "d-1")), false, "the removed row stays until the save")
  assert.equal(isUnnamed(addEntry(draftOf(policyOf([group()])), "client", { name: "iot" }, keyMaker("n"))), false)
})

test("devicesOf gives the devices of the draft in a group, and none for a group that no device is in", () => {
  assert.deepEqual(devicesOf(DRAFT, "kids"), ["kids-tablet"])
  assert.deepEqual(devicesOf(DRAFT, "default"), ["laptop", "iot"])
  assert.deepEqual(devicesOf(DRAFT, "guests"), [])
  assert.deepEqual(devicesOf(removeEntry(DRAFT, "client", "d-1"), "kids"), [], "a removed device is not in the group")
})

test("patternsNaming gives the patterns of blocking.toml that name the group, and none without a read", () => {
  const blocking = {
    regex: [
      { pattern: "^ads\\.", groups: ["kids", "guests"] },
      { pattern: "^track\\.", groups: null },
      { pattern: "^games\\.", groups: ["kids"] },
    ],
  } as BlockingSettings
  assert.deepEqual(patternsNaming(blocking, "kids"), ["^ads\\.", "^games\\."])
  assert.deepEqual(patternsNaming(blocking, "iot"), [])
  assert.deepEqual(patternsNaming({} as BlockingSettings, "kids"), [])
  assert.deepEqual(patternsNaming(null, "kids"), [])
})

test("questionPatterns reads again at each question, and a failed read gives no pattern, also after an older read", () => {
  const blocking = { regex: [{ pattern: "^ads\\.", groups: ["kids"] }] } as BlockingSettings
  assert.deepEqual(questionPatterns({ blocking, fetching: false, failed: false }, "kids"), {
    loading: false,
    patterns: ["^ads\\."],
  })
  assert.deepEqual(
    questionPatterns({ blocking, fetching: true, failed: false }, "kids"),
    { loading: true, patterns: [] },
    "a repeat read shows the gray line, not the patterns of the older read",
  )
  assert.deepEqual(
    questionPatterns({ blocking, fetching: false, failed: true }, "kids"),
    { loading: false, patterns: [] },
    "a failed repeat read keeps no pattern of the older read",
  )
  assert.deepEqual(questionPatterns({ blocking: null, fetching: true, failed: true }, "kids"), {
    loading: true,
    patterns: [],
  })
})

const random = (bytes: Uint8Array<ArrayBuffer>) => bytes.fill(7)

// The draft after a save of the edits that the server refused with the
// problem, at the place of `setting` of clients.toml.
function refusedAt(draft: ListsState, setting: string, file = "/etc/tadoru/clients.toml"): ListsState {
  const start = startListsSave(draft, random)
  assert.ok(start)
  const problem = { type: "about:blank", title: "Refused", status: 422, detail: "bad subnet", setting, file }
  return afterListsSave(start.state, start, { kind: "refused", problem, replay: false }).state
}

test("a refusal client[1].subnets marks the second device, and no other row", () => {
  const draft = editEntry(DRAFT, "client", "d-2", { name: "laptop", group: null, subnets: ["192.168.20.0/33"] })
  const rows = deviceRows(refusedAt(draft, "client[1].subnets"), POLICY)
  assert.deepEqual(
    rows.map((row) => (row.kind === "named" ? [row.name, row.refused?.detail ?? null] : [row.kind])),
    [["kids-tablet", null], ["laptop", "bad subnet"], ["iot", null], ["every-other"]],
  )
  assert.equal(refusalAbove(refusedAt(draft, "client[1].subnets")), null, "the row shows it, so it is not above")
})

test("a refusal of a member alone, or of blocking.toml, marks no device and shows above", () => {
  const draft = editEntry(DRAFT, "client", "d-2", { name: "laptop", group: "nosuch" })
  for (const state of [refusedAt(draft, "group"), refusedAt(draft, "regex[0].groups", "/etc/tadoru/blocking.toml")]) {
    assert.ok(deviceRows(state, POLICY).every((row) => row.kind !== "named" || row.refused === null))
    assert.ok(refusalAbove(state))
  }
})

test("a 409 with an unchanged list group gives no conflict, and the edits of the devices stay", () => {
  const draft = editEntry(DRAFT, "client", "d-2", { name: "laptop", group: "kids", addresses: ["2001:DB8::7"] })
  const start = startListsSave(draft, random)
  assert.ok(start)
  assert.deepEqual(Object.keys(start.body), ["client"], "the save sends only the list that changed")
  const problem = { type: "https://tadoru.dev/problems/stale-revision", title: "Stale", status: 409 }
  const stale = afterListsSave(start.state, start, { kind: "conflict", problem }).state
  // Another tab changed the groups. The list group has no edit, so it takes the new read.
  const file = POLICY.file
  const groups = [...(file.group ?? []), { name: "guests", sources: "all" }]
  const read = listsOfRead(DEVICE_LISTS, { ...file, group: groups } as Readonly<Record<string, unknown>>)
  const after = withListsRead(stale, read, '"8.0123"', keyMaker("again"))
  assert.equal(after.conflict, false)
  assert.deepEqual(waitingLists(after.state), [])
  assert.equal(after.state.etag, '"8.0123"')
  assert.deepEqual(
    listOf(after.state, "group").list.map((item) => item.entry.name),
    ["kids", "guests"],
  )
  assert.deepEqual(
    entryChanges(after.state, "client").map((change) => [change.kind, change.name]),
    [["change", "laptop"]],
  )
})

test("takenNames gives the names of the other entries of the list, and no removed one", () => {
  assert.deepEqual(takenNames(DRAFT, "client", null), ["kids-tablet", "laptop", "iot"])
  assert.deepEqual(takenNames(DRAFT, "client", "d-2"), ["kids-tablet", "iot"])
  assert.deepEqual(takenNames(removeEntry(DRAFT, "client", "d-1"), "client", null), ["laptop", "iot"])
  assert.deepEqual(takenNames(DRAFT, "group", null), ["kids"])
})

test("groupChoices gives default first, then the groups of the draft, and a group that the draft lacks", () => {
  assert.deepEqual(groupChoices(DRAFT, "default"), [
    { name: "default", inFile: true },
    { name: "kids", inFile: true },
  ])
  assert.deepEqual(groupChoices(DRAFT, "guests"), [
    { name: "default", inFile: true },
    { name: "kids", inFile: true },
    { name: "guests", inFile: false },
  ])
  const policy = policyOf([group()], {
    group: [
      { name: "default", sources: "all" },
      { name: "iot", sources: [] },
    ],
  })
  assert.deepEqual(
    groupChoices(draftOf(policy), "iot").map((choice) => choice.name),
    ["default", "iot"],
    "the group default of the file comes once",
  )
})

test("groupChoices leaves out a removed group, unless the device names it", () => {
  const removed = removeEntry(DRAFT, "group", "d-4")
  assert.deepEqual(groupChoices(removed, "default"), [{ name: "default", inFile: true }])
  assert.deepEqual(groupChoices(removed, "kids"), [
    { name: "default", inFile: true },
    { name: "kids", inFile: false },
  ])
})

test("aboutRules is true only for a refusal of blocking.toml", () => {
  assert.equal(aboutRules({ file: "/etc/tadoru/blocking.toml" }), true)
  assert.equal(aboutRules({ file: "blocking.toml" }), true)
  assert.equal(aboutRules({ file: "/etc/tadoru/clients.toml" }), false)
  assert.equal(aboutRules({}), false)
})

test("a refusal group.kids.sources marks the group kids, and no other row", () => {
  const draft = editEntry(DRAFT, "group", "d-4", { name: "kids", sources: ["nosuch"] })
  const state = refusedAt(draft, "group.kids.sources")
  assert.deepEqual(
    groupRows(state, POLICY).map((row) => [row.name, row.refused?.detail ?? null]),
    [
      ["default", null],
      ["kids", "bad subnet"],
    ],
  )
  assert.ok(deviceRows(state, POLICY).every((row) => row.kind !== "named" || row.refused === null))
  assert.equal(refusalAbove(state), null, "the row shows it, so it is not above")
})

test("a removal of a group with a device does not go into the draft, and names the devices", () => {
  const removal = groupRemoval(DRAFT, "d-4")
  assert.deepEqual(removal, { kind: "in-use", name: "kids", devices: ["kids-tablet"] })
  assert.equal(removes(DRAFT, { list: "group", key: "d-4" }), false, "the confirm does not remove it")
  const moved = editEntry(DRAFT, "client", "d-1", { name: "kids-tablet", addresses: ["192.168.1.20"] })
  assert.deepEqual(groupRemoval(moved, "d-4"), { kind: "free", name: "kids" })
  assert.deepEqual(groupRemoval(removeEntry(DRAFT, "client", "d-1"), "d-4"), { kind: "free", name: "kids" })
  assert.equal(groupRemoval(DRAFT, "d-9"), null)
})

test("the form of default with no change adds no entry, and with a change adds default", () => {
  const open = { list: "group", key: BUILT_IN }
  const opened = groupInputs(BUILT_IN_ENTRY)
  assert.equal(groupEdited(opened, { ...opened }), false)
  assert.deepEqual(formStep(open, "group", false), { kind: "none" })
  const changed = { ...opened, blocking: false }
  assert.equal(groupEdited(opened, changed), true)
  assert.deepEqual(formStep(open, "group", true), { kind: "add" })
  const built = groupOf(changed, [], BUILT_IN_ENTRY)
  assert.deepEqual(built, { ok: true, entry: { name: "default", sources: "all", blocking: false } })
})

test("formStep adds a new entry, edits an entry of its key, and ignores a form that is not open", () => {
  assert.deepEqual(formStep({ list: "group", key: "new" }, "group", false), { kind: "add" })
  assert.deepEqual(formStep({ list: "client", key: "d-2" }, "client", true), { kind: "edit", key: "d-2" })
  assert.equal(formStep({ list: "client", key: "d-2" }, "group", true), null)
  assert.equal(formStep(null, "group", true), null)
})

test("undoAllowed is false while another device of the draft holds the name of the removed one", () => {
  const removed = removeEntry(DRAFT, "client", "d-2")
  assert.equal(undoAllowed(removed, "client", "d-2"), true)
  const taken = addEntry(removed, "client", { name: "laptop", addresses: ["192.168.1.31"] }, keyMaker("n"))
  assert.equal(undoAllowed(taken, "client", "d-2"), false)
  assert.equal(undoAllowed(DRAFT, "client", "d-2"), false, "a row that is not removed has no Undo")
})

test("removes gives the confirm of a question: a device, the group default of the file, and a free group", () => {
  assert.equal(removes(DRAFT, { list: "client", key: "d-1" }), true)
  assert.equal(removes(DRAFT, { list: "group", key: "d-4" }), false)
  const moved = editEntry(DRAFT, "client", "d-1", { name: "kids-tablet", addresses: ["192.168.1.20"] })
  assert.equal(removes(moved, { list: "group", key: "d-4" }), true)
  const policy = policyOf([group()], { group: [{ name: "default", sources: [] }] })
  assert.equal(removes(draftOf(policy), { list: "group", key: "d-1", builtIn: true }), true)
  assert.equal(removes(DRAFT, { list: "client", key: "d-9" }), false)
})

test("a device whose group the draft removed has no Undo, so no device comes back into a removed group", () => {
  let draft = removeEntry(DRAFT, "client", "d-1")
  assert.equal(removes(draft, { list: "group", key: "d-4" }), true)
  draft = removeEntry(draft, "group", "d-4")
  assert.equal(undoAllowed(draft, "client", "d-1"), false)
  assert.deepEqual(devicesOf(draft, "kids"), [])
  draft = undoRemove(draft, "group", "d-4")
  assert.equal(undoAllowed(draft, "client", "d-1"), true, "the Undo of the group gives the device its Undo back")
  assert.equal(undoAllowed(removeEntry(DRAFT, "client", "d-2"), "client", "d-2"), true, "default is always there")
})

test("undoAllowed is false for a removed group while a new group of the draft has its name", () => {
  const removed = removeEntry(DRAFT, "group", "d-4")
  assert.equal(undoAllowed(removed, "group", "d-4"), true)
  const taken = addEntry(removed, "group", { name: "kids", sources: "all" }, keyMaker("n"))
  assert.equal(undoAllowed(taken, "group", "d-4"), false)
})

test("groupRowId gives the group default one id, from the read and from the file", () => {
  assert.equal(groupRowId({ key: null, name: "default" }), BUILT_IN)
  assert.equal(groupRowId({ key: "d-7", name: "default" }), BUILT_IN)
  assert.equal(groupRowId({ key: "d-4", name: "kids" }), "d-4")
})

test("refusedRowId gives the row id of the entry that a refusal names, with the one id of the group default", () => {
  const withDefault = addEntry(DRAFT, "group", { name: "default", sources: "all" }, keyMaker("n"))
  assert.equal(refusedRowId(withDefault, "n-1"), BUILT_IN, "the row of default has the id built-in")
  assert.equal(refusedRowId(withDefault, "d-4"), "d-4")
  const device = addEntry(DRAFT, "client", { name: "default" }, keyMaker("c"))
  assert.equal(refusedRowId(device, "c-1"), "c-1", "a device named default keeps its key")
  assert.equal(refusedRowId(DRAFT, "gone"), "gone")
})
