// Holds the words of the devices page to WORDS, its table of words. Each key of the table has its
// text in common.json, and each key that the helpers of features/devices/ can give has a text.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { DevicePolicy } from "../../../lib/api/devices.ts"
import { deviceInputs, deviceOf, groupInputs, groupOf } from "../../../features/devices/entries.ts"
import { DEVICE_LISTS, deviceRows, groupRows } from "../../../features/devices/view.ts"
import { noMatchPhrase, placePhrase } from "../../../features/devices/search.ts"
import { pagePlace } from "../../../lib/pages.ts"
import { DEVICE_TABS } from "../../../features/devices/tabs.ts"
import { keyMaker } from "../../../lib/drafts/list-changes.ts"
import { addEntry, editEntry, initialLists, removeEntry, withListsRead } from "../../../lib/drafts/lists-draft.ts"
import { listsOfRead } from "../../../lib/drafts/lists-read.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { english } from "../../helpers.ts"

// The words of the Devices page. Each row is a key of common.json and its English text. A change of
// a word changes this table and common.json together.
const WORDS: readonly (readonly [string, string])[] = [
  ["devices.title", "Devices"],
  ["devices.intro", "The devices that the server names, and the policy of each group."],
  ["devices.readAgain", "Read again"],
  ["devices.addDevice", "Add a device"],
  ["devices.addGroup", "Add a group"],
  ["devices.useBuiltIn", "Use the built-in policy"],
  ["devices.editTitle", "Edit {{name}}"],
  ["devices.edit", "Edit"],
  ["devices.remove", "Remove"],
  ["devices.undo", "Undo"],
  ["devices.rowActions", "Actions of {{name}}"],
  ["devices.searchLists", "Search lists for this device"],
  ["devices.tabs", "Devices, addresses without a name, and groups"],
  ["devices.find", "Find a device by its name, an address or its group"],
  ["devices.findHint", "Name, address or group"],
  ["devices.clearSearch", "Clear the search"],
  ["devices.noMatch", "No device matches {{text}}."],
  ["devices.noneInGroup", "No device is in the group {{group}}."],
  ["devices.noMatchInGroup", "No device of the group {{group}} matches {{text}}."],
  ["devices.groupChip", "Group: {{group}}"],
  ["devices.clearGroup", "Show the devices of every group"],
  ["devices.hidden", "The search hides {{count, number}} devices with changes or a refusal."],
  ["devices.showHidden", "Show them"],
  ["devices.pages.label", "Pages of devices"],
  ["devices.pages.place", "{{first, number}}–{{last, number}} of {{total, number}}"],
  ["devices.pages.size", "Rows per page"],
  ["devices.pages.changed", "Changes on pages"],
  ["devices.pages.goTo", "Go to page {{page}}"],
  ["devices.groups.devicesOf", "{{count, number}} devices in {{name}}"],
  ["devices.mark.new", "new"],
  ["devices.mark.changed", "changed"],
  ["devices.mark.removed", "removed"],
  ["devices.device", "Device"],
  ["devices.group", "Group"],
  ["devices.pickedBy", "Picked by"],
  ["devices.arrivedOn", "Arrived on"],
  ["devices.queriesOf", "Show the queries of {{address}}"],
  ["devices.everyOther", "Every other device"],
  ["devices.unnamed", "No devices are named yet."],
  ["devices.unnamedViewer", "An operator or an admin can name them on this page."],
  ["devices.seen.tab", "Without a name"],
  [
    "devices.seen.about",
    "These addresses asked this server in the last 7 days, and no device of this page has them. Click an address to see what it asked.",
  ],
  ["devices.seen.address", "Address"],
  ["devices.seen.queries", "Queries"],
  ["devices.seen.name", "Name this device"],
  ["devices.seen.none", "Each address that asked in the last 7 days has a name."],
  ["devices.seen.find", "Find an address"],
  ["devices.seen.noMatch", "No address matches {{text}}."],
  ["devices.seen.show", "Show the addresses that asked"],
  ["devices.groupsTable", "Groups"],
  ["devices.groups.devices", "Devices"],
  ["devices.groups.blocking", "Blocking"],
  ["devices.groups.lists", "Lists"],
  ["devices.groups.rules", "Own rules"],
  ["devices.groups.answer", "Answer"],
  ["devices.blockingOn", "On"],
  ["devices.blockingOff", "Off"],
  ["devices.allLists", "All lists"],
  ["devices.allListsCount", "All {{count, number}} lists"],
  ["devices.allListsCount_one", "All lists, {{count, number}} now"],
  ["devices.listsCount", "{{count, number}} lists"],
  ["devices.listsCount_one", "{{count, number}} list"],
  ["devices.noLists", "No lists"],
  ["devices.ownRules", "{{blocks, number}} blocked, {{allows, number}} allowed"],
  ["devices.noRules", "None"],
  ["devices.mode.default", "Default"],
  ["devices.mode.zero", "Zero address"],
  ["devices.mode.nodata", "No data"],
  ["devices.mode.nxdomain", "NXDOMAIN"],
  ["devices.mode.address", "Address"],
  ["devices.mode.other", "{{mode}}"],
  ["devices.answer.zero", "Zero address, the address 0.0.0.0 or ::"],
  ["devices.answer.nodata", "No data, the name has no address of that type"],
  ["devices.answer.nxdomain", "NXDOMAIN, the name does not exist"],
  ["devices.answer.address", "Address, the addresses below"],
  ["devices.also", "Also:"],
  ["devices.part.cnameOn", "Tests the names inside an answer."],
  ["devices.part.cnameOff", "Does not test the names inside an answer."],
  ["devices.part.canaryOn", "Tells Firefox that this network filters DNS."],
  ["devices.part.canaryOff", "Does not tell Firefox that this network filters DNS."],
  ["devices.part.relayBlock", "Blocks Private Relay."],
  ["devices.part.relayAllow", "Allows Private Relay."],
  ["devices.part.relayOther", "Private Relay: {{value}}"],
  ["devices.form.name", "Name"],
  ["devices.form.nameHelp", "Lower case letters, digits and hyphens. The query log shows it."],
  [
    "devices.form.renameHelp",
    "A new name shows on new queries only. The query log keeps the old name on the old ones.",
  ],
  ["devices.form.addresses", "Addresses"],
  ["devices.form.subnets", "Subnets"],
  ["devices.form.subnetsHelp", "One subnet on each line, such as 192.168.20.0/24."],
  ["devices.form.arrivedOn", "Listening addresses of this server"],
  ["devices.form.notInFile", "{{name}} (not in this file)"],
  ["devices.form.blocking", "Block for this group"],
  ["devices.form.blockingOff", "The server blocks nothing for the devices of this group, also not the names below."],
  ["devices.form.lists", "Lists"],
  ["devices.form.allLists", "Every list, also the ones added later"],
  ["devices.form.namedLists", "Only these lists"],
  ["devices.form.noLists", "No lists. The server still blocks the names below and those of the Rules page."],
  ["devices.form.listsFailed", "The lists did not load."],
  ["devices.form.blocked", "Blocked names"],
  ["devices.form.allowed", "Allowed names"],
  ["devices.form.answer", "Answer to a blocked name"],
  ["devices.form.answerFile", "The answer of blocking.toml"],
  ["devices.form.block_v4", "IPv4 address"],
  ["devices.form.block_v6", "IPv6 address"],
  ["devices.form.more", "More of the answer"],
  ["devices.form.asFile", "As blocking.toml says"],
  ["devices.form.cname", "Test the names inside an answer"],
  ["devices.form.canary", "Tell Firefox that this network filters DNS"],
  ["devices.form.relay", "Private Relay of Apple"],
  ["devices.form.choice.yes", "Yes"],
  ["devices.form.choice.no", "No"],
  ["devices.form.choice.block", "Block"],
  ["devices.form.choice.allow", "Allow"],
  ["devices.form.nameRule", "Use lower case letters, digits and hyphens, 40 characters at most."],
  ["devices.form.nameDefault", "The name default is for every other device. Pick another name."],
  ["devices.form.nameTaken", "Another device has this name. Pick another name."],
  ["devices.form.noSelector", "Give the device an address, a subnet or a listening address."],
  [
    "devices.form.tooMany",
    "A device takes {{most, number}} addresses, subnets and listening addresses at most. Remove some, or name a subnet.",
  ],
  ["devices.form.groupDefault", "The group default is always there. Edit its row instead."],
  ["devices.form.groupTaken", "Another group has this name. Pick another name."],
  ["devices.form.tooManyNames", "A field holds {{most, number}} names at most. Remove some names."],
  ["devices.form.addressNeeded", "Give the answer an IPv4 address, an IPv6 address or both."],
  ["devices.removeDevice", "Remove {{name}}?"],
  ["devices.removeDeviceLine", "After the save, the queries of this device show as Every other device."],
  ["devices.removeGroup", "Remove {{name}}?"],
  ["devices.removeGroupLine", "After the save, the policy of this group is gone."],
  ["devices.groupInUse", "{{name}} still has {{count, number}} devices"],
  [
    "devices.groupInUseLine",
    "Move {{devices}} to another group first. The server refuses a device whose group is gone.",
  ],
  [
    "devices.patternNames",
    "A pattern of the Rules page names {{name}}. The server refuses the save until the pattern stops naming it.",
  ],
  ["devices.builtIn", "Use the built-in policy for default?"],
  ["devices.builtInLine", "After the save, the group default uses every list and the answer of blocking.toml."],
  ["devices.conflict", "Another change of clients.toml came first, in revision {{revision}}."],
  ["lists.keepMine", "Keep your list"],
  ["lists.takeTheirs", "Take the list of revision {{revision}}"],
  ["devices.pickFirst", "Pick a list first above each table that shows a newer revision."],
  ["devices.reviewAbout", '"Save changes" sends each list of clients.toml that changed to the server.'],
  [
    "devices.comments",
    "Comments of the file stay in place. A removal can leave one above another entry. Comments in an entry are lost.",
  ],
  ["devices.toRules", "Open the Rules page"],
  [
    "devices.form.addressesHelp",
    "One address on each line, such as 192.168.1.42. A query from one of these addresses is this device. For a device that gets its address from the router, reserve that address on the router first, so that it does not change.",
  ],
  [
    "devices.form.arrivedOnHelp",
    'A query that arrives on one of these addresses of this server is this device. Use it to name a whole network rather than a machine. For example, give the guest network a DNS address of its own under "Listeners" on This node, such as 10.0.5.53, and write that address here. An address or a subnet of another device still wins for its machine.',
  ],
  [
    "devices.form.namesHelp",
    'The names that this group blocks or allows for its devices alone, one on each line. A name covers the names under it, so example.com also covers www.example.com. An allowed name wins over every block of a list, of the Rules page and of this group. For example, write example.com under "Allowed names", and the devices of this group reach it also when a list blocks it.',
  ],
]

test("each key of the table has the text of the table", () => {
  const rows = WORDS
  assert.ok(rows.length >= 30, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = WORDS.map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

// A text with a count has a form for one, in the key that ends in "_one".
test("each text with a count has a form for one", () => {
  for (const [key, text] of WORDS) {
    if (!text.includes("{{count")) continue
    const one = english(`${key}_one`)
    assert.equal(typeof one, "string", `${key}_one`)
    assert.notEqual(one, text, `${key}_one`)
  }
})

test("the empty page of the devices is gone", () => {
  assert.equal(english("emptyPage.devices"), undefined)
})

type Group = DevicePolicy["groups"][number]

function group(parts: Partial<Group>): Group {
  return { name: "default", sources: "all", resolved_sources: [], blocking: true, blocks: 0, allows: 0, ...parts }
}

test("each key that the helpers give has a text", () => {
  // The groups of the file, as the draft holds them.
  const groups = [
    { name: "a", sources: [], blocking: false, block: ["x.example", "y.example"], allow: ["z.example"], mode: "zero" },
    { name: "b", sources: "all", mode: "nodata", cname_blocking: true, canary: true, private_relay: "block" },
    { name: "c", sources: ["ours"], mode: "nxdomain", cname_blocking: false, canary: false, private_relay: "allow" },
    { name: "d", sources: "all", mode: "address", block_v4: "0.0.0.0", private_relay: "something-new" },
    { name: "e", sources: "all", mode: "something-new" },
  ]
  const policy: DevicePolicy = {
    clients: [
      { name: "default", group: "default", addresses: [], subnets: [], arrived_on: [] },
      { name: "laptop", group: "default", addresses: ["192.168.1.40"], subnets: [], arrived_on: [] },
    ],
    file: {
      client: [{ name: "laptop", group: null, addresses: ["192.168.1.40"], subnets: null, arrived_on: null }],
      group: groups as NonNullable<DevicePolicy["file"]["group"]>,
    },
    groups: [group({})],
  }
  const read = listsOfRead(DEVICE_LISTS, policy.file as Readonly<Record<string, unknown>>)
  const draft = withListsRead(initialLists(DEVICE_LISTS, "clients"), read, undefined, keyMaker("d")).state
  // The row of every other device has a fixed key, which tables.tsx gives.
  const rows = deviceRows(draft, policy)
  assert.equal(rows.at(-1)?.kind, "every-other")
  const phrases: Phrase[] = [{ key: "devices.everyOther", values: {} }]
  for (const row of groupRows(draft, policy)) {
    phrases.push(row.blocking, row.rules, row.answer.mode, ...row.also)
    if (row.lists.label) phrases.push(row.lists.label)
  }
  assert.ok(phrases.length >= 20, `the helpers gave only ${phrases.length} phrases`)
  for (const phrase of phrases) {
    assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})

test("each error of Done in the form of a device and of a group has a text", () => {
  const many = (count: number) => Array.from({ length: count }, (_, index) => `n${index}`).join("\n")
  const built = [
    deviceOf({ ...deviceInputs(), name: "" }, []),
    deviceOf({ ...deviceInputs(), name: "default" }, []),
    deviceOf({ ...deviceInputs(), name: "laptop" }, ["laptop"]),
    deviceOf({ ...deviceInputs(), name: "Laptop", addresses: many(65) }, []),
    groupOf({ ...groupInputs(), name: "default", mode: "address", block: many(1001) }, []),
    groupOf({ ...groupInputs(), name: "kids" }, ["kids"]),
  ]
  const keys = new Set<string>()
  for (const each of built) {
    assert.ok(!each.ok)
    for (const error of Object.values(each.errors)) keys.add(error.key)
  }
  assert.equal(keys.size, 10, [...keys].join(", "))
  for (const key of keys) assert.equal(typeof english(key), "string", key)
})

// tables.tsx and device-form.tsx build these keys from a mark and a field.
test("each mark of a device and each list of the form of a device has a text", () => {
  const policy: DevicePolicy = {
    clients: [],
    file: {
      client: [
        { name: "a", addresses: ["192.168.1.1"] },
        { name: "b", addresses: ["192.168.1.2"] },
      ],
    },
    groups: [group({})],
  }
  const read = listsOfRead(DEVICE_LISTS, policy.file as Readonly<Record<string, unknown>>)
  let draft = withListsRead(initialLists(DEVICE_LISTS, "clients"), read, undefined, keyMaker("d")).state
  draft = editEntry(draft, "client", "d-1", { name: "a", addresses: ["192.168.1.9"] })
  draft = removeEntry(draft, "client", "d-2")
  draft = addEntry(draft, "client", { name: "c", subnets: ["10.0.0.0/8"] }, keyMaker("n"))
  const marks = deviceRows(draft, policy).flatMap((row) => (row.kind === "named" && row.mark ? [row.mark] : []))
  assert.deepEqual(marks, ["changed", "removed", "new"])
  const keys = [
    ...marks.map((mark) => `devices.mark.${mark}`),
    ...["addresses", "subnets"].flatMap((key) => [`devices.form.${key}`, `devices.form.${key}Help`]),
  ]
  for (const key of keys) assert.equal(typeof english(key), "string", key)
})

// search.ts and tabs.ts give these keys: the label of each tab, the place of
// the pager and the words of a search with no match.
test("each key that the tabs and the search give has a text", () => {
  const phrases = [
    placePhrase(pagePlace(1, 128, 50)),
    noMatchPhrase({ q: "a", group: "" }),
    noMatchPhrase({ q: "", group: "kids" }),
    noMatchPhrase({ q: "a", group: "kids" }),
  ]
  const keys = [...DEVICE_TABS.map((tab) => tab.label), ...phrases.map((phrase) => phrase.key)]
  assert.equal(new Set(keys).size, 7, keys.join(", "))
  for (const key of keys) assert.equal(typeof english(key), "string", key)
})
