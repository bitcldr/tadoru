// Holds the words of the devices page to the table "Words on the screen" of
// docs/03-filter/03-devices.md. Each key of the table has its text in
// common.json, and each key that the helpers of features/devices/ can give has a
// text.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { DevicePolicy } from "../../../lib/api/devices.ts"
import { deviceInputs, deviceOf, groupInputs, groupOf, MODES } from "../../../features/devices/entries.ts"
import { DEVICE_LISTS, deviceRows, groupRows } from "../../../features/devices/view.ts"
import { noMatchPhrase, placePhrase } from "../../../features/devices/search.ts"
import { pagePlace } from "../../../lib/pages.ts"
import { DEVICE_TABS } from "../../../features/devices/tabs.ts"
import { keyMaker } from "../../../lib/drafts/list-changes.ts"
import { addEntry, editEntry, initialLists, removeEntry, withListsRead } from "../../../lib/drafts/lists-draft.ts"
import { listsOfRead } from "../../../lib/drafts/lists-read.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { english, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/03-filter/03-devices.md"

test("each key of the table has the text of the table", () => {
  const rows = wordsTable(FEATURE)
  assert.ok(rows.length >= 30, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = wordsTable(FEATURE).map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

// A text with a count has a form for one, in the key that ends in "_one".
test("each text with a count has a form for one", () => {
  for (const [key, text] of wordsTable(FEATURE)) {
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
  const tables = readFileSync(new URL("../../../features/devices/tables.tsx", import.meta.url), "utf8")
  assert.ok(tables.includes('"devices.everyOther"'), "tables.tsx does not use devices.everyOther")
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
  const form = readFileSync(new URL("../../../features/devices/device-form.tsx", import.meta.url), "utf8")
  assert.match(form, /const LISTS = \["addresses", "subnets"\] as const/)
})

// group-form.tsx builds these keys from a mode, an address and a choice of
// "More of the answer".
test("each mode, each address and each choice of the form of a group has a text", () => {
  const form = readFileSync(new URL("../../../features/devices/group-form.tsx", import.meta.url), "utf8")
  assert.ok(form.includes("t(`devices.answer.${mode}`)"))
  assert.ok(form.includes("t(`devices.form.${key}`)"))
  assert.ok(form.includes("t(`devices.form.choice.${choice}`)"))
  const choices = [...form.matchAll(/choices: \[([^\]]+)\]/g)].flatMap((match) =>
    (match[1] ?? "").split(",").map((word) => word.trim().replaceAll('"', "")),
  )
  assert.deepEqual([...new Set(choices)], ["yes", "no", "block", "allow"])
  const keys = [
    ...MODES.map((mode) => `devices.answer.${mode}`),
    "devices.form.block_v4",
    "devices.form.block_v6",
    ...choices.map((choice) => `devices.form.choice.${choice}`),
  ]
  for (const key of keys) assert.equal(typeof english(key), "string", key)
})

// The page and its tables name the parts of the screen with these keys.
test("the page and the tables use the keys of the screen", () => {
  const source = ["page.tsx", "parts.tsx", "tables.tsx", "device-form.tsx", "group-form.tsx", "in-use-dialog.tsx"]
    .map((file) => readFileSync(new URL(`../../../features/devices/${file}`, import.meta.url), "utf8"))
    .join("\n")
  for (const key of [
    "devices.title",
    "devices.intro",
    "devices.readAgain",
    "devices.unnamed",
    "devices.device",
    "devices.group",
    "devices.pickedBy",
    "devices.arrivedOn",
    "devices.queriesOf",
    "devices.groups.devices",
    "devices.groups.blocking",
    "devices.groups.lists",
    "devices.groups.rules",
    "devices.groups.answer",
    "devices.also",
    "devices.unnamedViewer",
    "devices.addDevice",
    "devices.editTitle",
    "devices.edit",
    "devices.remove",
    "devices.undo",
    "devices.rowActions",
    "devices.conflict",
    "devices.keepMine",
    "devices.takeTheirs",
    "devices.pickFirst",
    "devices.reviewAbout",
    "devices.comments",
    "devices.toRules",
    "devices.form.name",
    "devices.form.nameHelp",
    "devices.form.renameHelp",
    "devices.form.arrivedOn",
    "devices.form.arrivedOnHelp",
    "devices.form.notInFile",
    "devices.removeDevice",
    "devices.removeDeviceLine",
    "devices.addGroup",
    "devices.form.blocking",
    "devices.form.blockingOff",
    "devices.form.lists",
    "devices.form.allLists",
    "devices.form.namedLists",
    "devices.form.noLists",
    "devices.form.listsFailed",
    "devices.form.blocked",
    "devices.form.allowed",
    "devices.form.namesHelp",
    "devices.form.answer",
    "devices.form.answerFile",
    "devices.form.more",
    "devices.form.asFile",
    "devices.form.cname",
    "devices.form.canary",
    "devices.form.relay",
    "devices.useBuiltIn",
    "devices.removeGroup",
    "devices.removeGroupLine",
    "devices.groupInUse",
    "devices.groupInUseLine",
    "devices.patternNames",
    "devices.builtIn",
    "devices.builtInLine",
    "devices.tabs",
    "devices.find",
    "devices.findHint",
    "devices.clearSearch",
    "devices.hidden",
    "devices.showHidden",
    "devices.groupChip",
    "devices.clearGroup",
    "devices.pages.label",
    "devices.pages.size",
    "devices.pages.previous",
    "devices.pages.next",
    "devices.pages.changed",
    "devices.pages.goTo",
    "devices.groups.devicesOf",
  ]) {
    assert.ok(source.includes(`"${key}"`), `the devices page does not use ${key}`)
  }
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
  assert.equal(new Set(keys).size, 6, keys.join(", "))
  for (const key of keys) assert.equal(typeof english(key), "string", key)
})

// The page keeps the draft of clients.toml, with the edits of a device and of
// a group, the save bar and the review, and an address opens the query log
// with ?device=. A group that devices are in never goes into the draft as a
// removal (decision 155).
test("the page edits the devices through the draft of clients.toml, and links an address to its queries", () => {
  const read = (file: string) => readFileSync(new URL(`../../../features/devices/${file}`, import.meta.url), "utf8")
  const page = read("page.tsx")
  assert.match(page, /useListsEdit\(DEVICE_LISTS, "device", CLIENTS_LISTS\)/)
  for (const control of [
    "edit.add(list, entry)",
    "edit.edit(list, step.key, entry)",
    'done("client", entry)',
    'done("group", entry, edited)',
    "edit.remove(removing.list, removing.key)",
    "removes(state, removing)",
    'undoAllowed(state, "group", key)',
    'edit.undo("group"',
    'edit.undo("client"',
    "<SaveBar",
    "<ListsReview",
  ]) {
    assert.ok(page.includes(control), `the page has no ${control}`)
  }
  assert.ok(!page.includes("PUT"), "the page never sends the file as text (ADR-008)")
  assert.match(read("tables.tsx"), /logHref\(\{ range: "1h", device: address\.link \}\)/)
  assert.match(
    read("tables.tsx"),
    /getRowId: \(device\) => \(device\.kind === "named" \? device\.key : "every-other"\)/,
  )
})
