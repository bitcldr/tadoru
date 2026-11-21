// Holds the words of the devices page to the table "Words on the screen" of
// docs/03-filter/03-devices.md. Each key of the table has its text in
// common.json, and each key that the helpers of features/devices/ can give has a
// text.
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
  assert.equal(new Set(keys).size, 6, keys.join(", "))
  for (const key of keys) assert.equal(typeof english(key), "string", key)
})
