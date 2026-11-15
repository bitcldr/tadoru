import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { DevicePolicy } from "../../../lib/api/devices.ts"
import {
  entryText,
  filterRows,
  groupChoices,
  hiddenRefusal,
  shownGroups,
  toggleGroup,
  type MemberKind,
  MODES,
  NAME_MEMBERS,
  PATTERN_MEMBERS,
  patternEdited,
  patternInputs,
  patternChoices,
  patternOf,
  type RuleMember,
  withAction,
  withMode,
} from "../../../features/rules/entries.ts"
import { RULE_LISTS } from "../../../features/rules/view.ts"
import { keyMaker } from "../../../lib/drafts/list-changes.ts"
import { initialLists, type ListsState, rowsOf, withListsRead } from "../../../lib/drafts/lists-draft.ts"
import { readFixture } from "../../helpers.ts"

type Property = { type?: string | string[]; enum?: unknown[]; default?: unknown; maxLength?: number }
type Schema = { properties: Record<string, Property>; required?: string[] }

const schemas = readFixture().components?.schemas ?? {}

const TYPE_OF_KIND: Record<MemberKind, string> = {
  text: "string",
  choice: "string",
  switch: "boolean",
  list: "array",
}

function typeOf(property: Property): string {
  const types = Array.isArray(property.type) ? property.type : [property.type]
  return types.find((name) => name !== "null") ?? ""
}

function holdsToSchema(members: readonly RuleMember[], schema: Schema) {
  assert.deepEqual(members.map((member) => member.key).sort(), Object.keys(schema.properties).sort())
  const required = members.filter((member) => member.required).map((member) => member.key)
  assert.deepEqual(required, schema.required ?? [])
  for (const member of members) {
    const property = schema.properties[member.key] ?? {}
    assert.equal(TYPE_OF_KIND[member.kind], typeOf(property), member.key)
    const words = (property.enum ?? []).filter((word) => typeof word === "string")
    assert.deepEqual(member.choices ?? [], words, member.key)
    assert.equal(member.fallback, property.default, member.key)
    assert.equal(member.max, property.maxLength, member.key)
  }
}

test("the members of a name follow the schema BlockingEntry", () => {
  holdsToSchema(NAME_MEMBERS, schemas.BlockingEntry as Schema)
})

test("the members of a pattern follow the schema BlockingRegex", () => {
  holdsToSchema(PATTERN_MEMBERS, schemas.BlockingRegex as Schema)
})

// A pattern as the read gives it: each member present, null where the file
// leaves it out.
const READ = {
  pattern: "^ad[sx]?\\.",
  action: "block",
  invert: false,
  mode: "address",
  block_v4: "0.0.0.0",
  block_v6: null,
  groups: ["kids"],
  qtype: ["A", "AAAA"],
  note: null,
}

test("a pattern of the read that the user did not change equals the read", () => {
  const inputs = patternInputs(READ)
  assert.equal(inputs.qtype, "A\nAAAA")
  assert.deepEqual(inputs.groups, ["kids"])
  assert.deepEqual(patternOf(inputs, READ), { ok: true, entry: READ })
})

test("a new pattern with no groups and no types leaves out both keys and every default", () => {
  const inputs = { ...patternInputs(), pattern: "^track\\.", qtype: " \n \n" }
  assert.deepEqual(inputs.groups, [])
  assert.deepEqual(patternOf(inputs), { ok: true, entry: { pattern: "^track\\." } })
})

test("a read with a type named twice and a note with spaces, left unchanged, equals the read", () => {
  const before = { ...READ, pattern: " ^ad\\. ", qtype: ["A", "A"], note: " the banner\n" }
  assert.deepEqual(patternOf(patternInputs(before), before), { ok: true, entry: before })
})

test("the types are one on each line, and the server checks their count", () => {
  const built = patternOf({ ...patternInputs(), pattern: "x", qtype: "A\n aaaa \n\nA" })
  assert.ok(built.ok)
  assert.deepEqual(built.entry.qtype, ["A", "aaaa", "A"])
  const many = Array.from({ length: 17 }, (_, index) => `TYPE${index}`).join("\n")
  assert.ok(patternOf({ ...patternInputs(), pattern: "x", qtype: many }).ok)
})

test("an empty pattern is refused", () => {
  const built = patternOf({ ...patternInputs(), pattern: "  " })
  assert.ok(!built.ok)
  assert.equal(built.errors.pattern?.key, "settings.table.required")
})

test("a mode other than address leaves the addresses out of the entry, and the inputs keep them", () => {
  const inputs = withMode(patternInputs(READ), "nxdomain")
  assert.equal(inputs.block_v4, "0.0.0.0")
  const built = patternOf(inputs, READ)
  assert.ok(built.ok)
  assert.equal(built.entry.mode, "nxdomain")
  assert.equal(built.entry.block_v4, undefined)
  assert.equal(built.entry.block_v6, null)
  assert.equal(withMode(patternInputs(READ), "address").block_v4, "0.0.0.0")
  // The builder holds to the rule even where the inputs still hold an address.
  const stale = patternOf({ ...patternInputs(READ), mode: "zero" }, READ)
  assert.ok(stale.ok)
  assert.equal(stale.entry.block_v4, undefined)
})

test("allow leaves the mode and both addresses out of the entry, and the inputs keep them", () => {
  const inputs = withAction(patternInputs(READ), "allow")
  assert.equal(inputs.mode, "address")
  assert.equal(inputs.block_v4, "0.0.0.0")
  const built = patternOf(inputs, READ)
  assert.ok(built.ok)
  assert.equal(built.entry.action, "allow")
  assert.equal(built.entry.mode, undefined)
  assert.equal(built.entry.block_v4, undefined)
  assert.equal(built.entry.block_v6, null)
  const stale = patternOf({ ...patternInputs(READ), action: "allow" }, READ)
  assert.ok(stale.ok)
  assert.equal(stale.entry.mode, undefined)
  assert.deepEqual(withAction(patternInputs(READ), "block"), patternInputs(READ))
})

test("a pattern of the read keeps a default that the read held, and a new one drops it", () => {
  const built = patternOf({ ...patternInputs(READ), invert: true }, READ)
  assert.ok(built.ok)
  assert.equal(built.entry.action, "block")
  assert.equal(built.entry.invert, true)
  const added = patternOf({ ...patternInputs(), pattern: "x", invert: true })
  assert.ok(added.ok)
  const back = patternOf({ ...patternInputs(added.entry), invert: false }, added.entry, true)
  assert.deepEqual(back, { ok: true, entry: { pattern: "x" } })
})

test("a member that the console does not know stays", () => {
  const before = { ...READ, later: "kept" }
  const built = patternOf(patternInputs(before), before)
  assert.ok(built.ok)
  assert.equal(built.entry.later, "kept")
})

test("the text of an entry is its name, or its pattern", () => {
  assert.equal(entryText("block")({ name: "ads.example.com", note: null }), "ads.example.com")
  assert.equal(entryText("regex")(READ), "^ad[sx]?\\.")
  assert.equal(entryText("allow")({}), "")
})

test("the filter keeps the rows whose name, pattern or note holds the text, in any case", () => {
  const rows = [
    { key: "block-1", entry: { name: "ads.example.com", note: "the banner" } },
    { key: "block-2", entry: { name: "tracker.example.net" } },
  ]
  assert.deepEqual(
    filterRows(rows, "block", " EXAMPLE ").map((row) => row.key),
    ["block-1", "block-2"],
  )
  assert.deepEqual(
    filterRows(rows, "block", "banner").map((row) => row.key),
    ["block-1"],
  )
  assert.deepEqual(filterRows(rows, "block", "nothing"), [])
  assert.equal(filterRows(rows, "block", ""), rows)
  const patterns = [{ key: "regex-1", entry: READ }]
  assert.equal(filterRows(patterns, "regex", "ad[sx]").length, 1)
})

// Keys: block k-1 and k-2, allow k-3.
function refusedAt(key: string | null): ListsState {
  const read = {
    block: [{ name: "ads.example.com" }, { name: "tracker.example.net" }],
    allow: [{ name: "cdn.example.org" }],
  }
  const state = withListsRead(
    initialLists(RULE_LISTS, "blocking"),
    read,
    '"7.0123456789abcdef0123456789abcdef"',
    keyMaker("k"),
  ).state
  const problem = { type: "/problems/invalid-configuration", title: "No", status: 422, setting: "block[1].name" }
  return { ...state, refusal: { problem, key } }
}

// The refusal that the block tab shows above its rows, with the text of "Find a name".
function aboveBlock(state: ListsState, text: string) {
  const rows = rowsOf(state, "block")
  return hiddenRefusal(state.refusal, rows, filterRows(rows, "block", text))
}

test("a refusal of a row that the filter hides shows above its list", () => {
  const state = refusedAt("k-2")
  assert.equal(aboveBlock(state, "ads"), state.refusal)
  assert.equal(aboveBlock(state, "nothing"), state.refusal, "a filter that hides every row still shows it")
})

test("a refusal of a row that the filter keeps shows under the row, not above the list", () => {
  assert.equal(aboveBlock(refusedAt("k-2"), "tracker"), null)
  assert.equal(aboveBlock(refusedAt("k-2"), ""), null)
})

test("a refusal of a row of another list, or of no row, does not show above the list", () => {
  assert.equal(aboveBlock(refusedAt("k-3"), "ads"), null, "the allow tab shows it")
  assert.equal(aboveBlock(refusedAt(null), "ads"), null, "the page shows it above the tabs")
  assert.equal(aboveBlock(refusedAt("gone"), "ads"), null, "the page shows it above the tabs")
  assert.equal(aboveBlock({ ...refusedAt(null), refusal: null }, "ads"), null)
})

// The page draws the refusal of a hidden row through hiddenRefusal, with the
// rows before and after the filter, and above the empty state too.
test("the list of the Rules page shows the refusal of a hidden row above its rows", () => {
  const page = readFileSync(new URL("../../../features/rules/page.tsx", import.meta.url), "utf8")
  const list = page.slice(page.indexOf("function ListOf("))
  assert.match(list, /const all = useMemo\(\(\) => rowsOf\(state, list\)/)
  assert.match(list, /const rows = useMemo\(\(\) => filterRows\(all, list, filter\)/)
  assert.match(list, /hiddenRefusal\(state\.refusal, all, rows\)/)
  assert.match(list, /<RefusalLines problem=\{hidden\.problem\} live=\{false\} \/>/)
  assert.equal(list.match(/\{above\}/g)?.length, 2, "above the empty state and above the rows")
})

test("the groups of the dialog are those of the read, then those that only the entry names", () => {
  assert.deepEqual(groupChoices(["default", "kids"], ["kids", "old"]), ["default", "kids", "old"])
  assert.deepEqual(groupChoices(["default"], []), ["default"])
  assert.deepEqual(groupChoices(null, ["kids"]), ["kids"])
  assert.deepEqual(groupChoices(null, []), [])
})

test("a switch to allow and back, or to another mode and back, gives the read", () => {
  const allow = withAction(withAction(patternInputs(READ), "allow"), "block")
  assert.deepEqual(patternOf(allow, READ), { ok: true, entry: READ })
  const mode = withMode(withMode(patternInputs(READ), "zero"), "address")
  assert.deepEqual(patternOf(mode, READ), { ok: true, entry: READ })
})

test("a group checked off and on again goes back to its place, and the entry equals the read", () => {
  const read = { ...READ, groups: ["default", "kids"] }
  const choices = ["default", "kids", "guests"]
  const off = toggleGroup(choices, ["default", "kids"], "default", false)
  assert.deepEqual(off, ["kids"])
  const on = toggleGroup(choices, off, "default", true)
  assert.deepEqual(on, ["default", "kids"])
  assert.deepEqual(patternOf({ ...patternInputs(read), groups: on }, read), { ok: true, entry: read })
  assert.deepEqual(toggleGroup(choices, ["kids"], "guests", true), ["kids", "guests"])
})

test("shownGroups gives loading, the names of the read, or the problem of a failed read", () => {
  const policy = { clients: [], groups: [{ name: "default" }, { name: "kids" }] } as unknown as DevicePolicy
  const problem = { type: "about:blank", title: "Not ready", status: 503 }
  assert.deepEqual(shownGroups({ data: undefined, error: null }), { kind: "loading" })
  assert.deepEqual(shownGroups({ data: policy, error: null }), { kind: "read", names: ["default", "kids"] })
  assert.deepEqual(shownGroups({ data: undefined, error: problem }), { kind: "failed", problem })
  // A later read that failed keeps the names of the read before.
  assert.deepEqual(shownGroups({ data: policy, error: problem }), { kind: "read", names: ["default", "kids"] })
})

test("the form of a pattern is edited only while it differs from what it opened with", () => {
  const opened = patternInputs({ ...READ, groups: ["kids", "guests"] })
  assert.equal(patternEdited(opened, opened), false)
  assert.equal(patternEdited(opened, { ...opened, invert: !opened.invert }), true)
  assert.equal(patternEdited(opened, { ...opened, qtype: `${opened.qtype}\nMX` }), true)
  // A switch to "Allow" and back is no change.
  assert.equal(patternEdited(opened, withAction(withAction(opened, "allow"), opened.action)), false)
  // A group checked off and on again comes back in the order of the choices.
  const choices = ["guests", "kids"]
  const off = toggleGroup(choices, opened.groups, "kids", false)
  assert.equal(patternEdited(opened, { ...opened, groups: off }), true)
  assert.equal(patternEdited(opened, { ...opened, groups: toggleGroup(choices, off, "kids", true) }), false)
  // A new pattern holds no change until the user types.
  assert.equal(patternEdited(patternInputs(), patternInputs()), false)
  assert.equal(patternEdited(patternInputs(), { ...patternInputs(), pattern: "ads" }), true)
})

test("the groups of a pattern compare as a set, both ways", () => {
  const opened = { ...patternInputs(), groups: ["kids", "kids"] }
  assert.equal(patternEdited(opened, { ...opened, groups: ["kids", "guests"] }), true)
  assert.equal(patternEdited({ ...opened, groups: ["kids", "guests"] }, opened), true)
  assert.equal(patternEdited(opened, { ...opened, groups: ["kids"] }), false)
})

// A word that a newer server wrote stays one more choice, by its own name, so
// the form never shows an empty answer, and a save keeps the word (CB-A-002).
test("the choices of a pattern keep an unknown action or mode of the entry", () => {
  const entry = { pattern: "ads", action: "redirect", mode: "refused" }
  const inputs = patternInputs(entry)
  assert.deepEqual(patternChoices(["block", "allow"], inputs.action), [
    { value: "block", known: true },
    { value: "allow", known: true },
    { value: "redirect", known: false },
  ])
  assert.deepEqual(
    patternChoices(MODES, inputs.mode).map((choice) => choice.value),
    ["zero", "nodata", "nxdomain", "address", "refused"],
  )
  assert.equal(patternChoices(MODES, inputs.mode).at(-1)?.known, false)
  assert.deepEqual(patternOf(inputs, entry), { ok: true, entry })
})

test("the choices of a pattern add nothing for a known word or the answer of the group", () => {
  assert.equal(patternChoices(MODES, "nxdomain").length, MODES.length)
  assert.equal(patternChoices(MODES, "").length, MODES.length)
  assert.ok(patternChoices(MODES, "").every((choice) => choice.known))
})
