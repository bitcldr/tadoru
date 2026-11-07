import assert from "node:assert/strict"
import { test } from "node:test"

import type { DevicePolicy } from "../../../lib/api/devices.ts"
import {
  gateHelp,
  GATES,
  groupsNaming,
  shownGroups,
  SOURCE_MEMBERS,
  type SourceKind,
  sourceInputs,
  sourceOf,
} from "../../../features/blocklists/sources.ts"
import { readFixture } from "../../helpers.ts"

type Property = { type?: string | string[]; enum?: unknown[]; default?: unknown }

const schema = readFixture().components?.schemas?.BlockingSource as {
  properties: Record<string, Property>
  required?: string[]
}

const TYPE_OF_KIND: Record<SourceKind, string> = {
  text: "string",
  choice: "string",
  switch: "boolean",
  whole: "integer",
}

function typeOf(property: Property): string {
  const types = Array.isArray(property.type) ? property.type : [property.type]
  return types.find((name) => name !== "null") ?? ""
}

// The properties of BlockingSource that the form does not have yet. Task 1 of
// the 07.03 design (to come) adds `action` to SOURCE_MEMBERS and takes it out
// of this list.
const NOT_YET_MEMBERS = ["action"]

test("each member of a source is a property of BlockingSource, of the same type, and each property a member", () => {
  const properties = schema.properties
  const keys = Object.keys(properties).filter((key) => !NOT_YET_MEMBERS.includes(key))
  assert.deepEqual(SOURCE_MEMBERS.map((member) => member.key).sort(), keys.sort())
  for (const member of SOURCE_MEMBERS) {
    assert.equal(TYPE_OF_KIND[member.kind], typeOf(properties[member.key] ?? {}), member.key)
  }
})

test("the required members, the closed words and the defaults follow the schema", () => {
  const required = SOURCE_MEMBERS.filter((member) => member.required).map((member) => member.key)
  assert.deepEqual(required, schema.required ?? [])
  for (const member of SOURCE_MEMBERS) {
    const property = schema.properties[member.key] ?? {}
    const words = (property.enum ?? []).filter((word) => typeof word === "string")
    assert.deepEqual(member.choices ?? [], words, member.key)
    assert.equal(member.fallback, property.default, member.key)
  }
})

test("the gates are the six gates of a source", () => {
  assert.deepEqual(GATES, [
    "max_source_bytes",
    "max_invalid_percent",
    "min_rules",
    "min_share_percent",
    "max_compiled_bytes",
    "max_count_drift_percent",
  ])
})

// A source as the read gives it: each member present, null where the file
// leaves it out.
const READ = {
  id: "ours",
  action: null,
  url: "https://lists.example/ours.txt",
  path: null,
  subtree: true,
  exceptions: "source",
  format: "auto",
  refresh_hours: null,
  max_source_bytes: null,
  max_invalid_percent: null,
  min_rules: 500,
  min_share_percent: null,
  max_compiled_bytes: null,
  max_count_drift_percent: null,
}

test("the inputs of a source with a url", () => {
  const inputs = sourceInputs(READ)
  assert.equal(inputs.id, "ours")
  assert.equal(inputs.where, "url")
  assert.equal(inputs.origin, "https://lists.example/ours.txt")
  assert.equal(inputs.subtree, true)
  assert.equal(inputs.format, "auto")
  assert.equal(inputs.min_rules, "500")
  assert.equal(inputs.refresh_hours, "")
})

test("the inputs of a source with a path, and of a new source", () => {
  assert.equal(sourceInputs({ id: "mine", path: "lists/mine.txt", url: null }).where, "path")
  assert.equal(sourceInputs({ id: "mine", path: "lists/mine.txt" }).origin, "lists/mine.txt")
  const fresh = sourceInputs()
  assert.equal(fresh.where, "url")
  assert.equal(fresh.subtree, true)
  assert.equal(fresh.exceptions, "source")
})

test("an entry of the read that the user did not change equals the read", () => {
  const built = sourceOf(sourceInputs(READ), [], READ)
  assert.deepEqual(built, { ok: true, entry: READ })
})

test("a new entry leaves out subtree, exceptions and format at their defaults, and every empty member", () => {
  const inputs = { ...sourceInputs(), id: "new-list", origin: " https://lists.example/new.txt " }
  assert.deepEqual(sourceOf(inputs, ["ours"]), {
    ok: true,
    entry: { id: "new-list", url: "https://lists.example/new.txt" },
  })
})

test("a new entry keeps a member that the user changed from its default", () => {
  const inputs = { ...sourceInputs(), id: "abp", origin: "https://l.example/a", format: "abp", subtree: false }
  assert.deepEqual(sourceOf(inputs, []), {
    ok: true,
    entry: { id: "abp", url: "https://l.example/a", subtree: false, format: "abp" },
  })
})

test("a change from a url to a path takes the url out, and an empty gate goes out", () => {
  const inputs = { ...sourceInputs(READ), where: "path", origin: "lists/ours.txt", min_rules: "" }
  const built = sourceOf(inputs, [], READ)
  assert.ok(built.ok)
  assert.equal(built.entry.path, "lists/ours.txt")
  assert.equal(built.entry.url, null)
  assert.equal(built.entry.min_rules, undefined)
  assert.equal(built.entry.id, "ours")
})

test("a source added in the draft drops subtree, exceptions and format at their defaults on each edit", () => {
  const added = sourceOf({ ...sourceInputs(), id: "abp", origin: "https://l.example/a", format: "abp" }, [])
  assert.ok(added.ok)
  assert.deepEqual(added.entry, { id: "abp", url: "https://l.example/a", format: "abp" })
  const first = sourceOf({ ...sourceInputs(added.entry), format: "auto" }, [], added.entry, true)
  assert.ok(first.ok)
  assert.deepEqual(first.entry, { id: "abp", url: "https://l.example/a" })
  const second = sourceOf({ ...sourceInputs(first.entry), subtree: false }, [], first.entry, true)
  assert.ok(second.ok)
  assert.deepEqual(second.entry, { id: "abp", url: "https://l.example/a", subtree: false })
  const third = sourceOf({ ...sourceInputs(second.entry), subtree: true }, [], second.entry, true)
  assert.ok(third.ok)
  assert.deepEqual(third.entry, { id: "abp", url: "https://l.example/a" })
})

test("a source of the read keeps a default that the read held", () => {
  const built = sourceOf({ ...sourceInputs(READ), format: "abp" }, [], READ)
  assert.ok(built.ok)
  assert.equal(built.entry.subtree, true)
  assert.equal(built.entry.exceptions, "source")
  assert.equal(built.entry.format, "abp")
})

test("a member that the console does not know stays", () => {
  const before = { ...READ, later: "kept" }
  const built = sourceOf(sourceInputs(before), [], before)
  assert.ok(built.ok)
  assert.equal(built.entry.later, "kept")
})

test("an edit of an allow source of the read keeps its action and its null exceptions", () => {
  const before = { ...READ, action: "allow", exceptions: null }
  const built = sourceOf({ ...sourceInputs(before), min_rules: "50" }, [], before)
  assert.ok(built.ok)
  assert.equal(built.entry.action, "allow")
  assert.equal(built.entry.exceptions, null)
  assert.equal(built.entry.min_rules, 50)
})

test("an empty name or origin, a name that the draft holds and a gate that is not a whole number are errors", () => {
  const built = sourceOf({ ...sourceInputs(), id: "ours", origin: "", refresh_hours: "1.5" }, ["ours"])
  assert.ok(!built.ok)
  assert.deepEqual(Object.keys(built.errors).sort(), ["id", "origin", "refresh_hours"])
  assert.equal(built.errors.id?.key, "blocklists.dialog.idTaken")
  assert.equal(built.errors.origin?.key, "settings.table.required")
  assert.equal(built.errors.refresh_hours?.key, "settings.wholeNumber")
  const empty = sourceOf({ ...sourceInputs(), id: " ", origin: "https://l.example/a" }, [])
  assert.ok(!empty.ok)
  assert.equal(empty.errors.id?.key, "settings.table.required")
})

test("the id of a source of the read does not change", () => {
  const built = sourceOf({ ...sourceInputs(READ), id: "other" }, [], READ)
  assert.ok(built.ok)
  assert.equal(built.entry.id, "ours")
})

test("the help of Fewest rules says 1 for a path", () => {
  assert.equal(gateHelp("min_rules", "path").key, "blocklists.dialog.help.min_rules_path")
  assert.equal(gateHelp("min_rules", "url").key, "blocklists.dialog.help.min_rules")
  assert.equal(gateHelp("max_source_bytes", "path").key, "blocklists.dialog.help.max_source_bytes")
})

const POLICY = {
  clients: [],
  groups: [
    { name: "kids", sources: "named", resolved_sources: ["ours", "ads"] },
    { name: "office", sources: "all", resolved_sources: ["ours", "ads"] },
    { name: "guests", sources: "named", resolved_sources: ["ads"] },
  ],
} as unknown as DevicePolicy

test("groupsNaming gives the groups that name the source, and not a group of all sources", () => {
  assert.deepEqual(groupsNaming(POLICY, "ours"), ["kids"])
  assert.deepEqual(groupsNaming(POLICY, "ads"), ["kids", "guests"])
  assert.deepEqual(groupsNaming(POLICY, "none"), [])
  assert.deepEqual(groupsNaming(null, "ours"), [])
})

test("shownGroups names the groups only for an open question whose read worked and does not run", () => {
  const read = { data: POLICY, isSuccess: true, isFetching: false }
  assert.deepEqual(shownGroups("ours", read), ["kids"])
  assert.deepEqual(shownGroups(null, read), [])
  assert.deepEqual(shownGroups("ours", { ...read, isFetching: true }), [])
  assert.deepEqual(shownGroups("ours", { ...read, isSuccess: false }), [])
  assert.deepEqual(shownGroups("ours", { data: undefined, isSuccess: false, isFetching: true }), [])
})
