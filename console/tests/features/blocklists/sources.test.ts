import assert from "node:assert/strict"
import { test } from "node:test"

import type { DevicePolicy } from "../../../lib/api/devices.ts"
import {
  actionWords,
  gateDefaults,
  gateHelp,
  gateNote,
  GATES,
  groupsNaming,
  isUploaded,
  privateField,
  shownGroups,
  SOURCE_MEMBERS,
  type SourceKind,
  sourceInputs,
  sourceOf,
  uploadPlace,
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

test("each member of a source is a property of BlockingSource, of the same type, and each property a member", () => {
  const properties = schema.properties
  const keys = Object.keys(properties)
  assert.ok(keys.includes("private"), "the fixture has no private of a source")
  assert.ok(keys.includes("action"), "the fixture has no action of a source")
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
  private: null,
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

test("a new allow entry has the action and no exceptions, whatever the form holds there", () => {
  const inputs = { ...sourceInputs(), id: "fixes", origin: "https://l.example/fixes", action: "allow" }
  assert.deepEqual(sourceOf({ ...inputs, exceptions: "global" }, []), {
    ok: true,
    entry: { id: "fixes", url: "https://l.example/fixes", action: "allow" },
  })
})

test("an entry of the read turned to allow sends exceptions null", () => {
  const built = sourceOf({ ...sourceInputs(READ), action: "allow" }, [], READ)
  assert.ok(built.ok)
  assert.equal(built.entry.action, "allow")
  assert.equal(built.entry.exceptions, null)
  assert.ok(Object.hasOwn(built.entry, "exceptions"))
})

test("a switch back to block keeps the pick of exceptions", () => {
  const picked = { ...sourceInputs(READ), exceptions: "global" }
  const allow = sourceOf({ ...picked, action: "allow" }, [], READ)
  assert.ok(allow.ok)
  assert.equal(allow.entry.exceptions, null)
  const block = sourceOf({ ...picked, action: "block" }, [], READ)
  assert.ok(block.ok)
  assert.equal(block.entry.action, null)
  assert.equal(block.entry.exceptions, "global")
})

// A second open of the form starts from the draft entry, which holds no
// exceptions for an allow list. The entry of the read gives them back.
test("a list of the read turned to allow, then back to block in a second open, equals the read", () => {
  for (const exceptions of ["source", "global"]) {
    const read = { ...READ, exceptions }
    const first = sourceOf({ ...sourceInputs(read, read), action: "allow" }, [], read, false, read)
    assert.ok(first.ok)
    assert.equal(first.entry.exceptions, null)
    const inputs = sourceInputs(first.entry, read)
    assert.equal(inputs.exceptions, exceptions)
    const second = sourceOf({ ...inputs, action: "block" }, [], first.entry, false, read)
    assert.deepEqual(second, { ok: true, entry: read })
  }
})

test("a list of the read with no action key turned to allow and back has no action key", () => {
  const read = { id: "old", url: "https://l.example/old", exceptions: "global" }
  const first = sourceOf({ ...sourceInputs(read, read), action: "allow" }, [], read, false, read)
  assert.ok(first.ok)
  const second = sourceOf({ ...sourceInputs(first.entry, read), action: "block" }, [], first.entry, false, read)
  assert.deepEqual(second, { ok: true, entry: read })
})

test("an allow list of the read keeps its null exceptions, and sourceInputs gives the default", () => {
  const read = { ...READ, action: "allow", exceptions: null }
  assert.equal(sourceInputs(read, read).exceptions, "source")
  const built = sourceOf({ ...sourceInputs(read, read), refresh_hours: "6" }, [], read, false, read)
  assert.deepEqual(built, { ok: true, entry: { ...read, refresh_hours: 6 } })
})

test("a source added in the draft as allow has no exceptions key on an edit", () => {
  const before = { id: "fixes", url: "https://l.example/fixes", action: "allow" }
  const built = sourceOf({ ...sourceInputs(before), refresh_hours: "6" }, [], before, true)
  assert.deepEqual(built, { ok: true, entry: { ...before, refresh_hours: 6 } })
  const back = sourceOf({ ...sourceInputs(before), action: "block" }, [], before, true)
  assert.deepEqual(back, { ok: true, entry: { id: "fixes", url: "https://l.example/fixes" } })
})

test("an entry with no action, from a server before the action, gets no action key", () => {
  const before = { id: "old", url: "https://l.example/old", exceptions: "global" }
  assert.deepEqual(sourceOf(sourceInputs(before), [], before), { ok: true, entry: before })
})

test("actionWords gives the words of each action", () => {
  assert.deepEqual(actionWords("block"), {
    about: "blocklists.dialog.about",
    subtree: "blocklists.dialog.subtree",
    subtreeHelp: "blocklists.dialog.help.subtree",
    askRemoveDetail: "blocklists.askRemoveDetail",
    askDeleteDetail: "blocklists.askDeleteDetail",
  })
  assert.deepEqual(actionWords("allow"), {
    about: "blocklists.dialog.aboutAllow",
    subtree: "blocklists.dialog.subtreeAllow",
    subtreeHelp: "blocklists.dialog.help.subtreeAllow",
    askRemoveDetail: "blocklists.askRemoveDetailAllow",
    askDeleteDetail: "blocklists.askDeleteDetailAllow",
  })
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

// The place of an upload, as list_path() of the server compares it: an empty
// step and a "." step are taken out, as Rust takes them out of a path.
test("a list that reads the place of an upload of its id is an uploaded list", () => {
  assert.equal(uploadPlace("ours"), "blocklists/ours.txt")
  for (const path of [
    "blocklists/ours.txt",
    "./blocklists/ours.txt",
    "blocklists/./ours.txt",
    "blocklists//ours.txt",
    " blocklists/ours.txt ",
  ]) {
    assert.equal(isUploaded({ id: "ours", path }), true, path)
  }
  for (const entry of [
    { id: "ours", path: "lists/ours.txt" },
    { id: "ours", path: "blocklists/ours.txt.bak" },
    { id: "ours", path: "blocklists/tiny.txt" },
    { id: "tiny", path: "blocklists/ours.txt" },
    { id: "ours", path: "/blocklists/ours.txt" },
    { id: "ours", path: "blocklists/Ours.txt" },
    { id: "ours", url: "https://example.org/blocklists/ours.txt" },
    { id: "ours", url: "https://example.org/ours.txt", path: null },
    { path: "blocklists/ours.txt" },
  ]) {
    assert.equal(isUploaded(entry), false, JSON.stringify(entry))
  }
})

// The form of an uploaded list keeps its place and its path.
test("the inputs of an uploaded list of the read are fixed, and sourceOf keeps its path", () => {
  const read = { id: "ours", path: "blocklists/ours.txt", format: "abp" }
  const inputs = sourceInputs(read, read)
  assert.equal(inputs.fixedOrigin, true)
  const moved = { ...inputs, where: "url", origin: "https://example.net/ours.txt", format: "auto" }
  assert.deepEqual(sourceOf(moved, [], read, false, read), {
    ok: true,
    entry: { id: "ours", path: "blocklists/ours.txt", format: "auto" },
  })
  assert.deepEqual(sourceOf({ ...inputs, origin: "" }, [], read, false, read), { ok: true, entry: read })
})

test("a list that the draft added at the place of an upload, and a list of another path, keep a free path", () => {
  const added = { id: "ours", path: "blocklists/ours.txt" }
  assert.equal(sourceInputs(added).fixedOrigin, undefined)
  const other = { id: "local", path: "lists/local.txt" }
  assert.equal(sourceInputs(other, other).fixedOrigin, undefined)
  const moved = { ...sourceInputs(other, other), origin: "lists/other.txt" }
  assert.deepEqual(sourceOf(moved, [], other, false, other), {
    ok: true,
    entry: { id: "local", path: "lists/other.txt" },
  })
})

test("a new list at a web address leaves out private while it is off, and sends true when it is on", () => {
  const inputs = { ...sourceInputs(), id: "nas", origin: "https://nas.home.arpa/block.txt" }
  assert.equal(sourceInputs().private, false)
  assert.deepEqual(sourceOf(inputs, []), { ok: true, entry: { id: "nas", url: "https://nas.home.arpa/block.txt" } })
  assert.deepEqual(sourceOf({ ...inputs, private: true }, []), {
    ok: true,
    entry: { id: "nas", url: "https://nas.home.arpa/block.txt", private: true },
  })
})

test("a list of the read keeps its null private, sends true when it turns on, and false when it turns off", () => {
  assert.equal(sourceInputs(READ).private, false)
  assert.deepEqual(sourceOf(sourceInputs(READ), [], READ), { ok: true, entry: READ })
  const on = sourceOf({ ...sourceInputs(READ), private: true }, [], READ)
  assert.ok(on.ok)
  assert.equal(on.entry.private, true)
  const marked = { ...READ, private: true }
  assert.equal(sourceInputs(marked).private, true)
  const off = sourceOf({ ...sourceInputs(marked), private: false }, [], marked)
  assert.ok(off.ok)
  assert.equal(off.entry.private, false)
})

test("a list that moves to a file of the config root takes no private", () => {
  const marked = { ...READ, private: true }
  const moved = sourceOf({ ...sourceInputs(marked), where: "path", origin: "lists/ours.txt" }, [], marked)
  assert.ok(moved.ok)
  assert.equal(moved.entry.private, null)
  assert.equal(moved.entry.path, "lists/ours.txt")
  const fresh = { ...sourceInputs(), id: "mine", where: "path", origin: "lists/mine.txt", private: true }
  const added = sourceOf(fresh, [])
  assert.ok(added.ok)
  assert.equal(Object.hasOwn(added.entry, "private"), false)
  // The inputs keep the switch, so a move back to a web address sends it again.
  const back = sourceOf({ ...fresh, where: "url", origin: "https://nas.home.arpa/block.txt" }, [])
  assert.ok(back.ok)
  assert.equal(back.entry.private, true)
})

test("privateField gives the switch to an admin, disabled in place for a path, and the value as text to every other role", () => {
  assert.equal(privateField("admin", "url"), "switch")
  assert.equal(privateField("admin", "path"), "disabled")
  for (const role of ["operator", "viewer"] as const) {
    assert.equal(privateField(role, "url"), "text")
    assert.equal(privateField(role, "path"), "text")
  }
  // A file from this computer opens the form of an upload, which has no such field.
  for (const role of ["admin", "operator", "viewer"] as const) assert.equal(privateField(role, "upload"), null)
})

test("an edit of another member of a marked list keeps its private", () => {
  const marked = { ...READ, private: true }
  assert.deepEqual(sourceOf({ ...sourceInputs(marked), refresh_hours: "6" }, [], marked), {
    ok: true,
    entry: { ...marked, refresh_hours: 6 },
  })
})

// The gates that the server reports: they differ in min_rules alone.
const LIMITS = {
  max_source_bytes: 67108864,
  max_invalid_percent: 20,
  min_rules: 100,
  min_share_percent: 50,
  max_compiled_bytes: 268435456,
  max_count_drift_percent: 5,
}
const REPORTED = { url: LIMITS, path: { ...LIMITS, min_rules: 1 } }

test("an empty gate takes the number that the server reports for the kind of the source", () => {
  const gates = gateDefaults({ min_rules: null, gate_defaults: REPORTED })
  for (const gate of GATES) {
    assert.deepEqual(gates.url[gate], { value: REPORTED.url[gate], from: "server" }, gate)
    assert.deepEqual(gates.path[gate], { value: REPORTED.path[gate], from: "server" }, gate)
  }
})

// The server takes the number of the source, then of the file, then of the
// kind, for a source with a path too.
test("a number of blocking.toml comes before the one that the server reports, for both kinds of source", () => {
  const gates = gateDefaults({ min_rules: 40, max_invalid_percent: 0, gate_defaults: REPORTED })
  for (const where of ["url", "path"] as const) {
    assert.deepEqual(gates[where].min_rules, { value: 40, from: "file" })
    assert.deepEqual(gates[where].max_invalid_percent, { value: 0, from: "file" })
    assert.deepEqual(gates[where].min_share_percent, { value: 50, from: "server" })
  }
})

test("a server that reports no defaults gives none, and the numbers of its file stay", () => {
  assert.deepEqual(gateDefaults({ min_rules: null }), { url: {}, path: {} })
  assert.deepEqual(gateDefaults({ gate_defaults: null }), { url: {}, path: {} })
  assert.deepEqual(gateDefaults({ min_rules: 40 }).path, { min_rules: { value: 40, from: "file" } })
})

test("the line of a gate says its default and where a number of the file comes from", () => {
  assert.deepEqual(gateNote({ value: 1, from: "server" }), { key: "settings.limits.fallback", values: { value: 1 } })
  assert.deepEqual(gateNote({ value: 40, from: "file" }), {
    key: "blocklists.dialog.gateFromFile",
    values: { value: 40 },
  })
  assert.equal(gateNote(undefined), undefined)
})
