import assert from "node:assert/strict"
import { test } from "node:test"

import { nameEdited, nameEntryOf, nameInputs, nameOpened, otherListLine } from "../../../lib/blocking/names.ts"

const NAME = { name: "ads.example.com", note: null }

test("a name of the read that the user did not change equals the read", () => {
  assert.deepEqual(nameEntryOf(nameInputs(NAME), [], NAME), { ok: true, entry: NAME })
})

test("a new name leaves out an empty note, and an edit can change the name", () => {
  assert.deepEqual(nameEntryOf({ name: " tracker.example.net ", note: "" }, ["ads.example.com"]), {
    ok: true,
    entry: { name: "tracker.example.net" },
  })
  const built = nameEntryOf({ name: "ads.example.org", note: "the banner" }, [], NAME)
  assert.deepEqual(built, { ok: true, entry: { name: "ads.example.org", note: "the banner" } })
})

test("a name that its list holds is refused, in any case and with a trailing dot", () => {
  const built = nameEntryOf({ name: "Ads.Example.com.", note: "" }, ["ads.example.com"])
  assert.ok(!built.ok)
  assert.equal(built.errors.name?.key, "rules.dialog.nameTaken")
  const empty = nameEntryOf({ name: " ", note: "" }, [])
  assert.ok(!empty.ok)
  assert.equal(empty.errors.name?.key, "settings.table.required")
})

test("a name in the other list says which name wins", () => {
  assert.deepEqual(otherListLine("block", "ads.example.com", ["ADS.example.com"]), {
    key: "rules.dialog.allowWins",
    values: { name: "ads.example.com" },
  })
  assert.deepEqual(otherListLine("allow", "ads.example.com", ["ads.example.com"]), {
    key: "rules.dialog.blockedToo",
    values: { name: "ads.example.com" },
  })
  assert.equal(otherListLine("block", "ads.example.com", ["other.example.com"]), null)
  assert.equal(otherListLine("block", "", [""]), null)
})

test("a name with a note of spaces, left unchanged, equals the read", () => {
  const name = { name: "ads.example.com", note: " the banner\n" }
  assert.deepEqual(nameEntryOf(nameInputs(name), [], name), { ok: true, entry: name })
})

test("a name that its list holds struck out points to Undo", () => {
  const built = nameEntryOf({ name: "ads.example.com", note: "" }, ["ads.example.com"], undefined, ["ADS.example.com."])
  assert.ok(!built.ok)
  assert.equal(built.errors.name?.key, "rules.dialog.nameRemoved")
})

test("an edit that keeps its name is no taken or removed name", () => {
  const before = { name: "ads.example.com", note: null }
  const built = nameEntryOf({ name: "Ads.example.com.", note: "new" }, ["ads.example.com"], before, ["ads.example.com"])
  assert.ok(built.ok)
})

test("the form of a name is edited only while it differs from what it opened with", () => {
  const opened = nameInputs(NAME)
  assert.equal(nameEdited(opened, opened), false)
  assert.equal(nameEdited(opened, { ...opened, note: "x" }), true)
  assert.equal(nameEdited(opened, { ...opened, name: "ads.example.co" }), true)
  // A change that the user takes back is no change.
  assert.equal(nameEdited(opened, { name: "ads.example.com", note: "" }), false)
})

test("the form of a name opens with its entry, or else the name of the query log", () => {
  assert.deepEqual(nameOpened(undefined), { name: "", note: "" })
  const started = nameOpened(undefined, "img.ads.example.com")
  assert.deepEqual(started, { name: "img.ads.example.com", note: "" })
  // The name that the query log fills in is no change.
  assert.equal(nameEdited(started, { name: "img.ads.example.com", note: "" }), false)
  assert.deepEqual(nameOpened({ name: "ads.example.com", note: "x" }, "other.example"), {
    name: "ads.example.com",
    note: "x",
  })
})
