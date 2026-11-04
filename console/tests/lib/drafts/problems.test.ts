import assert from "node:assert/strict"
import { test } from "node:test"

import { fieldOfProblem } from "../../../lib/drafts/draft.ts"
import type { Keyed } from "../../../lib/drafts/list-changes.ts"
import { entryOfProblem, placeOfProblem } from "../../../lib/drafts/problems.ts"

const FILE = "/srv/tadoru/config/blocking.toml"

const SENT: Record<string, readonly Keyed[]> = {
  source: [
    { key: "s-1", entry: { id: "a" } },
    { key: "s-2", entry: { id: "b" } },
    { key: "s-3", entry: { id: "c" } },
  ],
  regex: [
    { key: "r-1", entry: { pattern: "ads" } },
    { key: "r-2", entry: { pattern: "track" } },
  ],
}

test("entryOfProblem finds the entry at the place of a refusal, with its member", () => {
  assert.deepEqual(entryOfProblem({ setting: "source[2].url", file: FILE }, SENT), {
    list: "source",
    key: "s-3",
    member: "url",
  })
  assert.deepEqual(entryOfProblem({ setting: "regex[0].pattern", file: FILE }, SENT), {
    list: "regex",
    key: "r-1",
    member: "pattern",
  })
  assert.deepEqual(entryOfProblem({ setting: "source[1]" }, SENT), { list: "source", key: "s-2", member: null })
})

test("a refusal of the check at regex[1].pattern gives the key of the second sent pattern", () => {
  assert.equal(entryOfProblem({ setting: "regex[1].pattern", file: FILE }, SENT)?.key, "r-2")
})

test("entryOfProblem counts the place in the sent list, so a removed row before it does not count", () => {
  // The draft held a, a removed row, then b and c. The save sent b and c alone.
  const sent = { source: [SENT.source?.[1], SENT.source?.[2]] as Keyed[] }
  assert.equal(entryOfProblem({ setting: "source[1].url", file: FILE }, sent)?.key, "s-3")
})

test("entryOfProblem gives null for a member alone, a list alone, and a place past the end", () => {
  assert.equal(entryOfProblem({ setting: "url", file: FILE }, SENT), null)
  assert.equal(entryOfProblem({ setting: "source", file: FILE }, SENT), null)
  assert.equal(entryOfProblem({ setting: "source[3].url", file: FILE }, SENT), null)
  assert.equal(entryOfProblem({}, SENT), null)
})

test("entryOfProblem gives null for a list that the screen did not send", () => {
  assert.equal(entryOfProblem({ setting: "block[0].name", file: FILE }, SENT), null)
})

test("entryOfProblem gives null for group.kids.sources and for a place of clients.toml", () => {
  const problem = { setting: "group.kids.sources", file: "/srv/tadoru/config/clients.toml" }
  assert.equal(entryOfProblem(problem, SENT), null)
  assert.equal(entryOfProblem({ setting: "source[0].id", file: "/srv/tadoru/config/clients.toml" }, SENT), null)
})

test("fieldOfProblem gives null for a setting of clients.toml, also one with the name of a field of blocking.toml", () => {
  const problem = { setting: "group.kids.sources", file: "/srv/tadoru/config/clients.toml" }
  assert.equal(fieldOfProblem("blocking", problem, ["source"]), null)
  assert.equal(fieldOfProblem("blocking", { setting: "mode", file: "/srv/tadoru/config/clients.toml" }), null)
  assert.equal(fieldOfProblem("blocking", { setting: "mode", file: FILE })?.key, "mode")
})

test("fieldOfProblem with a scope gives only a field of the scope", () => {
  assert.equal(fieldOfProblem("server", { setting: "max_retries" }, ["max_retries"])?.key, "max_retries")
  assert.equal(fieldOfProblem("server", { setting: "max_retries" }, ["forward"]), null)
  assert.equal(fieldOfProblem("server", { setting: "forward[0].to" }, ["forward"])?.key, "forward")
})

test("fieldOfProblem with the scope source gives null for refresh_hours, and with regex for mode, which are fields of blocking.toml outside the scope", () => {
  assert.equal(fieldOfProblem("blocking", { setting: "refresh_hours", file: FILE })?.key, "refresh_hours")
  assert.equal(fieldOfProblem("blocking", { setting: "refresh_hours", file: FILE }, ["source"]), null)
  assert.equal(fieldOfProblem("blocking", { setting: "mode", file: FILE }, ["regex"]), null)
  assert.equal(fieldOfProblem("blocking", { setting: "mode", file: FILE }, ["mode", "block_v4"])?.key, "mode")
})

test("placeOfProblem gives the name of the file and then the setting of a refusal, each with its label", () => {
  assert.deepEqual(placeOfProblem({ file: "/srv/tadoru/config/clients.toml", setting: "group.kids.sources" }), [
    { label: "settings.list.file", value: "clients.toml" },
    { label: "settings.list.setting", value: "group.kids.sources" },
  ])
})

test("placeOfProblem gives a line only for each field that the server gives with a value", () => {
  assert.deepEqual(placeOfProblem({ setting: "source" }), [{ label: "settings.list.setting", value: "source" }])
  assert.deepEqual(placeOfProblem({ file: FILE }), [{ label: "settings.list.file", value: "blocking.toml" }])
  assert.deepEqual(placeOfProblem({ file: "clients.toml" }), [{ label: "settings.list.file", value: "clients.toml" }])
  assert.deepEqual(placeOfProblem({ file: "", setting: "" }), [])
  assert.deepEqual(placeOfProblem({}), [])
})
