import assert from "node:assert/strict"
import { test } from "node:test"

import { fieldOfProblem } from "../../../lib/drafts/draft.ts"
import type { Keyed } from "../../../lib/drafts/list-changes.ts"
import { entryOfProblem, placeOfProblem } from "../../../lib/drafts/problems.ts"

const FILE = "/srv/tadoru/config/blocking.toml"
const CLIENTS = "/srv/tadoru/config/clients.toml"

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
  assert.deepEqual(entryOfProblem({ setting: "source[2].url", file: FILE }, SENT, "blocking.toml"), {
    list: "source",
    key: "s-3",
    member: "url",
  })
  assert.deepEqual(entryOfProblem({ setting: "regex[0].pattern", file: FILE }, SENT, "blocking.toml"), {
    list: "regex",
    key: "r-1",
    member: "pattern",
  })
  assert.deepEqual(entryOfProblem({ setting: "source[1]" }, SENT, "blocking.toml"), {
    list: "source",
    key: "s-2",
    member: null,
  })
})

test("a refusal of the check at regex[1].pattern gives the key of the second sent pattern", () => {
  assert.equal(entryOfProblem({ setting: "regex[1].pattern", file: FILE }, SENT, "blocking.toml")?.key, "r-2")
})

test("entryOfProblem counts the place in the sent list, so a removed row before it does not count", () => {
  // The draft held a, a removed row, then b and c. The save sent b and c alone.
  const sent = { source: [SENT.source?.[1], SENT.source?.[2]] as Keyed[] }
  assert.equal(entryOfProblem({ setting: "source[1].url", file: FILE }, sent, "blocking.toml")?.key, "s-3")
})

test("entryOfProblem gives null for a member alone, a list alone, and a place past the end", () => {
  assert.equal(entryOfProblem({ setting: "url", file: FILE }, SENT, "blocking.toml"), null)
  assert.equal(entryOfProblem({ setting: "source", file: FILE }, SENT, "blocking.toml"), null)
  assert.equal(entryOfProblem({ setting: "source[3].url", file: FILE }, SENT, "blocking.toml"), null)
  assert.equal(entryOfProblem({}, SENT, "blocking.toml"), null)
})

test("entryOfProblem gives null for a refused name of block, which the server names by its list alone", () => {
  const sent = { block: [{ key: "b-1", entry: { name: "bad..name" } }] }
  assert.equal(entryOfProblem({ setting: "block", file: FILE }, sent, "blocking.toml"), null)
})

test("entryOfProblem gives null for a list that the screen did not send", () => {
  assert.equal(entryOfProblem({ setting: "block[0].name", file: FILE }, SENT, "blocking.toml"), null)
})

test("entryOfProblem gives null for group.kids.sources and for a place of clients.toml", () => {
  const problem = { setting: "group.kids.sources", file: "/srv/tadoru/config/clients.toml" }
  assert.equal(entryOfProblem(problem, SENT, "blocking.toml"), null)
  assert.equal(
    entryOfProblem({ setting: "source[0].id", file: "/srv/tadoru/config/clients.toml" }, SENT, "blocking.toml"),
    null,
  )
})

// The lists of clients.toml, as the devices page sends them.
const DEVICES: Record<string, readonly Keyed[]> = {
  client: [
    { key: "c-1", entry: { name: "laptop", group: null } },
    { key: "c-2", entry: { name: "kids-tablet", group: "kids" } },
  ],
  group: [
    { key: "g-1", entry: { name: "default", sources: "all" } },
    { key: "g-2", entry: { name: "kids", sources: ["ours"] } },
  ],
}

test("entryOfProblem finds the entry at a place of client and of group in clients.toml", () => {
  assert.deepEqual(entryOfProblem({ setting: "client[1].subnets", file: CLIENTS }, DEVICES, "clients.toml"), {
    list: "client",
    key: "c-2",
    member: "subnets",
  })
  assert.deepEqual(entryOfProblem({ setting: "group[0].nosuch", file: CLIENTS }, DEVICES, "clients.toml"), {
    list: "group",
    key: "g-1",
    member: "nosuch",
  })
})

test("entryOfProblem finds a group of clients.toml by the name in group.<name>.<member>", () => {
  assert.deepEqual(entryOfProblem({ setting: "group.kids.sources", file: CLIENTS }, DEVICES, "clients.toml"), {
    list: "group",
    key: "g-2",
    member: "sources",
  })
  assert.equal(entryOfProblem({ setting: "group.default.block_v4" }, DEVICES, "clients.toml")?.key, "g-1")
  assert.deepEqual(entryOfProblem({ setting: "group.kids", file: CLIENTS }, DEVICES, "clients.toml"), {
    list: "group",
    key: "g-2",
    member: null,
  })
})

test("entryOfProblem gives null for a group name that the sent list does not hold, and for a list that was not sent", () => {
  assert.equal(entryOfProblem({ setting: "group.guests.sources", file: CLIENTS }, DEVICES, "clients.toml"), null)
  const clientsOnly = { client: DEVICES.client ?? [] }
  assert.equal(entryOfProblem({ setting: "group.kids.sources", file: CLIENTS }, clientsOnly, "clients.toml"), null)
  assert.equal(entryOfProblem({ setting: "group[1].mode", file: CLIENTS }, clientsOnly, "clients.toml"), null)
})

test("entryOfProblem gives null for a member alone and a list alone of clients.toml", () => {
  assert.equal(entryOfProblem({ setting: "subnets", file: CLIENTS }, DEVICES, "clients.toml"), null)
  assert.equal(entryOfProblem({ setting: "name", file: CLIENTS }, DEVICES, "clients.toml"), null)
  assert.equal(entryOfProblem({ setting: "client", file: CLIENTS }, DEVICES, "clients.toml"), null)
  assert.equal(entryOfProblem({ setting: "group", file: CLIENTS }, DEVICES, "clients.toml"), null)
})

test("a refusal of blocking.toml marks no entry of clients.toml", () => {
  assert.equal(entryOfProblem({ setting: "regex[0].groups", file: FILE }, DEVICES, "clients.toml"), null)
  assert.equal(entryOfProblem({ setting: "group[1].sources", file: FILE }, DEVICES, "clients.toml"), null)
  assert.equal(entryOfProblem({ setting: "group.kids.sources", file: FILE }, DEVICES, "clients.toml"), null)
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
