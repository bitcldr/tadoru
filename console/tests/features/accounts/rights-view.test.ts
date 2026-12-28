// What one account can do: the rows of the sum with what gives each, for a role, own rights and groups on the
// same part, and what makes an administrator.
import assert from "node:assert/strict"
import { test } from "node:test"

import { adminGivers, type Giver, sumRows } from "../../../features/accounts/rights-view.ts"
import type { AccountRights } from "../../../lib/api/accounts.ts"
import { higherLevel } from "../../../lib/session/rights.ts"
import { english, laterWord } from "../../helpers.ts"

type Set = AccountRights["own"]["rights"]
const NONE: Set = { sections: [], zones: [] }
const rightsOf = (parts: Partial<Omit<AccountRights, "own">> & { own?: Set }): AccountRights => ({
  role: "limited",
  groups: [],
  ...parts,
  own: { rights: parts.own ?? NONE, tag: "t" },
  effective: parts.effective ?? { admin: false, ...NONE },
})
const group = (name: string, role: AccountRights["role"], rights: Set = NONE) => ({ id: name, name, role, rights })

// The words of a giver, short: "role.viewer", "own" or the name of the group, and its level where it is less.
const short = ({ who, role, level }: Giver) =>
  [role?.key ?? who.values.name ?? who.key.replace("rights.from", "").replace("groups.section.", ""), level?.key]
    .filter(Boolean)
    .join(" < ")
const rows = (rights: AccountRights) =>
  sumRows(rights).map(({ what, level, from }) => [
    typeof what === "string" ? what : what.key,
    level.key,
    from.map(short).join(", "),
  ])

test("a row names each giver, the role first, and the level of one that gives less", () => {
  const blocking = (level: "view" | "modify"): Set => ({ sections: [{ section: "blocking", level }], zones: [] })
  const rights = rightsOf({
    role: "viewer",
    own: blocking("modify"),
    groups: [group("dns-team", "limited", blocking("modify")), group("night", "limited", blocking("view"))],
    effective: { admin: false, ...blocking("modify") },
  })
  assert.deepEqual(rows(rights), [
    [
      "groups.section.blocking",
      "groups.level.modify",
      "role.viewer < groups.level.view, Own, dns-team, night < groups.level.view",
    ],
  ])
})

test("a group gives by its role and by its rights, and stands in a row once with the higher level", () => {
  const cache: Set = { sections: [{ section: "cache", level: "modify" }], zones: [] }
  const rights = rightsOf({
    groups: [group("viewers", "viewer", cache), group("empty", "limited")],
    effective: {
      admin: false,
      sections: [
        { section: "cache", level: "modify" },
        { section: "history", level: "view" },
      ],
      zones: [],
    },
  })
  assert.deepEqual(rows(rights), [
    ["groups.section.cache", "groups.level.modify", "viewers"],
    ["groups.section.history", "groups.level.view", "viewers"],
  ])
})

test("the row of a zone takes the higher level of the two, and names Every zone at each level", () => {
  const zones = (level: "view" | "modify" | "delete"): Set["zones"] => [{ zone: "home.lan.", level }]
  const sections = (level: "view" | "modify" | null): Set["sections"] =>
    level === null ? [] : [{ section: "zones", level }]
  const play = (every: "view" | "modify" | null, own: "view" | "delete") =>
    rows(
      rightsOf({
        own: { sections: sections(every), zones: zones(own) },
        effective: { admin: false, sections: sections(every), zones: zones(own) },
      }),
    ).at(-1)
  assert.deepEqual(play("modify", "view"), ["home.lan", "groups.level.modify", "zones, Own < groups.level.view"])
  assert.deepEqual(play("view", "delete"), ["home.lan", "groups.level.delete", "zones < groups.level.view, Own"])
  assert.deepEqual(play("view", "view"), ["home.lan", "groups.level.view", "zones, Own"])
  assert.deepEqual(play(null, "view"), ["home.lan", "groups.level.view", "Own"])
})

test("a part and a level of a newer server show as they come, with their giver", () => {
  const later = { sections: [{ section: laterWord("clusters"), level: laterWord("own") }], zones: [] } as Set
  const [row] = sumRows(rightsOf({ own: later, effective: { admin: false, ...later } }))
  assert.equal(typeof row?.what === "string" ? "" : row?.what.values.word, "clusters")
  assert.equal(row?.level.values.word, "own")
  assert.deepEqual(row?.from.map(short), ["Own"])
})

test("an administrator is one by the role, by each group with that role, or both", () => {
  const admin = { admin: true, ...NONE }
  const groups = [group("root-team", "admin"), group("viewers", "viewer")]
  assert.deepEqual(adminGivers(rightsOf({ role: "admin", groups, effective: admin })).map(short), [
    "role.admin",
    "root-team",
  ])
  assert.deepEqual(adminGivers(rightsOf({ groups, effective: admin })).map(short), ["root-team"])
  assert.deepEqual(adminGivers(rightsOf({ groups: [] })), [])
})

test("each giver has English words", () => {
  for (const key of ["rights.fromRole", "rights.fromGroup", "rights.fromOwn", "rights.fromLess"]) {
    assert.equal(typeof english(key), "string", key)
  }
})

test("higherLevel puts nothing under a level, and a newer level under a known one", () => {
  assert.equal(higherLevel(null, null), null)
  assert.equal(higherLevel(null, "view"), "view")
  assert.equal(higherLevel("modify", "view"), "modify")
  assert.equal(higherLevel("view", "delete"), "delete")
  assert.equal(higherLevel("own", "view"), "view")
})
