import assert from "node:assert/strict"
import { test } from "node:test"

import {
  accountsToAdd,
  memberProblemKey,
  deletePhrase,
  groupChange,
  groupRoleChoices,
  groupRows,
  levelPhrase,
  nameProblem,
  rightLines,
  rightsSum,
} from "../../../features/accounts/group-view.ts"
import type { AccountGroup, GroupRole, RightsList } from "../../../lib/api/account-groups.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { english, laterWord } from "../../helpers.ts"

const NONE: RightsList = { sections: [], zones: [] }
const SOME: RightsList = {
  sections: [
    { section: "blocking", level: "modify" },
    { section: "queries", level: "delete" },
    { section: "dns_client", level: "modify" },
  ],
  zones: [
    { zone: "home.lan.", level: "view" },
    { zone: "lab.lan.", level: "delete" },
  ],
}
const words = (phrase: Phrase) => String(english(phrase.key))
const group = (parts: Partial<AccountGroup>): AccountGroup => ({
  id: "g1",
  name: "dns-team",
  role: "viewer",
  members: [],
  rights: NONE,
  tag: '"t"',
  created_at: 0,
  updated_at: 0,
  ...parts,
})

test("the sum of the rights names each part of the server and counts the zones", () => {
  assert.deepEqual(rightsSum(NONE), [])
  assert.deepEqual(rightsSum(SOME).slice(0, 3).map(words), ["Blocking", "Query log", "DNS client"])
  assert.deepEqual(rightsSum(SOME)[3], { key: "groups.zones", values: { count: 2 } })
})

test("each right shows its part or its zone, with the level in words", () => {
  assert.deepEqual(
    rightLines(SOME).map(({ what, level }) => [typeof what === "string" ? what : words(what), words(level)]),
    [
      ["Blocking", "Change"],
      ["Query log", "View and clear"],
      ["DNS client", "Use"],
      ["home.lan.", "View"],
      ["lab.lan.", "Change and delete"],
    ],
  )
})

test("a part and a level of a later server show as they come", () => {
  const rights = { sections: [{ section: laterWord("clusters"), level: laterWord("own") }], zones: [] } as RightsList
  assert.deepEqual(rightLines(rights), [
    {
      what: { key: "groups.other", values: { word: "clusters" } },
      level: { key: "groups.other", values: { word: "own" } },
    },
  ])
})

test("every part of the server and every level has its words", () => {
  const sections = [
    "zones",
    "blocking",
    "clients",
    "resolver",
    "node",
    "cache",
    "queries",
    "logs",
    "dns_client",
    "history",
  ]
  const levels = ["view", "modify", "delete"]
  const rights = { sections: sections.map((section) => ({ section, level: "view" })), zones: [] } as RightsList
  for (const phrase of rightsSum(rights)) assert.equal(typeof english(phrase.key), "string", phrase.key)
  for (const section of sections) {
    for (const level of levels) assert.equal(typeof english(levelPhrase(section, level).key), "string", section + level)
  }
})

test("groupRows keeps the order of the server and counts the members", () => {
  const rows = groupRows([
    group({ members: [{ id: "2", name: "grace" }], rights: SOME }),
    group({ id: "g2", name: "b", role: laterWord("owner") as GroupRole }),
  ])
  assert.deepEqual(
    rows.map((row) => [row.id, row.name, row.members, row.rights.length]),
    [
      ["g1", "dns-team", 1, 4],
      ["g2", "b", 0, 0],
    ],
  )
  assert.deepEqual(rows[1]?.role, { key: "accounts.roleOther", values: { role: "owner" } })
})

test("the form offers Limited first, and keeps a role that the console does not know", () => {
  assert.deepEqual(groupRoleChoices("limited"), ["limited", "viewer", "operator", "admin"])
  assert.deepEqual(groupRoleChoices("owner"), ["limited", "viewer", "operator", "admin", "owner"])
})

test("groupChange sends only what changed", () => {
  const before = { name: "a", role: "limited" as const }
  assert.equal(groupChange(before, before), null)
  assert.deepEqual(groupChange(before, { name: "b", role: "limited" }), { name: "b" })
  assert.deepEqual(groupChange(before, { name: "a", role: "admin" }), { role: "admin" })
})

test("a taken name and an invalid name show under the name, and nothing else does", () => {
  const problem = (parts: Partial<Problem>) =>
    ({ type: "/problems/invalid-group", title: "T", status: 422, ...parts }) as Problem
  assert.equal(nameProblem(problem({ type: "/problems/name-taken", status: 409 })), "T")
  assert.equal(nameProblem(problem({ setting: "name", detail: "D" })), "D")
  assert.equal(nameProblem(problem({ setting: "name" })), "T")
  assert.equal(nameProblem(problem({ setting: "role", detail: "D" })), null)
  assert.equal(nameProblem(problem({ type: "/problems/too-many-groups", status: 409 })), null)
})

test("the question of a delete says who loses what", () => {
  assert.deepEqual(deletePhrase(0), { key: "groups.deleteEmpty", values: {} })
  assert.deepEqual(deletePhrase(3), { key: "groups.deleteText", values: { count: 3 } })
})

test("accountsToAdd gives the accounts that are not in the group, by name", () => {
  const account = (id: string, name: string) => ({
    id,
    name,
    role: "viewer" as const,
    can_log_in: true,
    created_at: 1,
    updated_at: 1,
  })
  const accounts = [account("3", "linus"), account("2", "grace"), account("1", "ada")]
  const names = accountsToAdd(accounts, group({ members: [{ id: "2", name: "an old name" }] })).map(({ name }) => name)
  assert.deepEqual(names, ["ada", "linus"])
})

test("memberProblemKey has words for a group that the server cannot read, and for no other refusal", () => {
  const refusal = (type: string) => ({ type, title: "t", status: 409 })
  assert.equal(memberProblemKey(refusal("/problems/group-unread")), "groups.unread")
  assert.equal(memberProblemKey(refusal("/problems/too-many-groups")), null)
})
