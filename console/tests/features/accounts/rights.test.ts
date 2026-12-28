// The rules of the form of the rights: the draft and the set that goes back, the choices, the checks, and
// the draft over a set that somebody else changed.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  rebase,
  refusedRow,
  type RightsDraft,
  rightsDraft,
  rightsOfDraft,
  sameRights,
  sectionLevels,
  withNewZone,
  zoneLevels,
  zoneMistake,
} from "../../../features/accounts/rights-draft.ts"
import { LEVELS, levelOfRole, SECTIONS } from "../../../lib/session/rights.ts"

type Set = Parameters<typeof rightsDraft>[0]
const NOTHING: Set = { sections: [], zones: [] }
const BASE: Set = {
  sections: [
    { section: "blocking", level: "modify" },
    { section: "clusters", level: "own" },
    { section: "cache", level: "purge" },
  ],
  zones: [
    { zone: "home.lan.", level: "delete" },
    { zone: "lab.lan.", level: "own" },
  ],
}
const withLevel = (draft: RightsDraft, section: string, level: string): RightsDraft => ({
  ...draft,
  sections: draft.sections.map((row) => (row.section === section ? { ...row, level } : row)),
})
const withZone = (draft: RightsDraft, zone: string, level = "view"): RightsDraft => {
  const next = withNewZone(draft)
  return { ...next, zones: next.zones.map((row) => (row.id === `new-${draft.made}` ? { ...row, zone, level } : row)) }
}
const without = (draft: RightsDraft, zone: string): RightsDraft => ({
  ...draft,
  zones: draft.zones.filter((row) => row.zone !== zone),
})
const levels = (draft: RightsDraft) => Object.fromEntries(draft.sections.map(({ section, level }) => [section, level]))
const zones = (draft: RightsDraft) => draft.zones.map(({ zone, level }) => `${zone} ${level}`)

test("a set goes to the form and back with no change, also with words that the console does not know", () => {
  const draft = rightsDraft(BASE)
  assert.equal(sameRights(BASE, rightsOfDraft(draft)), true)
  assert.deepEqual(
    draft.sections.map(({ section }) => section),
    [...SECTIONS, "clusters"],
  )
  // A change of another part keeps them.
  const sent = rightsOfDraft(withLevel(draft, "blocking", "")) as Set
  assert.deepEqual(sent.sections, [
    { section: "cache", level: "purge" },
    { section: "clusters", level: "own" },
  ])
  assert.deepEqual(sent.zones, BASE.zones)
})

test("each part offers its own levels, and its level on the server", () => {
  const { sections } = rightsDraft(NOTHING)
  for (const row of sections) {
    assert.deepEqual(sectionLevels(row), ["", ...LEVELS[row.section as keyof typeof LEVELS]], row.section)
  }
  const draft = withLevel(withLevel(rightsDraft(BASE), "cache", ""), "clusters", "")
  const choices = (section: string) => sectionLevels(draft.sections.find((row) => row.section === section)!)
  assert.deepEqual(choices("cache"), ["", "view", "modify", "purge"])
  assert.deepEqual(choices("clusters"), ["", "own"])
  assert.deepEqual(draft.zones.map(zoneLevels), [
    ["view", "modify", "delete"],
    ["view", "modify", "delete", "own"],
  ])
})

test("sameRights ignores the order and the spelling of a zone", () => {
  const other = {
    sections: [...BASE.sections].reverse(),
    zones: [BASE.zones[1]!, { zone: "Home.LAN", level: "delete" }],
  }
  assert.equal(sameRights(BASE, other), true)
  assert.equal(sameRights(BASE, { ...other, zones: [{ zone: "home.lan", level: "view" }] }), false)
})

test("a new zone starts with View, needs a name, and names no zone for the second time", () => {
  const draft = withNewZone(rightsDraft(BASE))
  assert.equal(draft.zones.at(-1)?.level, "view")
  assert.deepEqual(zoneMistake(draft), { id: "new-0", key: "rights.zoneMissing" })
  assert.deepEqual(zoneMistake(withZone(rightsDraft(BASE), " HOME.lan ")), { id: "new-0", key: "rights.zoneTwice" })
  assert.equal(zoneMistake(withZone(rightsDraft(BASE), "sub.home.lan")), null)
})

test("a refusal names its part or its zone by the place in the set that went out", () => {
  const draft = withZone(rightsDraft(BASE), "a b")
  const refusal = (setting: string, type = "/problems/invalid-rights") =>
    refusedRow({ type, title: "No", status: 422, setting }, draft)
  assert.deepEqual(refusal("sections[1].level"), { section: "cache" })
  assert.deepEqual(refusal("zones[2].zone"), { zone: draft.zones[2] })
  assert.equal(refusal("zones"), null)
  assert.equal(refusal("zones[9].zone"), null)
  assert.equal(refusal("zones[2].zone", "/problems/too-many-rights"), null)
})

test("rebase keeps each edit of the user, takes each other change, and names what changed", () => {
  // The user: blocking to View, home.lan. away, new.lan and both.lan in.
  let draft = without(withLevel(rightsDraft(BASE), "blocking", "view"), "home.lan.")
  draft = withNewZone(withZone(withZone(draft, "new.lan"), "both.lan", "modify"))
  const next: Set = {
    sections: [
      { section: "queries", level: "view" },
      { section: "cache", level: "purge" },
      { section: "clusters", level: "own" },
    ],
    zones: [
      { zone: "both.lan.", level: "view" },
      { zone: "home.lan.", level: "view" },
      { zone: "their.lan.", level: "delete" },
    ],
  }
  const { draft: after, moved } = rebase(BASE, next, draft)
  assert.equal(levels(after).blocking, "view")
  assert.equal(levels(after).queries, "view")
  assert.equal(levels(after).clusters, "own")
  // The row with no name yet stays. lab.lan. went away on the server, and the user did not touch it.
  assert.deepEqual(zones(after), ["both.lan. modify", "their.lan. delete", "new.lan view", " view"])
  assert.deepEqual(
    moved.map(({ what, level, mine }) => [typeof what === "string" ? what : what.key, level.key, mine?.key ?? null]),
    [
      ["groups.section.blocking", "rights.nothing", "groups.level.view"],
      ["groups.section.queries", "groups.level.view", null],
      ["both.lan", "groups.level.view", "groups.level.modify"],
      ["home.lan", "groups.level.view", "rights.nothing"],
      ["their.lan", "groups.level.delete", null],
      ["lab.lan", "rights.nothing", null],
    ],
  )
})

test("rebase over the same edit of somebody else has no line that keeps a choice", () => {
  const draft = withLevel(rightsDraft(NOTHING), "logs", "view")
  const { moved } = rebase(NOTHING, { sections: [{ section: "logs", level: "view" }], zones: [] }, draft)
  assert.deepEqual(
    moved.map(({ mine }) => mine),
    [null],
  )
})

test("levelOfRole gives what the role gives, and null for a role or a part of a newer server", () => {
  assert.equal(levelOfRole("viewer", "zones"), "view")
  assert.equal(levelOfRole("viewer", "logs"), null)
  assert.equal(levelOfRole("operator", "queries"), "delete")
  assert.equal(levelOfRole("limited", "zones"), null)
  assert.equal(levelOfRole("toString", "zones"), null)
  assert.equal(levelOfRole("operator", "clusters"), null)
})
