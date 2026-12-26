// The rules of the panel "Members" of a secondary catalog, features/zones/catalog/made-members.ts:
// the rows of the members that it made, its state, the change that waits, the last sync, and the
// zones that it refused. Each code of the API document has words of its own.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { ConsumerRow, ZoneRow } from "../../../../lib/api/zones.ts"
import { consumerOf, madeMembers as madeOf } from "../../../../features/zones/catalog/made-members.ts"
import { english } from "../../../helpers.ts"

const consumer = (parts: Partial<ConsumerRow> = {}): ConsumerRow => ({
  state: "valid",
  member_names: ["partner.example."],
  max_members: 50,
  built_in_zones: [],
  member: {},
  group: [],
  members: [],
  refused: [],
  held: null,
  ...parts,
})

// The panel of a catalog that is on, unless a test turns it off.
const madeMembers = (row: ConsumerRow, enabled = true) => madeOf(row, enabled)

const HELD = { reason: "removals", serial: 9, digest: "d", adds: 1, removes: 4, changes: 2, members: 5 }

const schemas = (
  JSON.parse(readFileSync(new URL("../../../fixtures/openapi.json", import.meta.url), "utf8")) as {
    components: {
      schemas: Record<string, { enum?: string[]; properties?: Record<string, { description?: string }> }>
    }
  }
).components.schemas

// The codes that the document names in the description of a property, each in backquotes.
const codesOf = (schema: string, property: string): string[] =>
  [...(schemas[schema]?.properties?.[property]?.description ?? "").matchAll(/`([a-z][a-z-]*)`/g)].map(
    ([, code]) => code ?? "",
  )

test("consumerOf gives the object of a secondary catalog alone", () => {
  const row = consumer()
  const of = (catalog: ZoneRow["catalog"]) => consumerOf({ catalog })
  assert.equal(of(row), row)
  assert.equal(of({ members: [] }), null)
  assert.equal(of("catalog"), null)
  assert.equal(of(undefined), null)
})

test("the zones that the server answers itself lose their final dot, and an older server lists none", () => {
  const row = consumer({ built_in_zones: ["localhost.", "10.in-addr.arpa."] })
  assert.deepEqual(madeMembers(row).builtIn, ["localhost", "10.in-addr.arpa"])
  const older = { ...row, built_in_zones: undefined } as unknown as ConsumerRow
  assert.deepEqual(madeMembers(older).builtIn, [])
})

test("the members keep the order of the read, with the id under a name, the profile and the move, and no menu", () => {
  const { rows } = madeMembers(
    consumer({
      members: [
        { zone: "x1", name: "shop.partner.example.", label: "b", groups: ["fast"], profile: "fast", leaving_to: null },
        {
          zone: "lab-partner-example",
          name: "lab.partner.example.",
          label: "a",
          groups: [],
          profile: null,
          leaving_to: "other.invalid.",
        },
      ],
    }),
  )
  const plain = { salt: null, movingHere: null, menu: false }
  assert.deepEqual(rows, [
    {
      ...plain,
      zone: "x1",
      name: "shop.partner.example",
      id: "x1",
      groups: ["fast"],
      profile: "fast",
      label: "b",
      moving: null,
    },
    {
      ...plain,
      zone: "lab-partner-example",
      name: "lab.partner.example",
      id: null,
      groups: [],
      profile: null,
      label: "a",
      moving: "other.invalid",
    },
  ])
})

test("each state of the document has its words, and a state of a newer server shows as it comes", () => {
  const states = schemas.ConsumerState?.enum ?? []
  assert.equal(states.length, 11)
  for (const state of states as ConsumerRow["state"][]) {
    const { word } = madeMembers(consumer({ state }), state !== "off").state
    assert.equal(word.key, `zones.made.stateOf.${state}`)
    assert.equal(typeof english(word.key), "string", state)
  }
  assert.deepEqual(madeMembers(consumer({ state: "newer" as ConsumerRow["state"] })).state, {
    word: { key: "zones.made.stateOf.other", values: { state: "newer" } },
    color: "ochre",
  })
})

test("a state that no member changes in is crimson until somebody acts, and off is gray", () => {
  const color = (state: ConsumerRow["state"]) => madeMembers(consumer({ state }), state !== "off").state.color
  assert.equal(color("valid"), "pine")
  assert.equal(color("off"), null)
  for (const state of ["broken", "expired", "stopped", "over-limit", "failed"] as const) {
    assert.equal(color(state), "crimson", state)
  }
  for (const state of ["held", "paced", "unloaded", "pending"] as const) assert.equal(color(state), "ochre", state)
})

test("the reason of the server shows, but for a change that waits, whose reason is a code", () => {
  const reason = "the plan gives 60 against max_members of 50, so the catalog zone is not processed"
  assert.equal(madeMembers(consumer({ state: "over-limit", reason })).reason, reason)
  assert.equal(madeMembers(consumer()).reason, null)
  const held = madeMembers(consumer({ state: "held", reason: "removals", held: HELD }))
  assert.equal(held.reason, null)
  assert.deepEqual(held.held, {
    why: { key: "zones.made.heldWhy.removals", values: {} },
    counts: { key: "zones.made.heldCounts", values: { serial: 9, adds: 1, removes: 4, changes: 2, members: 5 } },
    plan: HELD,
  })
})

test("a plan of before does not wait in another state", () => {
  assert.equal(madeMembers(consumer({ state: "expired", reason: "r", held: HELD })).held, null)
  assert.equal(madeMembers(consumer({ state: "expired", reason: "r", held: HELD })).reason, "r")
})

test("a catalog that is off shows off, whatever the read still holds of the time before", () => {
  const frees_at = 1_798_037_057
  for (const row of [
    consumer(),
    consumer({ state: "held", reason: "removals", held: HELD }),
    consumer({ state: "paced", reason: "r", frees_at }),
  ]) {
    const { state, reason, held, freesAt } = madeMembers(row, false)
    assert.deepEqual(state, { word: { key: "zones.made.stateOf.off", values: {} }, color: null }, row.state)
    assert.deepEqual({ reason, held, freesAt }, { reason: null, held: null, freesAt: null }, row.state)
  }
})

test("a catalog that is on and whose read still says off waits for its next plan", () => {
  const { state, reason, held } = madeMembers(consumer({ state: "off", reason: "r", held: HELD }))
  assert.deepEqual(state, { word: { key: "zones.made.stateOf.pending", values: {} }, color: "ochre" })
  assert.deepEqual({ reason, held }, { reason: null, held: null })
})

test("each code of the document has its words: why a change waits, a refusal and the outcome of a sync", () => {
  const held = codesOf("HeldRow", "reason")
  assert.deepEqual(held, ["removals", "changed-elsewhere"])
  for (const reason of [...held, "newer"]) {
    const why = madeMembers(consumer({ state: "held", held: { ...HELD, reason } })).held?.why
    assert.equal(why?.key, `zones.made.heldWhy.${reason === "newer" ? "other" : reason}`)
    assert.equal(typeof english(why?.key ?? ""), "string", reason)
  }
  const refusals = codesOf("RefusedRow", "reason")
  assert.equal(refusals.length, 12)
  for (const reason of [...refusals, "newer"]) {
    const [refused] = madeMembers(consumer({ refused: [{ name: "a.example.", label: "a", reason }] })).refused
    assert.equal(refused?.why.key, `zones.made.refusedWhy.${reason === "newer" ? "other" : reason}`)
    assert.equal(typeof english(refused?.why.key ?? ""), "string", reason)
  }
  // The description names `unknown` twice.
  const outcomes = [...new Set(codesOf("LastSyncRow", "outcome"))]
  assert.equal(outcomes.length, 6)
  for (const outcome of outcomes) {
    const last = { at: 0, outcome, revision: null, added: 0, removed: 0, changed: 0 }
    const key = madeMembers(consumer({ last_sync: last })).lastSync?.outcome.word.key
    assert.equal(key, `zones.made.syncOf.${outcome}`)
    assert.equal(typeof english(key ?? ""), "string", outcome)
  }
})

test("a sync that applied gives its counts, and any other outcome gives none, because it changed nothing", () => {
  const last = { at: 1_798_037_057, revision: 12, added: 3, removed: 0, changed: 1 }
  const of = (outcome: string) => madeMembers(consumer({ last_sync: { ...last, outcome } })).lastSync
  assert.deepEqual(of("applied")?.counts, {
    key: "zones.made.syncCounts",
    values: { added: 3, removed: 0, changed: 1 },
  })
  assert.equal(of("applied")?.at, "2026-12-23 14:44:17")
  for (const outcome of ["unchanged", "held", "paced", "failed", "unknown"]) assert.equal(of(outcome)?.counts, null)
  assert.equal(madeMembers(consumer()).lastSync, null)
})

test("the scope, the limit, the time of the next sync and the count of the refusals that the read leaves out", () => {
  const made = madeMembers(
    consumer({
      state: "paced",
      member_names: [".", "partner.example."],
      max_members: 20,
      frees_at: 1_798_037_057,
      refused: [{ name: ".", label: "a", reason: "reserved" }],
      refused_more: 7,
    }),
  )
  assert.deepEqual(made.names, [".", "partner.example"])
  assert.equal(made.limit, 20)
  assert.equal(made.freesAt, "2026-12-23 14:44:17")
  assert.equal(made.refused[0]?.name, ".")
  assert.equal(made.more, 7)
  assert.equal(madeMembers(consumer()).freesAt, null)
  assert.equal(madeMembers(consumer()).more, 0)
})
