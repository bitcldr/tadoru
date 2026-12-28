// The rules of the page of a catalog zone, features/zones/catalog/catalog.ts: the rows of the
// members, the reads of the other catalog zones, the zones that "Add member" offers, the bodies,
// and the steps of the drawer and of the question.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../../lib/api/problem.ts"
import type { Applied } from "../../../../lib/api/settings.ts"
import type { CatalogMemberRow, ZoneRow } from "../../../../lib/api/zones.ts"
import type { ServerSettings } from "../../../../lib/api/settings.ts"
import { keyFor } from "../../../../lib/drafts/key.ts"
import type { SentOutcome } from "../../../../lib/drafts/save.ts"
import type { TransfersLine } from "../../../../features/zones/transfers/transfers.ts"
import {
  freeZones,
  groupsOf,
  joinBody,
  leaveBody,
  leaveStep,
  memberRows,
  membersOf,
  memberStep,
  noTransferRule,
  otherCatalogIds,
  otherCatalogs,
  type OtherCatalogs,
  queryFromLine,
  showsCatalogReach,
  zoneNames,
} from "../../../../features/zones/catalog/catalog.ts"
import { ADMIN, NONE, OPERATOR, VIEWER } from "../../../helpers.ts"

const member = (parts: Partial<CatalogMemberRow> = {}): CatalogMemberRow => ({
  zone: "example-com",
  name: "example.com.",
  label: "xcagvnti",
  groups: [],
  coo: null,
  salt: 0,
  ...parts,
})

const zone = (parts: Partial<ZoneRow> = {}): ZoneRow => ({
  id: "example-com",
  name: "example.com.",
  kind: "primary",
  enabled: true,
  signed: false,
  state: "static",
  ...parts,
})

const catalog = (members: CatalogMemberRow[], parts: Partial<ZoneRow> = {}): ZoneRow =>
  zone({ id: "catalog", name: "catalog.invalid.", kind: "catalog", catalog: { members }, ...parts })

const READY: OtherCatalogs = { kind: "ready", listings: new Map() }

const problem = (status: number, type: string, parts: Partial<Problem> = {}): Problem => ({
  type,
  title: "t",
  status,
  detail: "the words",
  ...parts,
})

test("each member row keeps the order of the read, names its id where the name does not give it, and has a dash of no group", () => {
  const rows = memberRows(
    catalog([
      member({ zone: "lab", name: "lab.example.", label: "b", groups: ["one", "two"] }),
      member({ zone: "example-com", name: "example.com.", label: "a" }),
    ]),
    READY,
    OPERATOR,
  )
  assert.deepEqual(
    rows.map((row) => [row.name, row.id, row.groups, row.label]),
    [
      ["lab.example", "lab", ["one", "two"], "b"],
      ["example.com", null, [], "a"],
    ],
  )
})

test("a salt above 0 gives the mark with the name that it meets, and a coo gives the mark of a move", () => {
  const [salted, moving, plain] = memberRows(
    catalog([
      member({ zone: "m161296", name: "m161296.example.", salt: 1, meets: "m1335177.example." }),
      member({ zone: "away", name: "away.example.", coo: "catalog2.invalid." }),
      member(),
    ]),
    READY,
    OPERATOR,
  )
  assert.deepEqual(salted?.salt, { key: "zones.catalog.salt", values: { name: "m1335177.example" } })
  assert.equal(salted?.menu, true)
  assert.equal(moving?.moving, "catalog2.invalid")
  assert.equal(moving?.menu, false, "a coo row is read-only")
  assert.equal(plain?.salt, null)
  assert.equal(plain?.moving, null)
})

test("a member that another catalog zone moves here is read-only, and one that another catalog lists with no coo here is not", () => {
  const listings = new Map([
    ["example-com", [{ catalog: "old", name: "old.invalid", coo: "CATALOG.invalid." }]],
    ["lab", [{ catalog: "other", name: "other.invalid", coo: "third.invalid." }]],
  ])
  const [here, elsewhere] = memberRows(
    catalog([member(), member({ zone: "lab", name: "lab.example." })]),
    { kind: "ready", listings },
    ADMIN,
  )
  assert.equal(here?.movingHere, "old.invalid")
  assert.equal(here?.menu, false)
  assert.equal(elsewhere?.movingHere, null)
  assert.equal(elsewhere?.menu, true)
})

test("no row has a menu for a viewer, nor while the reads of the other catalog zones load or fail", () => {
  const read = catalog([member()])
  assert.equal(memberRows(read, READY, VIEWER)[0]?.menu, false)
  assert.equal(memberRows(read, READY, NONE)[0]?.menu, false)
  assert.equal(memberRows(read, { kind: "loading" }, OPERATOR)[0]?.menu, false)
  assert.equal(memberRows(read, { kind: "failed", problem: problem(503, "x") }, OPERATOR)[0]?.menu, false)
  assert.equal(memberRows(read, READY, OPERATOR)[0]?.menu, true)
})

test("otherCatalogIds reads each other catalog zone of the list", () => {
  const list = [catalog([]), zone(), catalog([], { id: "second", name: "second.invalid." })]
  assert.deepEqual(otherCatalogIds(list, "catalog"), ["second"])
})

test("otherCatalogs loads while a read is in flight, fails on the first failure, and lists each zone of the others", () => {
  const second = catalog([member({ coo: "catalog.invalid." })], { id: "second", name: "second.invalid." })
  const list = { data: [second], error: null }
  assert.deepEqual(otherCatalogs({ data: undefined, error: null }, []), { kind: "loading" })
  assert.deepEqual(otherCatalogs(list, [{ data: undefined, error: null }]), { kind: "loading" })
  const failure = problem(503, "/problems/busy")
  assert.deepEqual(otherCatalogs({ data: undefined, error: failure }, []), { kind: "failed", problem: failure })
  // A read that failed fails the whole, also beside one that is in and one that kept older data.
  assert.deepEqual(
    otherCatalogs(list, [
      { data: second, error: null },
      { data: second, error: failure },
    ]),
    { kind: "failed", problem: failure },
  )
  const ready = otherCatalogs(list, [{ data: second, error: null }])
  assert.equal(ready.kind, "ready")
  if (ready.kind !== "ready") return
  assert.deepEqual(ready.listings.get("example-com"), [
    { catalog: "second", name: "second.invalid", coo: "catalog.invalid." },
  ])
})

test("freeZones offers each free primary by name, and leaves out each zone that a catalog cannot take", () => {
  const read = catalog([member({ zone: "listed", name: "listed.example." })])
  const list = [
    zone({ id: "zeta", name: "zeta.example." }),
    zone({ id: "alpha", name: "Alpha.example." }),
    zone({ id: "listed", name: "listed.example." }),
    zone({ id: "elsewhere", name: "elsewhere.example.", member_of: "second" }),
    zone({ id: "here", name: "here.example.", member_of: "catalog" }),
    zone({ id: "frozen", name: "frozen.example.", state: "frozen" }),
    zone({ id: "stub", name: "stub.example.", kind: "stub" }),
    zone({ id: "below", name: "lab.catalog.invalid." }),
    zone({ id: "at", name: "catalog.invalid." }),
    zone({ id: "beside", name: "mycatalog.invalid." }),
    read,
  ]
  assert.deepEqual(
    freeZones(list, read).map((row) => row.id),
    ["alpha", "beside", "zeta"],
  )
})

test("membersOf gives the members of a catalog zone, and none for a primary whose catalog names its catalog zone", () => {
  const members = [member()]
  assert.deepEqual(membersOf(catalog(members)), members)
  assert.deepEqual(membersOf(zone({ catalog: "catalog", member_of: "catalog" })), [])
  assert.deepEqual(membersOf(zone()), [])
  assert.deepEqual(membersOf(undefined), [])
  assert.deepEqual(zoneNames([], zone({ catalog: "catalog" })), new Map())
})

test("membersOf gives no member for a secondary catalog zone, whose object has a state", () => {
  const consumer: ZoneRow["catalog"] = {
    state: "valid",
    group: [],
    held: null,
    max_members: 64,
    built_in_zones: [],
    member: {},
    member_names: ["a.example."],
    members: [{ groups: [], label: "a1", leaving_to: null, name: "a.example.", profile: null, zone: "a.example" }],
    refused: [],
  }
  assert.deepEqual(membersOf(zone({ kind: "secondary_catalog", catalog: consumer })), [])
})

test("queryFromLine says that a catalog zone with no query_from answers this host alone, names the networks of a list, and warns of an empty list", () => {
  assert.deepEqual(queryFromLine({}), { phrase: { key: "zones.catalog.queryFrom", values: {} }, warn: false })
  assert.deepEqual(queryFromLine({ query_from: ["192.0.2.0/24", "2001:db8::/48"] }), {
    phrase: { key: "zones.catalog.queryFromSet", values: { networks: "192.0.2.0/24, 2001:db8::/48" } },
    warn: false,
  })
  assert.deepEqual(queryFromLine({ query_from: [] }), {
    phrase: { key: "zones.catalog.queryFromNone", values: {} },
    warn: true,
  })
})

test("the body of a join names the catalog zone, and its groups only where the user typed one", () => {
  assert.deepEqual(groupsOf(" one \n\n two\n"), ["one", "two"])
  assert.deepEqual(joinBody("catalog", "  \n"), { catalog: "catalog" })
  assert.deepEqual(joinBody("catalog", "operator-x\n  b \n"), {
    catalog: "catalog",
    catalog_groups: ["operator-x", "b"],
  })
  assert.deepEqual(leaveBody(), { catalog: null, catalog_groups: null, catalog_leaving: null, catalog_epoch: null })
})

test("the pending save keeps the zone beside the body, so the same body for another zone gets a new key", () => {
  const body = joinBody("catalog", "")
  const pending = { key: "k-1", body: { target: "example-com", body } }
  assert.equal(keyFor(pending, { target: "example-com", body: joinBody("catalog", "") }), "k-1")
  assert.notEqual(keyFor(pending, { target: "example-org", body }), "k-1")
})

const saved: SentOutcome<Applied> = { kind: "saved", answer: { command: "c", revision: 9, warnings: [] } }

test("memberStep gives the step of each answer of the drawer of Add member", () => {
  assert.deepEqual(memberStep(saved, "example.com", "catalog.invalid"), {
    kind: "close",
    notice: {
      kind: "saved",
      phrase: { key: "zones.catalog.added", values: { name: "example.com", catalog: "catalog.invalid", revision: 9 } },
      revision: 9,
    },
    leave: false,
  })
  const groups = problem(422, "/problems/invalid-configuration", { setting: "catalog_groups" })
  assert.deepEqual(memberStep({ kind: "refused", problem: groups, replay: false }, "a", "c"), {
    kind: "form",
    text: groups,
    place: "groups",
  })
  // A replay holds the first refusal in its words, so it shows above the fields.
  assert.deepEqual(memberStep({ kind: "refused", problem: groups, replay: true }, "a", "c"), {
    kind: "form",
    text: groups,
    place: "above",
  })
  const below = problem(422, "/problems/invalid-configuration", { setting: "catalog" })
  assert.deepEqual(memberStep({ kind: "refused", problem: below, replay: false }, "a", "c"), {
    kind: "form",
    text: below,
    place: "above",
  })
  assert.deepEqual(memberStep({ kind: "failed", problem: problem(409, "/problems/zone-frozen") }, "a", "c"), {
    kind: "form",
    text: { key: "zones.catalog.thawFirst", values: { name: "a" } },
    place: "above",
  })
  assert.deepEqual(memberStep({ kind: "failed", problem: problem(404, "/problems/not-found") }, "a", "c"), {
    kind: "form",
    text: { key: "zones.gone", values: { name: "a" } },
    place: "above",
  })
  assert.deepEqual(memberStep({ kind: "conflict", problem: problem(409, "/problems/stale-revision") }, "a", "c"), {
    kind: "moved",
    revision: null,
  })
  const lost = problem(0, "console/network")
  assert.deepEqual(memberStep({ kind: "unknown", problem: lost }, "a", "c"), { kind: "unknown", problem: lost })
  const other = problem(403, "/problems/forbidden")
  assert.deepEqual(memberStep({ kind: "failed", problem: other }, "a", "c"), { kind: "review", problem: other })
  assert.deepEqual(memberStep({ kind: "aborted" }, "a", "c"), { kind: "aborted" })
})

test("leaveStep gives the step of each answer of the question of Remove from catalog", () => {
  assert.deepEqual(leaveStep(saved, "example.com", "catalog.invalid"), {
    kind: "close",
    notice: {
      kind: "saved",
      phrase: { key: "zones.catalog.left", values: { name: "example.com", catalog: "catalog.invalid", revision: 9 } },
      revision: 9,
    },
    leave: false,
  })
  assert.deepEqual(leaveStep({ kind: "conflict", problem: problem(409, "/problems/stale-revision") }, "a", "c"), {
    kind: "stay",
    problem: null,
    line: "moved",
    revision: null,
  })
  const lost = problem(500, "/problems/unknown")
  assert.deepEqual(leaveStep({ kind: "unknown", problem: lost }, "a", "c"), {
    kind: "stay",
    problem: lost,
    line: "unknown",
  })
  assert.deepEqual(leaveStep({ kind: "failed", problem: problem(409, "/problems/zone-frozen") }, "a", "c"), {
    kind: "close",
    notice: { kind: "failedPhrase", phrase: { key: "zones.catalog.thawFirst", values: { name: "a" } } },
    leave: false,
  })
  assert.deepEqual(leaveStep({ kind: "failed", problem: problem(404, "/problems/not-found") }, "a", "c"), {
    kind: "close",
    notice: { kind: "info", phrase: { key: "zones.gone", values: { name: "a" } } },
    leave: false,
  })
  const refusal = problem(422, "/problems/invalid-configuration")
  assert.deepEqual(leaveStep({ kind: "refused", problem: refusal, replay: false }, "a", "c"), {
    kind: "stay",
    problem: refusal,
    line: null,
  })
  const other = problem(403, "/problems/forbidden")
  assert.deepEqual(leaveStep({ kind: "failed", problem: other }, "a", "c"), {
    kind: "stay",
    problem: other,
    line: null,
  })
  assert.deepEqual(leaveStep({ kind: "aborted" }, "a", "c"), { kind: "aborted" })
})

test("zoneNames takes the rows of the list, then the members of a read of a catalog zone", () => {
  const names = zoneNames([zone({ id: "a", name: "a.example." })], catalog([member({ zone: "b", name: "b.example." })]))
  assert.deepEqual(
    [...names],
    [
      ["a", "a.example"],
      ["b", "b.example"],
    ],
  )
  assert.deepEqual([...zoneNames()], [])
})

test("noTransferRule holds where the catalog zone names no rule, or takes the rules of [zones] and they hold none", () => {
  const line = (choice: TransfersLine["choice"]): TransfersLine[] => [{ row: "transfer", choice, entries: [] }]
  const settings = (allow: { from: string[] }[]) => ({ settings: { zones: { transfer: { allow } } } as ServerSettings })
  const none = { data: undefined, error: null }
  assert.equal(noTransferRule(line("nobody"), none), true)
  assert.equal(noTransferRule(line("these"), none), false)
  assert.equal(noTransferRule([], none), false)
  assert.equal(noTransferRule(line("dns"), { data: settings([]), error: null }), true)
  assert.equal(noTransferRule(line("dns"), { data: settings([{ from: ["192.0.2.0/24"] }]), error: null }), false)
  // While the read of the DNS settings runs or fails, the panel does not know.
  assert.equal(noTransferRule(line("dns"), none), false)
  assert.equal(noTransferRule(line("dns"), { data: undefined, error: new Error("lost") }), false)
  // A later read that failed keeps the older entries.
  assert.equal(noTransferRule(line("dns"), { data: settings([]), error: new Error("lost") }), true)
})

test("the reach of a catalog shows for a catalog zone and a secondary catalog alone", () => {
  assert.equal(showsCatalogReach("catalog"), true)
  assert.equal(showsCatalogReach("secondary_catalog"), true)
  for (const kind of ["primary", "secondary", "stub", "local_root"] as const) {
    assert.equal(showsCatalogReach(kind), false, kind)
  }
})
