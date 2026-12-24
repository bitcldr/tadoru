import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import { EMPTY_ADD } from "../../../features/zones/add.ts"
import {
  fieldOfZoneProblem,
  fieldRefusal,
  refusedRow,
  refusedServer,
  showsField,
  type ZoneAction,
  zoneOutcome,
} from "../../../features/zones/outcome.ts"

const NAME = "home.arpa"

function problem(status: number, name: string, parts: Partial<Problem> = {}): Problem {
  return { type: `/problems/${name}`, title: name, status, detail: `words of ${name}`, ...parts }
}

const failed = (p: Problem): SentOutcome<unknown> => ({ kind: "failed", problem: p })
const refused = (p: Problem, replay = false): SentOutcome<unknown> => ({ kind: "refused", problem: p, replay })

test("an add with an id in use shows the words under Id", () => {
  const p = problem(409, "zone-exists")
  assert.deepEqual(zoneOutcome("add", failed(p), NAME), { kind: "field", field: "id", problem: p })
})

test("an add that fails otherwise shows the words above the form", () => {
  const p = problem(500, "internal")
  assert.deepEqual(zoneOutcome("add", failed(p), NAME), { kind: "form", problem: p })
})

test("an add refused with a 422 shows the words above the form", () => {
  for (const type of ["invalid-zone", "new-zone"]) {
    const p = problem(422, type)
    assert.deepEqual(zoneOutcome("add", refused(p), NAME), { kind: "form", problem: p })
    assert.deepEqual(zoneOutcome("add", refused(p, true), NAME), { kind: "form", problem: p })
  }
})

test("an add refused with a 400, such as a serial scheme that the server does not take, shows the words above the form", () => {
  const p = problem(400, "bad-request")
  assert.deepEqual(zoneOutcome("add", failed(p), NAME), { kind: "form", problem: p })
  assert.equal(fieldOfZoneProblem(p), null)
})

test("a stale tag of a remove or a turn on the page of one zone reads again", () => {
  const conflict: SentOutcome<unknown> = { kind: "conflict", problem: problem(409, "stale-revision") }
  for (const action of ["remove", "turnOff", "turnOn"] as const) {
    assert.deepEqual(zoneOutcome(action, conflict, NAME), { kind: "reload" })
  }
})

test("a frozen zone of a remove or a turn gives the toast to thaw it first", () => {
  for (const action of ["remove", "turnOff", "turnOn"] as const) {
    assert.deepEqual(zoneOutcome(action, failed(problem(409, "zone-frozen")), NAME), {
      kind: "toast",
      notice: { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
      reload: false,
    })
  }
})

test("a 404 of a remove, a turn, a freeze or a thaw gives the gone result with the toast that the zone is gone", () => {
  for (const action of ["remove", "turnOff", "turnOn", "freeze", "thaw"] as const) {
    assert.deepEqual(zoneOutcome(action, failed(problem(404, "zone-not-found")), NAME), {
      kind: "gone",
      notice: { kind: "info", phrase: { key: "zones.gone", values: { name: NAME } } },
    })
  }
})

test("a 422 of a remove, a turn or a freeze gives the failed toast with the words of the server", () => {
  const p = problem(422, "invalid-zone")
  for (const action of ["remove", "turnOff", "turnOn", "freeze"] as const) {
    assert.deepEqual(zoneOutcome(action, refused(p), NAME), {
      kind: "toast",
      notice: { kind: "failed", problem: p },
      reload: false,
    })
  }
})

test("another change that froze or thawed the zone first reads it again with an info toast", () => {
  assert.deepEqual(zoneOutcome("freeze", failed(problem(409, "zone-frozen")), NAME), {
    kind: "toast",
    notice: { kind: "info", phrase: { key: "zones.frozenFirst", values: { name: NAME } } },
    reload: true,
  })
  assert.deepEqual(zoneOutcome("thaw", failed(problem(409, "zone-not-frozen")), NAME), {
    kind: "toast",
    notice: { kind: "info", phrase: { key: "zones.thawedFirst", values: { name: NAME } } },
    reload: true,
  })
})

test("a 422 of a thaw shows the words of the server in the dialog", () => {
  const p = problem(422, "thaw-refused")
  assert.deepEqual(zoneOutcome("thaw", refused(p), NAME), { kind: "form", problem: p })
})

test("an unknown outcome of every action gives the line of a form", () => {
  const p = problem(503, "still-writing")
  for (const action of ["remove", "turnOff", "turnOn", "freeze", "thaw", "replace"] as const satisfies ZoneAction[]) {
    assert.deepEqual(zoneOutcome(action, { kind: "unknown", problem: p }, NAME), { kind: "unknown", problem: p })
  }
})

test("a failure of every other action gives the failed toast with the words of the server", () => {
  const p = problem(500, "internal")
  for (const action of ["remove", "turnOff", "turnOn", "freeze", "thaw", "replace"] as const satisfies ZoneAction[]) {
    assert.deepEqual(zoneOutcome(action, failed(p), NAME), {
      kind: "toast",
      notice: { kind: "failed", problem: p },
      reload: false,
    })
  }
})

test("a saved change and an aborted change", () => {
  assert.deepEqual(zoneOutcome("freeze", { kind: "saved", answer: {} }, NAME), { kind: "saved" })
  assert.deepEqual(zoneOutcome("add", { kind: "aborted" }, NAME), { kind: "aborted" })
})

test("fieldOfZoneProblem of zone-exists", () => {
  assert.equal(fieldOfZoneProblem(problem(409, "zone-exists")), "id")
})

test("fieldOfZoneProblem of the setting id or name", () => {
  assert.equal(fieldOfZoneProblem(problem(422, "invalid-zone", { setting: "name" })), "name")
  assert.equal(fieldOfZoneProblem(problem(422, "invalid-zone", { setting: "id" })), "id")
  assert.equal(fieldOfZoneProblem(problem(422, "invalid-zone", { setting: "kind" })), null)
})

test("an add refused with the setting name shows the words under Name, and its replay above the form", () => {
  const p = problem(422, "invalid-zone", { setting: "name" })
  assert.deepEqual(zoneOutcome("add", refused(p), NAME), { kind: "field", field: "name", problem: p })
  assert.deepEqual(zoneOutcome("add", refused(p, true), NAME), { kind: "form", problem: p })
})

test("a removal of a catalog zone that zones name names the first three by their names, and counts the rest", () => {
  const names = new Map([
    ["a", "a.example"],
    ["b", "b.example"],
    ["c", "c.example"],
  ])
  const inUse = (zones?: string[]) => failed(problem(409, "catalog-in-use", zones ? { zones } : {}))
  assert.deepEqual(zoneOutcome("remove", inUse(["a"]), NAME, names), {
    kind: "toast",
    notice: {
      kind: "failedPhrase",
      // One zone takes the words for one.
      phrase: { key: "zones.catalog.inUse", values: { name: NAME, zones: "a.example", count: 1 } },
    },
    reload: false,
  })
  const three = zoneOutcome("remove", inUse(["a", "b", "c"]), NAME, names)
  assert.deepEqual(three.kind === "toast" && three.notice.kind === "failedPhrase" && three.notice.phrase, {
    key: "zones.catalog.inUse",
    values: { name: NAME, zones: "a.example, b.example, c.example", count: 3 },
  })
  // An id with no name names itself.
  assert.deepEqual(zoneOutcome("remove", inUse(["a", "gone", "b", "c", "d"]), NAME, names), {
    kind: "toast",
    notice: {
      kind: "failedPhrase",
      phrase: {
        key: "zones.catalog.inUseMore",
        values: { name: NAME, zones: "a.example, gone, b.example", count: 2 },
      },
    },
    reload: false,
  })
  // With no list of zones, the toast gives the words of the server.
  const bare = problem(409, "catalog-in-use")
  assert.deepEqual(zoneOutcome("remove", failed(bare), NAME, names), {
    kind: "toast",
    notice: { kind: "failed", problem: bare },
    reload: false,
  })
})

test("fieldOfZoneProblem of an invalid-zone and a new-zone gives no field", () => {
  assert.equal(fieldOfZoneProblem(problem(422, "invalid-zone")), null)
  assert.equal(fieldOfZoneProblem(problem(422, "new-zone")), null)
})

test("a 422 of a replace shows in the dialog, and a frozen zone says to thaw first", () => {
  const p = problem(422, "invalid-zone")
  assert.deepEqual(zoneOutcome("replace", refused(p), NAME), { kind: "form", problem: p })
  assert.deepEqual(zoneOutcome("replace", failed(problem(409, "zone-frozen")), NAME), {
    kind: "toast",
    notice: { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
    reload: false,
  })
  assert.deepEqual(zoneOutcome("replace", failed(problem(404, "not-found")), NAME).kind, "gone")
})

test("fieldOfZoneProblem of the settings of a secondary, of an entry of a list too", () => {
  const field = (setting: string) => fieldOfZoneProblem(problem(422, "invalid-zone", { setting }))
  assert.equal(field("primaries"), "primaries")
  assert.equal(field("primaries[1]"), "primaries")
  assert.equal(field("primary_pins[0]"), "pins")
  assert.equal(field("primary_key"), "primaryKey")
  assert.equal(field("zonemd"), "zonemd")
  assert.equal(field("primary_client_certificate"), "clientCertificate")
  // A field of the console alone, a key of a table and a member of each object give nothing.
  assert.equal(field("pins"), null)
  assert.equal(field("transfer.primaries"), null)
  assert.equal(field("constructor"), null)
})

test("fieldRefusal gives the title, the entry from 1 and the detail, and says why plain primaries take no pins", () => {
  const t = (key: string, values: object = {}) => [key, ...Object.values(values)].join("|")
  const said = (setting: string, primaries: string[], detail?: string) =>
    fieldRefusal(problem(422, "invalid-configuration", { title: "T", setting, detail }), primaries, t)
  const plain = ["10.0.0.53"]
  assert.equal(said("primaries[0]", plain, "D"), "zones.refusedEntry|T|D|1")
  assert.equal(said("primary_key", plain, "D"), "zones.refusedField|T|D")
  assert.equal(said("zonemd", plain), "T")
  assert.equal(said("primary_pins", plain, "D"), "zones.newSecondary.plainPins zones.refusedField|T|D")
  assert.equal(
    said("primary_client_certificate", plain, "D"),
    "zones.newSecondary.plainCertificate zones.refusedField|T|D",
  )
  for (const primary of ["tls://10.0.0.53", "quic://10.0.0.53"]) {
    assert.equal(said("primary_pins[2]", [primary], "D"), "zones.refusedEntry|T|D|3")
    assert.equal(said("primary_client_certificate", [primary], "D"), "zones.refusedField|T|D")
  }
})

test("showsField gives Name to each kind but a local root, and the fields of a secondary to it and to a secondary catalog alone", () => {
  assert.equal(showsField({ ...EMPTY_ADD, kind: "local_root" }, "id"), true)
  assert.equal(showsField({ ...EMPTY_ADD, kind: "local_root" }, "name"), false)
  assert.equal(showsField({ ...EMPTY_ADD, kind: "secondary" }, "name"), true)
  for (const field of ["primaries", "primaryKey", "zonemd", "pins", "clientCertificate"] as const) {
    assert.equal(showsField({ ...EMPTY_ADD, kind: "secondary" }, field), true, field)
    assert.equal(showsField({ ...EMPTY_ADD, kind: "secondary_catalog" }, field), true, field)
    for (const kind of ["primary", "stub", "catalog", "local_root"] as const) {
      assert.equal(showsField({ ...EMPTY_ADD, kind }, field), false, `${kind} ${field}`)
    }
  }
  for (const field of ["memberNames", "maxMembers"] as const) {
    assert.equal(showsField({ ...EMPTY_ADD, kind: "secondary_catalog" }, field), true, field)
    for (const kind of ["primary", "stub", "secondary", "catalog", "local_root"] as const) {
      assert.equal(showsField({ ...EMPTY_ADD, kind }, field), false, `${kind} ${field}`)
    }
  }
})

test("fieldOfZoneProblem of the name server, its addresses and the name of one server of a stub", () => {
  const field = (setting: string) => fieldOfZoneProblem(problem(422, "invalid-zone", { setting }))
  assert.equal(field("name_server"), "nameServer")
  assert.equal(field("addresses"), "addresses")
  assert.equal(field("servers[2].name"), "server")
  assert.equal(field("servers[0].addresses[1]"), "server")
  assert.equal(field("servers[2].addresses"), "server")
  // The whole list, and a server with no part, show above the fields.
  assert.equal(field("servers"), null)
  assert.equal(field("servers[2]"), null)
  assert.equal(field("servers[2].addresses[1].port"), null)
})

test("a value that does not read marks the field of its place, and a problem with no place marks none", () => {
  const field = (setting?: string) => fieldOfZoneProblem(problem(422, "unreadable-body", { setting }))
  assert.equal(field("addresses[1]"), "addresses")
  assert.equal(field("max_members"), "maxMembers")
  assert.equal(field(), null)
})

test("the words of a refused server have the number of an address, and none for the name of its row", () => {
  const t = (key: string, values: object = {}) => [key, ...Object.values(values)].join("|")
  const refusal = problem(422, "invalid-zone", { title: "T", detail: "D", setting: "servers[2].name" })
  assert.deepEqual(refusedServer(refusal), { at: 2, part: "name" })
  assert.equal(fieldRefusal(refusal, [], t), "zones.refusedField|T|D")
  const address = { ...refusal, setting: "servers[0].addresses[1]" }
  assert.deepEqual(refusedServer(address), { at: 0, part: "addresses" })
  assert.equal(fieldRefusal(address, [], t), "zones.refusedEntry|T|D|2")
  assert.equal(refusedServer(problem(422, "invalid-zone", { setting: "primaries[2]" })), null)
})

test("a value that does not read has words of the console, because those of the server speak of the body", () => {
  const t = (key: string, values: object = {}) => [key, ...Object.values(values)].join("|")
  const said = (setting: string) =>
    fieldRefusal(problem(422, "unreadable-body", { title: "T", detail: "D", setting }), [], t)
  assert.equal(said("addresses[1]"), "zones.unreadable.address|2")
  assert.equal(said("servers[2].addresses[0]"), "zones.unreadable.address|1")
  assert.equal(said("servers[2].addresses"), "zones.unreadable.value")
  assert.equal(said("servers[2].name"), "zones.unreadable.value")
  assert.equal(said("max_members"), "zones.unreadable.value")
  assert.equal(said("primaries[1]"), "zones.unreadable.entry|2")
  assert.equal(said("primary_pins[0]"), "zones.unreadable.entry|1")
})

test("refusedRow gives the row of the form for a server of the body", () => {
  const rows = ["a.example", " ", "b.example"].map((name) => ({ name, addresses: "" }))
  const at = (setting: string) => refusedRow(problem(422, "unreadable-body", { setting }), rows)
  assert.deepEqual(at("servers[1].addresses[0]"), { row: 2, part: "addresses" })
  assert.deepEqual(at("servers[0].name"), { row: 0, part: "name" })
  assert.equal(at("servers[2].name"), null)
  assert.equal(at("servers"), null)
})

test("showsField gives the fields of an empty primary and the rows of a listed stub only where the form has them", () => {
  const primary = { ...EMPTY_ADD, name: "home.arpa" }
  const outside = { ...primary, nameServer: "ns.example.net" }
  const file = { ...primary, records: "file" } as const
  const stub = { ...primary, kind: "stub", source: "listed" } as const
  assert.equal(showsField(primary, "nameServer"), true)
  assert.equal(showsField(primary, "addresses"), true)
  assert.equal(showsField(outside, "nameServer"), true)
  assert.equal(showsField(outside, "addresses"), false)
  assert.equal(showsField(file, "nameServer"), false)
  assert.equal(showsField(file, "addresses"), false)
  assert.equal(showsField(primary, "server"), false)
  assert.equal(showsField(stub, "server"), true)
  assert.equal(showsField({ ...stub, source: "learned" }, "server"), false)
  assert.equal(showsField(stub, "nameServer"), false)
})
