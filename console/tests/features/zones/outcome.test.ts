import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import { fieldOfZoneProblem, type ZoneAction, zoneOutcome } from "../../../features/zones/outcome.ts"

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
