import assert from "node:assert/strict"
import { test } from "node:test"

import type { Revision } from "../../../lib/api/revisions.ts"
import { keyFor } from "../../../lib/drafts/key.ts"
import {
  afterRollBack,
  canRollBack,
  markedRevision,
  notInListPhrase,
  revisionRows,
  rollBackQuestion,
  rolledBackPhrase,
  rollBackTag,
  runningRevision,
  stalePhrase,
  stateInfoKey,
} from "../../../features/history/view.ts"
import { laterWord, serverTag, withZone } from "../../helpers.ts"

// 2026-10-19 01:40:12 UTC, which is 10-18 21:40:12 in New York.
const AT = Date.UTC(2026, 9, 19, 1, 40, 12) / 1000

// A row carries the tag of its revision unless parts say otherwise. It does
// not run unless parts say so. It carries no `restorable` unless parts give
// one, as an older server of contract 2 sends it, so the rollback guesses.
function revision(parts: Partial<Revision> = {}): Revision {
  const row: Partial<Revision> = {
    tag: serverTag(parts.revision ?? 42),
    running: false,
    revision: 42,
    command: "c-42",
    summary: "set max_retries to 4 in server.toml",
    origin: "api",
    actor: "dana",
    state: "activated",
    at: AT,
    ...parts,
  }
  return row as Revision
}

function onlyRow(parts: Partial<Revision>) {
  const row = revisionRows([revision(parts)])[0]
  assert.ok(row)
  return row
}

// Revisions from `newest` down to `oldest`, each one activated. The newest
// runs.
function activated(newest: number, oldest: number): Revision[] {
  const rows: Revision[] = []
  for (let n = newest; n >= oldest; n--) rows.push(revision({ revision: n, command: `c-${n}`, running: n === newest }))
  return rows
}

test("revisionRows keeps the order of the server", () => {
  const rows = revisionRows([revision({ revision: 43 }), revision({ revision: 42 }), revision({ revision: 41 })])
  assert.deepEqual(
    rows.map((row) => row.revision),
    [43, 42, 41],
  )
})

test("revisionRows gives the actor of an api row as it is", () => {
  assert.equal(onlyRow({ origin: "api", actor: "dana" }).who, "dana")
  assert.equal(onlyRow({ origin: "api", actor: "uid:998" }).who, "uid:998")
})

test("revisionRows gives the word of the server for an api row with no actor", () => {
  assert.deepEqual(onlyRow({ origin: "api", actor: null }).who, {
    key: "revisions.origin.other",
    values: { origin: "api" },
  })
})

test("revisionRows names the origin of a row from the file and from the cluster", () => {
  assert.deepEqual(onlyRow({ origin: "filesystem", actor: "uid:998" }).who, {
    key: "revisions.origin.filesystem",
    values: {},
  })
  assert.deepEqual(onlyRow({ origin: "cluster", actor: undefined }).who, {
    key: "revisions.origin.cluster",
    values: {},
  })
})

test("revisionRows names the origin of a row from the serial witness", () => {
  assert.deepEqual(onlyRow({ origin: "witness", actor: undefined }).who, {
    key: "revisions.origin.witness",
    values: {},
  })
})

// The server gives the zone as the actor of these origins. The page shows the
// word of the origin, as it does for the serial witness.
test("revisionRows names the origin of a row from a dynamic update and from ACME", () => {
  assert.deepEqual(onlyRow({ origin: "dynamic-update", actor: "example.com" }).who, {
    key: "revisions.origin.dynamic-update",
    values: {},
  })
  assert.deepEqual(onlyRow({ origin: "acme", actor: "example.com" }).who, {
    key: "revisions.origin.acme",
    values: {},
  })
})

// The server gives the id of the catalog as the actor of a sync of a secondary
// catalog zone. The page shows the word of the origin, as it does for a dynamic
// update.
test("revisionRows names the origin of a row from the sync of a catalog zone", () => {
  assert.deepEqual(onlyRow({ origin: "catalog", actor: "catalog-example" }).who, {
    key: "revisions.origin.catalog",
    values: {},
  })
})

test("revisionRows gives the word of the server for an unknown origin", () => {
  assert.deepEqual(onlyRow({ origin: laterWord("replica") }).who, {
    key: "revisions.origin.other",
    values: { origin: "replica" },
  })
})

test("revisionRows gives the word and the color of each state", () => {
  const rows = revisionRows([
    revision({ revision: 46, state: "received" }),
    revision({ revision: 45, state: "staged" }),
    revision({ revision: 44, state: "failed", problem: "The configuration would not be valid" }),
    revision({ revision: 43, state: "activated", running: true }),
    revision({ revision: 42, state: "activated" }),
    revision({ revision: 41, state: laterWord("settling") }),
  ])
  assert.deepEqual(
    rows.map((row) => row.state),
    [
      { key: "revisions.stateWord.interrupted", values: {}, color: "ochre" },
      { key: "revisions.stateWord.interrupted", values: {}, color: "ochre" },
      { key: "revisions.stateWord.refused", values: {}, color: "crimson" },
      { key: "revisions.stateWord.running", values: {}, color: "pine" },
      { key: "revisions.stateWord.applied", values: {}, color: "pine" },
      { key: "revisions.stateWord.other", values: { state: "settling" }, color: "ochre" },
    ],
  )
})

// "Refused" does not say what the server refused, so it alone has a tip.
test("stateInfoKey gives a tip to Refused alone", () => {
  const rows = revisionRows([
    revision({ revision: 45, state: "staged" }),
    revision({ revision: 44, state: "failed", problem: "The configuration would not be valid" }),
    revision({ revision: 43, state: "activated", running: true }),
    revision({ revision: 42, state: "activated" }),
    revision({ revision: 41, state: laterWord("settling") }),
  ])
  assert.deepEqual(
    rows.map((row) => stateInfoKey(row.state)),
    [null, "revisions.stateInfo.refused", null, null, null],
  )
})

test("revisionRows gives the problem of a failed row only", () => {
  assert.equal(onlyRow({ state: "failed", problem: "bad port" }).problem, "bad port")
  assert.equal(onlyRow({ state: "failed", problem: null }).problem, null)
  assert.equal(onlyRow({ state: "activated", problem: "bad port" }).problem, null)
})

test("revisionRows gives the summary of the server as it is", () => {
  assert.equal(onlyRow({ summary: "replace server.toml" }).summary, "replace server.toml")
})

test("revisionRows gives the time in the zone of the browser", () => {
  withZone("America/New_York", () => {
    assert.equal(onlyRow({ at: AT }).time, "10-18 21:40:12")
  })
})

test("runningRevision gives the row that the server marks running, not the newest activated row", () => {
  const rows = [
    revision({ revision: 44, state: "failed" }),
    revision({ revision: 43, state: "activated" }),
    revision({ revision: 42, state: "activated", running: true }),
  ]
  assert.equal(runningRevision(rows)?.revision, 42)
  assert.equal(revisionRows(rows)[1]?.state.key, "revisions.stateWord.applied")
  assert.equal(revisionRows(rows)[2]?.state.key, "revisions.stateWord.running")
})

// A row as an older server of contract 2 sends it, with no `running`.
function withoutRunning(row: Revision): Revision {
  const copy: Partial<Revision> = { ...row }
  delete copy.running
  return copy as Revision
}

test("runningRevision of an older server with no running field gives the newest activated row", () => {
  const rows = [
    revision({ revision: 44, state: "failed" }),
    revision({ revision: 43, state: "activated" }),
    revision({ revision: 42, state: "activated" }),
  ].map(withoutRunning)
  assert.equal(runningRevision(rows)?.revision, 43)
  assert.equal(revisionRows(rows)[1]?.state.key, "revisions.stateWord.running")
  assert.equal(rollBackTag(rows), serverTag(43))
  const older = rows[2]
  assert.ok(older)
  assert.equal(canRollBack(older, rows, "admin"), true)
  assert.equal(runningRevision(rows.filter((row) => row.state !== "activated")), null)
})

test("runningRevision gives null when no row loaded runs", () => {
  assert.equal(runningRevision([]), null)
  assert.equal(runningRevision(activated(43, 41).map((row) => ({ ...row, running: false }))), null)
})

test("canRollBack is false for a viewer and true for an operator and an admin", () => {
  const rows = activated(43, 40)
  const row = rows[1]
  assert.ok(row)
  assert.equal(canRollBack(row, rows, "viewer"), false)
  assert.equal(canRollBack(row, rows, "operator"), true)
  assert.equal(canRollBack(row, rows, "admin"), true)
})

test("canRollBack is false on the running row", () => {
  const rows = activated(43, 40)
  const running = rows[0]
  assert.ok(running)
  assert.equal(canRollBack(running, rows, "admin"), false)
})

test("canRollBack is false on a failed row and on an interrupted row", () => {
  const failed = revision({ revision: 42, state: "failed" })
  const staged = revision({ revision: 41, state: "staged" })
  const rows = [revision({ revision: 43, running: true }), failed, staged, revision({ revision: 40 })]
  assert.equal(canRollBack(failed, rows, "admin"), false)
  assert.equal(canRollBack(staged, rows, "admin"), false)
})

test("canRollBack is false on a row above the running one and with no running row", () => {
  const newer = revision({ revision: 44, state: "failed" })
  assert.equal(canRollBack(newer, [newer, revision({ revision: 43, running: true })], "admin"), false)
  const lone = revision({ revision: 41, state: "failed" })
  assert.equal(canRollBack(lone, [lone], "admin"), false)
})

test("canRollBack is false on every row when the running row is not loaded", () => {
  const rows = activated(43, 40).map((row) => ({ ...row, running: false }))
  for (const row of rows) assert.equal(canRollBack(row, rows, "admin"), false, String(row.revision))
})

test("canRollBack is true on the 10th activated row below the running one and false on the 11th", () => {
  // The running revision 60, then 11 activated rows, with a failed row
  // between them that does not count.
  const rows = [...activated(60, 55), revision({ revision: 54, state: "failed" }), ...activated(53, 48)]
  const tenth = rows.find((row) => row.revision === 49)
  const eleventh = rows.find((row) => row.revision === 48)
  assert.ok(tenth && eleventh)
  assert.equal(canRollBack(tenth, rows, "operator"), true)
  assert.equal(canRollBack(eleventh, rows, "operator"), false)
})

// Rows as the server of #334 sends them: each carries `restorable`, and the
// listed revisions are the ones that a rollback can reach.
function marked(rows: Revision[], restorable: readonly number[]): Revision[] {
  return rows.map((row) => ({ ...row, restorable: restorable.includes(row.revision) }))
}

test("with restorable, canRollBack offers exactly the rows that the server marks", () => {
  // The guess would offer 59 to 50. The server says otherwise: 57 is gone,
  // and it still keeps 48, the 12th row below the running one.
  const rows = marked(activated(60, 45), [59, 58, 56, 48])
  const offered = rows.filter((row) => canRollBack(row, rows, "operator")).map((row) => row.revision)
  assert.deepEqual(offered, [59, 58, 56, 48])
})

test("with restorable, canRollBack offers nothing where every row reads false", () => {
  const rows = marked(activated(43, 40), [])
  for (const row of rows) assert.equal(canRollBack(row, rows, "admin"), false, String(row.revision))
})

test("with restorable, canRollBack keeps the role and the tag of the running row", () => {
  const rows = marked(activated(43, 40), [42])
  const row = rows[1]
  assert.ok(row)
  assert.equal(canRollBack(row, rows, "viewer"), false)
  assert.equal(canRollBack(row, rows, "admin"), true)
  const untagged = rows.map((other) => (other.running ? { ...other, tag: null } : other))
  const same = untagged[1]
  assert.ok(same)
  assert.equal(canRollBack(same, untagged, "admin"), false)
})

test("with restorable, a row of an older page offers a rollback", () => {
  // The first page and an older page, as pagesLoaded joins them.
  const rows = marked([...activated(260, 61), ...activated(60, 40).map((row) => ({ ...row, running: false }))], [41])
  const older = rows.find((row) => row.revision === 41)
  assert.ok(older)
  assert.equal(canRollBack(older, rows, "operator"), true)
})

test("without restorable on any row, canRollBack keeps the guess of the 10 newest activated rows", () => {
  const rows = activated(60, 45)
  const offered = rows.filter((row) => canRollBack(row, rows, "operator")).map((row) => row.revision)
  assert.deepEqual(offered, [59, 58, 57, 56, 55, 54, 53, 52, 51, 50])
})

test("rollBackTag gives the tag of the running row as the server sent it", () => {
  const rows = [revision({ revision: 44, state: "failed", tag: null }), ...activated(43, 41)]
  assert.equal(rollBackTag(rows), serverTag(43))
  assert.equal(rollBackTag([revision({ state: "failed", tag: null })]), null)
  assert.equal(rollBackTag([]), null)
})

test("with no tag on the running row, rollBackTag gives null and no row offers a rollback", () => {
  for (const tag of [null, undefined, ""]) {
    const rows = [revision({ revision: 43, tag, running: true }), revision({ revision: 42 })]
    const older = rows[1]
    assert.ok(older)
    assert.equal(rollBackTag(rows), null)
    assert.equal(canRollBack(older, rows, "admin"), false)
  }
  // A missing tag on an older row does not matter: the rollback sends the
  // tag of the running row.
  const rows = [revision({ revision: 43, running: true }), revision({ revision: 42, tag: null })]
  const older = rows[1]
  assert.ok(older)
  assert.equal(canRollBack(older, rows, "admin"), true)
})

test("rollBackQuestion asks before a rollback", () => {
  assert.deepEqual(rollBackQuestion(38), {
    title: { key: "revisions.askTitle", values: { revision: 38 } },
    description: { key: "revisions.askDescription", values: { revision: 38 } },
    action: { key: "revisions.askAction", values: {} },
  })
})

test("rolledBackPhrase names the old revision and the new one", () => {
  assert.deepEqual(rolledBackPhrase(38, 44), { key: "revisions.rolledBack", values: { revision: 38, created: 44 } })
})

test("stalePhrase asks the user to look at the list again", () => {
  assert.deepEqual(stalePhrase(), { key: "revisions.stale", values: {} })
})

// A random source that gives the same bytes each time, so a new key is known.
const ONES = (bytes: Uint8Array<ArrayBuffer>) => bytes.fill(1)
const NEW_KEY = "01".repeat(16)
const PROBLEM = { type: "/problems/network", title: "No answer", status: 0 }

test("a second rollback of the same revision sends the key of the first after no answer", () => {
  const sent = { key: keyFor(null, 38, ONES), body: 38 }
  assert.equal(sent.key, NEW_KEY)
  const after = afterRollBack(sent, { kind: "unknown", problem: PROBLEM })
  assert.equal(after.pending, sent)
  assert.equal(
    keyFor(after.pending, 38, () => new Uint8Array(16)),
    NEW_KEY,
  )
  assert.equal(
    keyFor(after.pending, 39, () => new Uint8Array(16)),
    "00".repeat(16),
  )
  assert.equal(afterRollBack(sent, { kind: "failed", problem: PROBLEM }).pending, sent)
})

test("a rollback whose outcome is known takes a new key the next time", () => {
  const sent = { key: "k-38", body: 38 }
  assert.equal(afterRollBack(sent, { kind: "saved", revision: 44, stillStored: [] }).pending, null)
  assert.equal(afterRollBack(sent, { kind: "refused", problem: PROBLEM, replay: false }).pending, null)
  assert.equal(afterRollBack(sent, { kind: "conflict", problem: PROBLEM }).pending, null)
})

test("afterRollBack gives the toasts of each outcome", () => {
  const sent = { key: "k-38", body: 38 }
  const stored = { column: "client", rows: 3, clear_with: "DELETE /api/queries" } as const
  assert.deepEqual(afterRollBack(sent, { kind: "saved", revision: 44, stillStored: [stored] }).notices, [
    { kind: "saved", phrase: rolledBackPhrase(38, 44), revision: 44 },
    { kind: "info", phrase: { key: "settings.stillStored.client", values: { count: 3 } } },
  ])
  const waiting = afterRollBack(sent, { kind: "saved", revision: 44, stillStored: [], waits: ["udp_workers"] })
  assert.deepEqual(waiting.notices, [
    { kind: "saved", phrase: rolledBackPhrase(38, 44), revision: 44 },
    { kind: "info", phrase: { key: "settings.waitsRestart", values: { count: 1 } } },
  ])
  assert.deepEqual(afterRollBack(sent, { kind: "conflict", problem: PROBLEM }).notices, [
    { kind: "info", phrase: stalePhrase() },
  ])
  for (const kind of ["unknown", "failed"] as const) {
    assert.deepEqual(afterRollBack(sent, { kind, problem: PROBLEM }).notices, [{ kind: "failed", problem: PROBLEM }])
  }
  assert.deepEqual(afterRollBack(sent, { kind: "refused", problem: PROBLEM, replay: false }).notices, [
    { kind: "failed", problem: PROBLEM },
  ])
})

test("markedRevision reads a whole revision from the address", () => {
  assert.equal(markedRevision("42"), 42)
  assert.equal(markedRevision("0"), 0)
})

test("markedRevision gives null for no value or a value that is not a revision", () => {
  for (const value of [null, "", "-1", "4.2", "42a", " 42", "1e3"]) {
    assert.equal(markedRevision(value), null, String(value))
  }
})

test("notInListPhrase names the revision that the list does not hold", () => {
  assert.deepEqual(notInListPhrase(42), { key: "revisions.notInList", values: { revision: 42 } })
})
