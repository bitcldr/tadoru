import assert from "node:assert/strict"
import { test } from "node:test"

import type { Revision } from "../../../lib/api/revisions.ts"
import {
  canRollBack,
  headerPhrase,
  ifMatchOf,
  markedRevision,
  notInListPhrase,
  revisionRows,
  rollBackKey,
  rollBackPendingAfter,
  rollBackQuestion,
  rolledBackPhrase,
  runningRevision,
  stalePhrase,
} from "../../../lib/revisions/view.ts"
import { withZone } from "../../helpers.ts"

// 2026-10-19 01:40:12 UTC, which is 10-18 21:40:12 in New York.
const AT = Date.UTC(2026, 9, 19, 1, 40, 12) / 1000

function revision(parts: Partial<Revision> = {}): Revision {
  return {
    revision: 42,
    command: "c-42",
    summary: "set max_retries to 4 in server.toml",
    origin: "api",
    actor: "dana",
    state: "activated",
    at: AT,
    ...parts,
  }
}

function onlyRow(parts: Partial<Revision>) {
  const row = revisionRows([revision(parts)])[0]
  assert.ok(row)
  return row
}

// Revisions from `newest` down to `oldest`, each one activated.
function activated(newest: number, oldest: number): Revision[] {
  const rows: Revision[] = []
  for (let n = newest; n >= oldest; n--) rows.push(revision({ revision: n, command: `c-${n}` }))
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

test("revisionRows gives the word of the server for an unknown origin", () => {
  assert.deepEqual(onlyRow({ origin: "replica" }).who, { key: "revisions.origin.other", values: { origin: "replica" } })
})

test("revisionRows gives the word and the color of each state", () => {
  const rows = revisionRows([
    revision({ revision: 46, state: "received" }),
    revision({ revision: 45, state: "staged" }),
    revision({ revision: 44, state: "failed", problem: "The configuration would not be valid" }),
    revision({ revision: 43, state: "activated" }),
    revision({ revision: 42, state: "activated" }),
    revision({ revision: 41, state: "settling" }),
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

test("runningRevision picks the newest activated row over a newer failed row", () => {
  const rows = [
    revision({ revision: 44, state: "failed" }),
    revision({ revision: 43, state: "activated" }),
    revision({ revision: 42, state: "activated" }),
  ]
  assert.equal(runningRevision(rows)?.revision, 43)
})

test("runningRevision gives null with no activated row", () => {
  assert.equal(runningRevision([]), null)
  assert.equal(runningRevision([revision({ state: "failed" }), revision({ revision: 41, state: "staged" })]), null)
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
  const rows = [revision({ revision: 43 }), failed, staged, revision({ revision: 40 })]
  assert.equal(canRollBack(failed, rows, "admin"), false)
  assert.equal(canRollBack(staged, rows, "admin"), false)
})

test("canRollBack is false on a row above the running one and with no running row", () => {
  const newer = revision({ revision: 44, state: "failed" })
  assert.equal(canRollBack(newer, [newer, revision({ revision: 43 })], "admin"), false)
  const lone = revision({ revision: 41, state: "failed" })
  assert.equal(canRollBack(lone, [lone], "admin"), false)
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

test("headerPhrase names who made the running revision for each origin", () => {
  const summary = "set max_retries to 4 in server.toml"
  assert.deepEqual(headerPhrase(43, [revision({ revision: 43, actor: "dana", summary })]), {
    key: "settings.header.byActor",
    values: { revision: 43, actor: "dana", summary },
  })
  assert.deepEqual(headerPhrase(43, [revision({ revision: 43, origin: "filesystem", summary })]), {
    key: "settings.header.byFile",
    values: { revision: 43, summary },
  })
  assert.deepEqual(headerPhrase(43, [revision({ revision: 43, origin: "cluster", summary })]), {
    key: "settings.header.byCluster",
    values: { revision: 43, summary },
  })
  assert.deepEqual(headerPhrase(43, [revision({ revision: 43, origin: "replica", summary })]), {
    key: "settings.header.byOther",
    values: { revision: 43, origin: "replica", summary },
  })
  assert.deepEqual(headerPhrase(43, [revision({ revision: 43, actor: null, summary })]), {
    key: "settings.header.byOther",
    values: { revision: 43, origin: "api", summary },
  })
})

test("headerPhrase gives the revision alone with no row of it", () => {
  assert.deepEqual(headerPhrase(43, [revision({ revision: 42 })]), {
    key: "settings.header.revision",
    values: { revision: 43 },
  })
  assert.deepEqual(headerPhrase(43, []), { key: "settings.header.revision", values: { revision: 43 } })
})

// A random source that gives the same bytes each time, so a new key is known.
const ONES = (bytes: Uint8Array<ArrayBuffer>) => bytes.fill(1)
const NEW_KEY = "01".repeat(16)
const PROBLEM = { type: "/problems/network", title: "No answer", status: 0 }

test("rollBackKey keeps the key of the same revision after no answer", () => {
  assert.equal(rollBackKey({ revision: 38, key: "k-38" }, 38, ONES), "k-38")
})

test("rollBackKey gives a new key for another revision or with nothing pending", () => {
  assert.equal(rollBackKey({ revision: 38, key: "k-38" }, 39, ONES), NEW_KEY)
  assert.equal(rollBackKey(null, 38, ONES), NEW_KEY)
})

test("rollBackPendingAfter keeps the key only while the outcome is not known", () => {
  const sent = { revision: 38, key: "k-38" }
  assert.equal(rollBackPendingAfter({ kind: "saved", revision: 44, stillStored: [] }, sent), null)
  assert.equal(rollBackPendingAfter({ kind: "refused", problem: PROBLEM, field: null }, sent), null)
  assert.equal(rollBackPendingAfter({ kind: "conflict", problem: PROBLEM }, sent), null)
  assert.deepEqual(rollBackPendingAfter({ kind: "unknown", problem: PROBLEM }, sent), sent)
  assert.deepEqual(rollBackPendingAfter({ kind: "failed", problem: PROBLEM }, sent), sent)
  assert.deepEqual(rollBackPendingAfter({ kind: "aborted" }, sent), sent)
})

test("ifMatchOf gives the running revision as an entity tag", () => {
  assert.equal(ifMatchOf(43), '"43"')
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
