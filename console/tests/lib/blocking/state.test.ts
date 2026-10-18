import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import { countChange, takeChange, takeRead } from "../../../lib/blocking/state.ts"
import { EMPTY_PANEL } from "../../../lib/polling/panel.ts"

const NOW = Date.UTC(2026, 9, 18, 21, 0, 0)
const PROBLEM: Problem = { type: "console/network", title: "No answer", status: 0 }

test("takeRead gives the Switch of a read that works", () => {
  const panel = takeRead(EMPTY_PANEL, { ok: true, data: { state: "off", remaining_seconds: 60 } }, NOW, 0, 0)
  assert.deepEqual(panel, { data: { kind: "off", until: NOW + 60_000 }, problem: null })
})

test("takeRead keeps the last Switch with the problem of a failed read", () => {
  const read = takeRead(EMPTY_PANEL, { ok: true, data: { state: "on" } }, NOW, 0, 0)
  assert.deepEqual(takeRead(read, { ok: false, problem: PROBLEM }, NOW, 0, 0), {
    data: { kind: "on" },
    problem: PROBLEM,
  })
})

test("takeRead gives the problem of a failed first read with no Switch", () => {
  assert.deepEqual(takeRead(EMPTY_PANEL, { ok: false, problem: PROBLEM }, NOW, 0, 0), {
    data: null,
    problem: PROBLEM,
  })
})

test("takeRead drops a read that started before a change", () => {
  const changed = takeChange(EMPTY_PANEL, { ok: true, data: { state: "off" } }, NOW)
  assert.equal(takeRead(changed, { ok: true, data: { state: "on" } }, NOW, 0, 1), changed)
  assert.equal(takeRead(changed, { ok: false, problem: PROBLEM }, NOW, 0, 1), changed)
})

test("takeChange takes the answer of the change as the new Switch, and clears the problem", () => {
  const failed = takeRead(EMPTY_PANEL, { ok: false, problem: PROBLEM }, NOW, 0, 0)
  assert.deepEqual(takeChange(failed, { ok: true, data: { state: "off", remaining_seconds: 300 } }, NOW), {
    data: { kind: "off", until: NOW + 300_000 },
    problem: null,
  })
})

test("takeChange keeps the panel when the change fails", () => {
  const read = takeRead(EMPTY_PANEL, { ok: true, data: { state: "on" } }, NOW, 0, 0)
  assert.equal(takeChange(read, { ok: false, problem: PROBLEM }, NOW), read)
})

test("countChange counts a change that works, and not a failed one", () => {
  assert.equal(countChange(3, { ok: true, data: { state: "on" } }), 4)
  assert.equal(countChange(3, { ok: false, problem: PROBLEM }), 3)
})

// The provider notes the count when a read starts. A change that works
// while the read runs drops its answer. A failed change does not, because
// the state on the server did not change.
test("takeRead keeps a read that ran while a change failed", () => {
  const started = 0
  const changes = countChange(started, { ok: false, problem: PROBLEM })
  const panel = takeRead(EMPTY_PANEL, { ok: true, data: { state: "on" } }, NOW, started, changes)
  assert.deepEqual(panel, { data: { kind: "on" }, problem: null })
})

test("takeRead drops a read that ran while a change worked", () => {
  const started = 0
  const changes = countChange(started, { ok: true, data: { state: "off" } })
  assert.equal(takeRead(EMPTY_PANEL, { ok: true, data: { state: "on" } }, NOW, started, changes), EMPTY_PANEL)
})
