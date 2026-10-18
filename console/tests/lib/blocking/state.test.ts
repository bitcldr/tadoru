import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import { takeChange, takeRead } from "../../../lib/blocking/state.ts"
import { EMPTY_PANEL } from "../../../lib/polling/panel.ts"

const NOW = Date.UTC(2026, 9, 18, 21, 0, 0)
const PROBLEM: Problem = { type: "console/network", title: "No answer", status: 0 }

test("takeRead gives the Switch of a read that works", () => {
  const panel = takeRead(EMPTY_PANEL, { ok: true, data: { state: "off", remaining_seconds: 60 } }, NOW, false)
  assert.deepEqual(panel, { data: { kind: "off", until: NOW + 60_000 }, problem: null })
})

test("takeRead keeps the last Switch with the problem of a failed read", () => {
  const read = takeRead(EMPTY_PANEL, { ok: true, data: { state: "on" } }, NOW, false)
  assert.deepEqual(takeRead(read, { ok: false, problem: PROBLEM }, NOW, false), {
    data: { kind: "on" },
    problem: PROBLEM,
  })
})

test("takeRead gives the problem of a failed first read with no Switch", () => {
  assert.deepEqual(takeRead(EMPTY_PANEL, { ok: false, problem: PROBLEM }, NOW, false), {
    data: null,
    problem: PROBLEM,
  })
})

test("takeRead drops a read that started before a change", () => {
  const changed = takeChange(EMPTY_PANEL, { ok: true, data: { state: "off" } }, NOW)
  assert.equal(takeRead(changed, { ok: true, data: { state: "on" } }, NOW, true), changed)
  assert.equal(takeRead(changed, { ok: false, problem: PROBLEM }, NOW, true), changed)
})

test("takeChange takes the answer of the change as the new Switch, and clears the problem", () => {
  const failed = takeRead(EMPTY_PANEL, { ok: false, problem: PROBLEM }, NOW, false)
  assert.deepEqual(takeChange(failed, { ok: true, data: { state: "off", remaining_seconds: 300 } }, NOW), {
    data: { kind: "off", until: NOW + 300_000 },
    problem: null,
  })
})

test("takeChange keeps the panel when the change fails", () => {
  const read = takeRead(EMPTY_PANEL, { ok: true, data: { state: "on" } }, NOW, false)
  assert.equal(takeChange(read, { ok: false, problem: PROBLEM }, NOW), read)
})
