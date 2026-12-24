import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import { pageStep, questionKeys, replaceDialogCloses } from "../../../features/zones/change.ts"

const NAME = "home.arpa"

function problem(status: number, name: string): Problem {
  return { type: `/problems/${name}`, title: name, status, detail: `words of ${name}` }
}

const failed = (p: Problem): SentOutcome<unknown> => ({ kind: "failed", problem: p })
const refused = (p: Problem): SentOutcome<unknown> => ({ kind: "refused", problem: p, replay: false })
const unknown = (p: Problem): SentOutcome<unknown> => ({ kind: "unknown", problem: p })

test("questionKeys names the words of each question", () => {
  assert.equal(questionKeys("turnOff").action, "zones.turnOff")
  assert.equal(questionKeys("freeze").title, "zones.freezeTitle")
  assert.equal(questionKeys("remove").description, "zones.removeDescription")
  assert.equal(questionKeys("remove", "primary").description, "zones.removeDescription")
  // A catalog zone adds what its secondaries do.
  assert.equal(questionKeys("remove", "catalog").description, "zones.catalog.removeDescription")
  assert.equal(questionKeys("turnOff", "catalog").description, "zones.turnOffDescription")
})

test("questionKeys of a secondary says what happens to its copy", () => {
  assert.deepEqual(questionKeys("turnOff", "secondary"), {
    title: "zones.turnOffTitle",
    description: "zones.secondary.turnOffDescription",
    action: "zones.turnOff",
  })
  assert.deepEqual(questionKeys("remove", "secondary"), {
    title: "zones.removeTitle",
    description: "zones.secondary.removeDescription",
    action: "zones.remove",
  })
})

test("questionKeys says that the secondaries of a catalog zone delete their copy of a zone that it lists", () => {
  const removal = (kind: "primary" | "secondary") => questionKeys("remove", kind, 0, true).description
  assert.equal(removal("primary"), "zones.removeDescriptionListed")
  assert.equal(removal("secondary"), "zones.secondary.removeDescriptionListed")
  // A turn off keeps the zone in the list, so its words stay.
  assert.equal(questionKeys("turnOff", "primary", 0, true).description, "zones.turnOffDescription")
})

test("questionKeys of a secondary catalog says what happens to its members", () => {
  assert.deepEqual(questionKeys("turnOff", "secondary_catalog", 3), {
    title: "zones.turnOffTitle",
    description: "zones.made.turnOffDescription",
    action: "zones.turnOff",
  })
  assert.deepEqual(questionKeys("remove", "secondary_catalog", 3), {
    title: "zones.removeTitle",
    description: "zones.made.removeDescription",
    action: "zones.remove",
  })
  assert.equal(questionKeys("remove", "secondary_catalog").description, "zones.made.removeDescriptionNone")
})

test("a 404 sends the page back to the list with the gone toast", () => {
  for (const action of ["turnOff", "turnOn", "freeze", "thaw", "remove"] as const) {
    const step = pageStep(action, failed(problem(404, "not-found")), NAME)
    assert.equal(step.kind, "toast")
    if (step.kind !== "toast") return
    assert.equal(step.leave, true)
    assert.equal(step.reload, false)
    assert.equal(step.notice.kind, "info")
  }
})

test("a 409 of another change shows the info toast and reads the zone again", () => {
  const frozen = pageStep("freeze", failed(problem(409, "zone-frozen")), NAME)
  assert.deepEqual(frozen, {
    kind: "toast",
    notice: { kind: "info", phrase: { key: "zones.frozenFirst", values: { name: NAME } } },
    reload: true,
    leave: false,
  })
  const thawed = pageStep("thaw", failed(problem(409, "zone-not-frozen")), NAME)
  assert.equal(thawed.kind === "toast" && thawed.reload, true)
})

test("a stale tag reads the zone again", () => {
  const out: SentOutcome<unknown> = { kind: "conflict", problem: problem(409, "stale-revision") }
  assert.deepEqual(pageStep("turnOff", out, NAME), { kind: "reload" })
})

test("a turn or a removal of a frozen zone says to thaw first and reads the zone again", () => {
  for (const action of ["turnOff", "turnOn", "remove"] as const) {
    const step = pageStep(action, failed(problem(409, "zone-frozen")), NAME)
    assert.deepEqual(step, {
      kind: "toast",
      notice: { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
      reload: true,
      leave: false,
    })
  }
})

test("a 422 shows in the dialog for a thaw and in a toast for the rest", () => {
  const p = problem(422, "invalid-zone")
  assert.deepEqual(pageStep("thaw", refused(p), NAME), {
    kind: "dialog",
    problem: p,
    line: null,
    reload: false,
  })
  for (const action of ["turnOff", "turnOn", "freeze", "remove"] as const) {
    const step = pageStep(action, refused(p), NAME)
    assert.equal(step.kind, "toast")
  }
})

test("an unknown outcome keeps the dialog of a thaw and fails the toast of the rest", () => {
  const p = problem(503, "still-writing")
  assert.deepEqual(pageStep("thaw", unknown(p), NAME), {
    kind: "dialog",
    problem: p,
    line: "unknown",
    reload: false,
  })
  assert.deepEqual(pageStep("freeze", unknown(p), NAME), { kind: "failed", problem: p })
  assert.deepEqual(pageStep("turnOn", unknown(p), NAME), { kind: "failed", problem: p })
})

test("a landed or aborted change has nothing more to show", () => {
  assert.deepEqual(pageStep("freeze", { kind: "aborted" }, NAME), { kind: "none" })
  assert.deepEqual(pageStep("freeze", { kind: "saved", answer: {} }, NAME), { kind: "none" })
})

test("a replace follows a thaw in the dialog, and keeps it for a stale tag", () => {
  const p = problem(422, "invalid-zone")
  assert.deepEqual(pageStep("replace", refused(p), NAME), { kind: "dialog", problem: p, line: null, reload: false })
  const q = problem(503, "still-writing")
  assert.deepEqual(pageStep("replace", unknown(q), NAME), {
    kind: "dialog",
    problem: q,
    line: "unknown",
    reload: false,
  })
  const stale: SentOutcome<unknown> = { kind: "conflict", problem: problem(409, "stale-revision") }
  assert.deepEqual(pageStep("replace", stale, NAME), { kind: "dialog", problem: null, line: "stale", reload: true })
  assert.deepEqual(pageStep("thaw", stale, NAME), { kind: "reload" })
})

test("a replace of a frozen zone says to thaw first and reads the zone again", () => {
  assert.deepEqual(pageStep("replace", failed(problem(409, "zone-frozen")), NAME), {
    kind: "toast",
    notice: { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
    reload: true,
    leave: false,
  })
})

test("a 404, another failure and an abort of a replace", () => {
  const gone = pageStep("replace", failed(problem(404, "not-found")), NAME)
  assert.equal(gone.kind === "toast" && gone.leave, true)
  const p = problem(413, "too-large")
  assert.deepEqual(pageStep("replace", failed(p), NAME), {
    kind: "toast",
    notice: { kind: "failed", problem: p },
    reload: false,
    leave: false,
  })
  assert.deepEqual(pageStep("replace", { kind: "aborted" }, NAME), { kind: "none" })
})

test("a saved replace has nothing more to show, and a busy server or a 500 fails the toast", () => {
  assert.deepEqual(pageStep("replace", { kind: "saved", answer: {} }, NAME), { kind: "none" })
  for (const status of [503, 500]) {
    const p = problem(status, "busy")
    assert.deepEqual(pageStep("replace", failed(p), NAME), {
      kind: "toast",
      notice: { kind: "failed", problem: p },
      reload: false,
      leave: false,
    })
  }
})

test("a gone or frozen zone closes the Replace dialog, and any other failure keeps it", () => {
  const step = (p: Problem) => pageStep("replace", failed(p), NAME)
  assert.equal(replaceDialogCloses(step(problem(404, "not-found"))), true)
  assert.equal(replaceDialogCloses(step(problem(409, "zone-frozen"))), true)
  for (const status of [413, 408, 503, 500]) {
    assert.equal(replaceDialogCloses(step(problem(status, "other"))), false, String(status))
  }
  const stale: SentOutcome<unknown> = { kind: "conflict", problem: problem(409, "stale-revision") }
  assert.equal(replaceDialogCloses(pageStep("replace", stale, NAME)), false)
  assert.equal(replaceDialogCloses(pageStep("replace", refused(problem(422, "invalid-import")), NAME)), false)
})
