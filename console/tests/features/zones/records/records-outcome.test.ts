import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../../lib/api/problem.ts"
import type { RecordsChanged } from "../../../../lib/api/zones.ts"
import type { SentOutcome } from "../../../../lib/drafts/save.ts"
import type { Origin } from "../../../../features/zones/records/records-draft.ts"
import { recordsPendingAfter, recordsStep } from "../../../../features/zones/records/records-outcome.ts"

const NAME = "home.arpa"
const OLD = "old.home.arpa. 300 IN A 192.168.1.9"
const ORIGINS: Origin[] = [
  { list: "remove", index: 0, id: `row ${OLD}` },
  { list: "add", index: 0, id: "add x.home.arpa. IN CNAME nas" },
]
const PENDING = { key: "k-1", body: { remove: [OLD] } }

const NO_LINES = { add: [], remove: [], turn_off: [], turn_on: [], set_ttl: [] }

function changed(parts: Partial<RecordsChanged> = {}): SentOutcome<RecordsChanged> {
  const answer: RecordsChanged = { command: "records:a:b", result: "applied", serial: 7, outcomes: NO_LINES, ...parts }
  return { kind: "saved", answer }
}

function problem(status: number, rule: string, parts: Partial<Problem> = {}): Problem {
  return { type: `/problems/${rule}`, title: rule, status, detail: `the ${rule}`, ...parts }
}

const failed = (p: Problem): SentOutcome<RecordsChanged> => ({ kind: "failed", problem: p })

test("an applied change gives the saved toast with the serial", () => {
  const outcomes = { ...NO_LINES, remove: ["applied" as const] }
  assert.deepEqual(recordsStep(changed({ outcomes }), NAME, ORIGINS), {
    kind: "saved",
    tone: "saved",
    phrase: { key: "zones.edit.saved", values: { name: NAME, serial: 7 } },
    description: null,
  })
})

test("an applied change counts the lines that were in effect already", () => {
  const outcomes = { ...NO_LINES, add: ["applied" as const, "in_effect" as const], set_ttl: ["in_effect" as const] }
  const step = recordsStep(changed({ outcomes }), NAME, ORIGINS)
  assert.equal(step.kind, "saved")
  assert.deepEqual(step.kind === "saved" && step.description, {
    key: "zones.edit.inEffect",
    values: { count: 2 },
  })
})

test("an unchanged change gives the info toast", () => {
  const outcomes = { ...NO_LINES, remove: ["in_effect" as const] }
  assert.deepEqual(recordsStep(changed({ result: "unchanged", outcomes }), NAME, ORIGINS), {
    kind: "saved",
    tone: "info",
    phrase: { key: "zones.edit.unchanged", values: { name: NAME } },
    description: null,
  })
})

test("a 422 keeps the review, and names the change of its line", () => {
  const refusal = problem(422, "absent", { list: "remove", index: 0 })
  assert.deepEqual(recordsStep({ kind: "refused", problem: refusal, replay: false }, NAME, ORIGINS), {
    kind: "review",
    problem: refusal,
    edit: `row ${OLD}`,
    unknown: false,
  })
  const whole = problem(422, "last-apex-ns")
  assert.deepEqual(recordsStep({ kind: "refused", problem: whole, replay: false }, NAME, ORIGINS), {
    kind: "review",
    problem: whole,
    edit: null,
    unknown: false,
  })
})

test("a 400, a 413 and a 415 keep the review with the words of the server", () => {
  const unreadable = problem(400, "unreadable-body", { list: "add", index: 0 })
  assert.deepEqual(recordsStep(failed(unreadable), NAME, ORIGINS), {
    kind: "review",
    problem: unreadable,
    edit: "add x.home.arpa. IN CNAME nas",
    unknown: false,
  })
  for (const p of [problem(413, "too-many-lines"), problem(415, "wrong-content-type")]) {
    assert.deepEqual(recordsStep(failed(p), NAME, ORIGINS), { kind: "review", problem: p, edit: null, unknown: false })
  }
})

test("a 404 gives gone, with the toast of a zone that another change removed", () => {
  assert.deepEqual(recordsStep(failed(problem(404, "not-held")), NAME, ORIGINS), {
    kind: "gone",
    notice: { kind: "info", phrase: { key: "zones.gone", values: { name: NAME } } },
  })
})

test("a 409 version-moved reads the records again and keeps the draft", () => {
  assert.deepEqual(recordsStep(failed(problem(409, "version-moved")), NAME, ORIGINS), { kind: "moved" })
})

test("a 409 zone-frozen says to thaw the zone first, and reads the zone again", () => {
  assert.deepEqual(recordsStep(failed(problem(409, "zone-frozen")), NAME, ORIGINS), {
    kind: "toast",
    notice: { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
    reload: "zone",
  })
})

test("a 409 of a zone that is off, listed or without its journal shows the words and reads the zone again", () => {
  for (const rule of ["zone-off", "zone-listed", "journal-lost"]) {
    const p = problem(409, rule)
    assert.deepEqual(recordsStep(failed(p), NAME, ORIGINS), {
      kind: "toast",
      notice: { kind: "failed", problem: p },
      reload: "zone",
    })
  }
})

test("a 409 zone-kind of a zone that became a catalog zone names the rule kind, shows the words and reads the zone again", () => {
  const p = problem(409, "zone-kind", { rule: "kind" })
  assert.deepEqual(recordsStep(failed(p), NAME, ORIGINS), {
    kind: "toast",
    notice: { kind: "failed", problem: p },
    reload: "zone",
  })
})

test("a 500 of a change that did not land reads the records again, and a defect reads nothing", () => {
  for (const rule of ["not-in-journal", "unknown", "append-refused", "unreplayable"]) {
    const p = problem(500, rule)
    const step = recordsStep(failed(p), NAME, ORIGINS)
    assert.deepEqual(step, { kind: "toast", notice: { kind: "failed", problem: p }, reload: "records" }, rule)
  }
  const defect = problem(500, "internal")
  assert.deepEqual(recordsStep(failed(defect), NAME, ORIGINS), {
    kind: "toast",
    notice: { kind: "failed", problem: defect },
    reload: null,
  })
})

test("a 429 and a 503 show the words of the server and read nothing", () => {
  for (const p of [problem(429, "over-quota"), problem(503, "unsettled")]) {
    assert.deepEqual(recordsStep(failed(p), NAME, ORIGINS), {
      kind: "toast",
      notice: { kind: "failed", problem: p },
      reload: null,
    })
  }
})

test("an unknown outcome keeps the review with the line of no answer, and an abort does nothing", () => {
  const network = { type: "console/network", title: "Network failure", status: 0 }
  assert.deepEqual(recordsStep({ kind: "unknown", problem: network }, NAME, ORIGINS), {
    kind: "review",
    problem: network,
    edit: null,
    unknown: true,
  })
  assert.deepEqual(recordsStep({ kind: "aborted" }, NAME, ORIGINS), { kind: "aborted" })
})

test("recordsPendingAfter keeps the key only where the server kept nothing under it", () => {
  const network = { type: "console/network", title: "Network failure", status: 0 }
  assert.equal(recordsPendingAfter({ kind: "unknown", problem: network }, PENDING), PENDING)
  assert.equal(recordsPendingAfter({ kind: "aborted" }, PENDING), PENDING)
  for (const status of [0, 408, 429, 503]) {
    assert.equal(recordsPendingAfter(failed(problem(status, "busy")), PENDING), PENDING, String(status))
  }
})

test("recordsPendingAfter takes a new key after a landed change and after every stored or other answer", () => {
  assert.equal(recordsPendingAfter(changed(), PENDING), null)
  assert.equal(
    recordsPendingAfter({ kind: "refused", problem: problem(422, "key-reused"), replay: false }, PENDING),
    null,
  )
  for (const [status, rule] of [
    [400, "unreadable-body"],
    [404, "not-held"],
    [409, "version-moved"],
    [409, "zone-off"],
    [413, "too-many-lines"],
    [500, "not-in-journal"],
    [500, "internal"],
  ] as const) {
    assert.equal(recordsPendingAfter(failed(problem(status, rule)), PENDING), null, `${status} ${rule}`)
  }
})

test("recordsPendingAfter takes a new key after a 503 recovery-owed", () => {
  assert.equal(recordsPendingAfter(failed(problem(503, "recovery-owed")), PENDING), null)
  assert.equal(recordsPendingAfter(failed(problem(503, "unsettled")), PENDING), PENDING)
})

test("an in_effect replace and an in_effect note count toward the changes in effect already", () => {
  const outcomes = {
    ...NO_LINES,
    add: ["applied" as const],
    replace: ["in_effect" as const],
    notes: ["in_effect" as const],
  }
  const step = recordsStep(changed({ outcomes }), NAME, ORIGINS)
  assert.equal(step.kind, "saved")
  assert.deepEqual(step.kind === "saved" && step.description, { key: "zones.edit.inEffect", values: { count: 2 } })
  const none = { ...NO_LINES, add: ["applied" as const], replace: null, notes: null }
  const plain = recordsStep(changed({ outcomes: none }), NAME, ORIGINS)
  assert.equal(plain.kind === "saved" && plain.description, null)
})

test("a refusal at a replace item stays in the review under the replace", () => {
  const origins: Origin[] = [...ORIGINS, { list: "replace", index: 0, id: "replace www.home.arpa. A" }]
  const refused = problem(422, "aname", { list: "replace", index: 0 })
  assert.deepEqual(recordsStep({ kind: "refused", problem: refused, replay: false }, NAME, origins), {
    kind: "review",
    problem: refused,
    edit: "replace www.home.arpa. A",
    unknown: false,
  })
})

test("a save where only notes acted keeps the serial, and its toast says so", () => {
  const notesOnly = { ...NO_LINES, add: ["in_effect" as const], notes: ["applied" as const] }
  assert.deepEqual(recordsStep(changed({ outcomes: notesOnly }), NAME, ORIGINS), {
    kind: "saved",
    tone: "saved",
    phrase: { key: "zones.edit.savedSameSerial", values: { name: NAME, serial: 7 } },
    description: { key: "zones.edit.inEffect", values: { count: 1 } },
  })
  const both = { ...NO_LINES, add: ["applied" as const], notes: ["applied" as const] }
  const step = recordsStep(changed({ outcomes: both }), NAME, ORIGINS)
  assert.equal(step.kind === "saved" && step.phrase.key, "zones.edit.saved")
})
