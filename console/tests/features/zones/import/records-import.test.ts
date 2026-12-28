// The rules of "Import records from a file": the wait, the identity and the key
// of a send, the review, the step of each answer and the toast.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../../lib/api/problem.ts"
import type { RecordsImported } from "../../../../lib/api/zones.ts"
import type { SentOutcome } from "../../../../lib/drafts/save.ts"
import { fileProblem } from "../../../../features/zones/import/import.ts"
import { recordsPendingAfter } from "../../../../features/zones/records/records-outcome.ts"
import {
  fileLine,
  importIdentity,
  importPhrase,
  importReview,
  importOpen,
  importSend,
  importsAfter,
  importStep,
  importWaits,
  RECORDS_FILE,
  RECORDS_IMPORT_LIMIT,
  reviewWaits,
} from "../../../../features/zones/import/records-import.ts"
import { ADMIN, OPERATOR, VIEWER } from "../../../helpers.ts"

const NAME = "home.arpa"
const TAG = '"v1"'
const ZONE = { name: "home.arpa.", records: 14, records_off: 1, serial: 2026102103 }
const FILE = { name: "hosts.zone", size: 2150 }

function answer(parts: Partial<RecordsImported> = {}): RecordsImported {
  return {
    added: 2,
    command: "records:a:b",
    in_effect: 5,
    removed: 0,
    result: "applied",
    serial: 2026102104,
    skipped: 0,
    ...parts,
  }
}

function problem(status: number, rule: string, parts: Partial<Problem> = {}): Problem {
  return { type: `/problems/${rule}`, title: rule, status, detail: `the ${rule}`, ...parts }
}

const failed = (p: Problem): SentOutcome<RecordsImported> => ({ kind: "failed", problem: p })
const refused = (p: Problem): SentOutcome<RecordsImported> => ({ kind: "refused", problem: p, replay: false })

// A random source of the test: each key is new, and the bytes say which.
function counter() {
  let next = 0
  return (bytes: Uint8Array<ArrayBuffer>) => bytes.fill(++next)
}

test("importWaits names the save, the draft, a failed read and a read, in that order", () => {
  assert.equal(importWaits(3, true, "ready", TAG)?.key, "zones.importRecords.waitsSave")
  assert.equal(importWaits(3, false, "failed", TAG)?.key, "zones.importRecords.waitsDraft")
  assert.equal(importWaits(0, false, "failed", TAG)?.key, "zones.importRecords.waitsReadFailed")
  assert.equal(importWaits(0, false, "reading", TAG)?.key, "zones.importRecords.waitsRead")
  assert.equal(importWaits(0, false, "ready", undefined)?.key, "zones.importRecords.waitsRead")
  assert.equal(importWaits(0, false, "ready", TAG), null)
})

test("importIdentity gives one digest for one text, and another for one more byte", async () => {
  const first = await importIdentity("www IN A 192.0.2.1\n", false)
  assert.deepEqual(first, await importIdentity("www IN A 192.0.2.1\n", false))
  assert.match(first.digest, /^[0-9a-f]{64}$/)
  assert.notEqual(first.digest, (await importIdentity("www IN A 192.0.2.1\n\n", false)).digest)
  assert.deepEqual(await importIdentity("", true), {
    replace: true,
    digest: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  })
})

const NETWORK = { type: "console/network", title: "Network failure", status: 0 }
const NO_ANSWER: SentOutcome<RecordsImported> = { kind: "unknown", problem: NETWORK }

test("importIdentity without crypto.subtle gives a stable digest of the text and its length", async () => {
  const first = await importIdentity("www IN A 192.0.2.1\n", true, null)
  assert.deepEqual(first, await importIdentity("www IN A 192.0.2.1\n", true, null))
  assert.match(first.digest, /^fnv1a64:19:[0-9a-f]{16}$/)
  assert.notEqual(first.digest, (await importIdentity("www IN A 192.0.2.2\n", true, null)).digest)
  // The FNV-1a of no byte is its offset basis.
  assert.equal((await importIdentity("", false, null)).digest, "fnv1a64:0:cbf29ce484222325")
  // The test vector of FNV-1a for "a".
  assert.equal((await importIdentity("a", false, null)).digest, "fnv1a64:1:af63dc4c8601ec8c")
})

test("importSend keeps the key, the first tag and the first serial of a pending import after no answer", async () => {
  const random = counter()
  const identity = await importIdentity("www IN A 192.0.2.1\n", true)
  const first = importSend([], identity, TAG, 7, random)
  assert.deepEqual([first.etag, first.serial], [TAG, 7])
  const kept = importsAfter([first], first, NO_ANSWER)
  assert.deepEqual(kept, [first])
  // A newer read does not move the tag or the serial of the resend.
  assert.equal(importSend(kept, await importIdentity("www IN A 192.0.2.1\n", true), '"v2"', 8, random), first)
})

test("importSend takes a new key, the newest tag and serial for a new file or a new state of the box", async () => {
  const random = counter()
  const first = importSend([], await importIdentity("www IN A 192.0.2.1\n", true), TAG, 7, random)
  for (const [text, replace] of [
    ["www IN A 192.0.2.2\n", true],
    ["www IN A 192.0.2.1\n", false],
  ] as const) {
    const next = importSend([first], await importIdentity(text, replace), '"v2"', 8, random)
    assert.notEqual(next.key, first.key)
    assert.deepEqual([next.etag, next.serial], ['"v2"', 8])
  }
})

test("a send of file B keeps the pending key of file A, so A sent again gets its first key and tag", async () => {
  const random = counter()
  const a = await importIdentity("a IN A 192.0.2.1\n", false)
  const b = await importIdentity("b IN A 192.0.2.2\n", false)
  const sentA = importSend([], a, TAG, 7, random)
  let pending = importsAfter([], sentA, NO_ANSWER)
  const sentB = importSend(pending, b, '"v2"', 8, random)
  assert.notEqual(sentB.key, sentA.key)
  // B has no answer either, so both wait for their outcome.
  pending = importsAfter(pending, sentB, NO_ANSWER)
  assert.deepEqual(pending, [sentA, sentB])
  const again = importSend(pending, a, '"v3"', 9, random)
  assert.equal(again, sentA)
  assert.deepEqual([again.key, again.etag, again.serial], [sentA.key, TAG, 7])
  assert.equal(importSend(pending, b, '"v3"', 9, random), sentB)
  // A known outcome of B drops B alone.
  assert.deepEqual(importsAfter(pending, sentB, { kind: "saved", answer: answer() }), [sentA])
})

test("importsAfter settles the key of an import after a known answer", async () => {
  const sent = importSend([], await importIdentity("a IN A 192.0.2.1\n", false), TAG, 7, counter())
  assert.deepEqual(importsAfter([sent], sent, failed(problem(503, "unsettled", { status: 503 }))), [sent])
  for (const p of [
    problem(422, "lifetime-differs"),
    problem(409, "version-moved"),
    problem(500, "not-in-journal"),
    problem(503, "recovery-owed"),
  ]) {
    assert.deepEqual(importsAfter([sent], sent, failed(p)), [], p.type)
  }
  assert.deepEqual(importsAfter([sent], sent, { kind: "saved", answer: answer() }), [])
  assert.equal(recordsPendingAfter(NO_ANSWER, sent), sent)
})

test("a replay after no answer compares the serial of the answer with the serial of the first try", async () => {
  // The first try landed at serial 8, and the page read 8 before the resend.
  // Against the serial of the first try, 7, the toast names the new serial.
  const kept = importSend([], await importIdentity("a IN A 192.0.2.1\n", false), TAG, 7, counter())
  const replay = answer({ serial: 8 })
  assert.equal(importPhrase(replay, NAME, "a.zone", false, kept.serial).title.key, "zones.importRecords.saved")
  assert.equal(importPhrase(replay, NAME, "a.zone", false, 8).title.key, "zones.importRecords.savedSameSerial")
})

test("reviewWaits says to go back for a failed read, and keeps every other line", () => {
  const failedRead = importWaits(0, false, "failed", TAG)
  assert.deepEqual(reviewWaits(failedRead), { key: "zones.importRecords.waitsReadFailedReview", values: {} })
  const draft = importWaits(2, false, "ready", TAG)
  assert.equal(reviewWaits(draft), draft)
  assert.equal(reviewWaits(null), null)
})

test("importOpen keeps the drawer open only while the zone can take a change of its records", () => {
  const live = { kind: "primary", state: "static", enabled: true } as const
  assert.equal(importOpen(true, live, OPERATOR), true)
  assert.equal(importOpen(false, live, OPERATOR), false)
  assert.equal(importOpen(true, { ...live, state: "frozen" }, OPERATOR), false)
  assert.equal(importOpen(true, { ...live, enabled: false }, ADMIN), false)
  assert.equal(importOpen(true, live, VIEWER), false)
})

test("importReview names the file, the choice, the count and the serial", () => {
  const keep = importReview(FILE, false, ZONE, "en")
  assert.deepEqual(keep.line, {
    key: "zones.importRecords.reviewLine",
    values: { file: "hosts.zone", name: NAME },
  })
  assert.deepEqual(keep.facts, [
    {
      label: { key: "zones.importRecords.file", values: {} },
      value: { key: "zones.importRecords.fileValue", values: { file: "hosts.zone", size: "2.1 KiB" } },
    },
    {
      label: { key: "zones.importRecords.same", values: {} },
      value: { key: "zones.importRecords.sameKeep", values: {} },
    },
    {
      label: { key: "zones.importRecords.recordsNow", values: {} },
      value: { key: "zones.recordsOff", values: { records: 14, off: 1 } },
    },
    { label: { key: "zones.importRecords.serialNow", values: {} }, value: "2026102103" },
  ])
  assert.deepEqual(
    keep.notes.map((note) => note.key),
    ["zones.importRecords.reviewHelp", "zones.importRecords.keepHelp"],
  )
  const replace = importReview(FILE, true, ZONE, "en")
  assert.equal(replace.line.key, "zones.importRecords.reviewLineReplace")
  assert.deepEqual(replace.facts[1]?.value, { key: "zones.importRecords.sameReplace", values: {} })
  assert.equal(replace.notes[1]?.key, "zones.importRecords.replaceHelp")
})

test("importReview leaves out a count and a serial that the read does not give", () => {
  const { facts } = importReview(FILE, false, { name: "home.arpa.", records: 3 }, "en")
  assert.deepEqual(facts[2], { label: { key: "zones.importRecords.recordsNow", values: {} }, value: "3" })
  assert.equal(facts.length, 3)
  assert.equal(importReview(FILE, false, { name: "home.arpa." }, "en").facts.length, 2)
})

test("fileProblem of a file one byte over 1 MiB names the bound of the import", () => {
  assert.equal(RECORDS_IMPORT_LIMIT, 1_048_576)
  const big = { name: "hosts.zone", size: RECORDS_IMPORT_LIMIT + 1 }
  assert.deepEqual(fileProblem("tooLarge", big, "en", RECORDS_FILE), {
    key: "zones.importRecords.tooLarge",
    values: { file: "hosts.zone", size: "1.1 MiB" },
  })
  assert.equal(fileProblem("notText", big, "en", RECORDS_FILE).key, "zones.file.notText")
})

test("fileLine gives the line and the excerpt of a refusal of the file", () => {
  const atLine = problem(422, "lifetime-differs", { list: "file", line: 4, excerpt: "ns 600 IN A 192.0.2.7" })
  assert.deepEqual(fileLine(atLine), { line: 4, excerpt: "ns 600 IN A 192.0.2.7" })
  assert.deepEqual(fileLine(problem(413, "too-many-records", { list: "file", line: 10_002 })), {
    line: 10_002,
    excerpt: null,
  })
  assert.equal(fileLine(problem(422, "lifetime-differs", { list: "add", index: 0, line: 3 })), null)
  assert.equal(fileLine(problem(422, "invalid-import")), null)
})

test("importStep keeps the review for a refusal, and puts a refusal of the file under the change", () => {
  const cases: [SentOutcome<RecordsImported>, boolean][] = [
    [refused(problem(422, "lifetime-differs", { list: "file", line: 4 })), true],
    [refused(problem(422, "invalid-import")), true],
    [refused(problem(422, "change-too-large")), true],
    [failed(problem(413, "too-many-records")), true],
    [failed(problem(413, "body-too-large")), true],
    [failed(problem(400, "unreadable-body")), true],
    [failed(problem(400, "bad-request")), false],
    [refused(problem(422, "key-reused")), false],
    [failed(problem(500, "not-in-journal")), false],
    [failed(problem(503, "recovery-owed")), false],
    [failed(problem(429, "over-quota")), false],
    [failed(problem(503, "busy")), false],
    [failed(problem(408, "body-too-slow")), false],
  ]
  for (const [outcome, field] of cases) {
    const step = importStep(outcome, NAME, true)
    assert.equal(step.kind, "review", JSON.stringify(outcome))
    assert.equal(step.kind === "review" && step.field, field, JSON.stringify(outcome))
  }
})

test("importStep gives the saved step, the stale line and the line of no answer", () => {
  const landed = answer()
  assert.deepEqual(importStep({ kind: "saved", answer: landed }, NAME, true), { kind: "saved", answer: landed })
  const moved = problem(409, "version-moved")
  assert.deepEqual(importStep(failed(moved), NAME, true), { kind: "stale", problem: moved })
  const network = { type: "console/network", title: "Network failure", status: 0 }
  assert.deepEqual(importStep({ kind: "unknown", problem: network }, NAME, true), { kind: "unknown" })
  assert.deepEqual(importStep({ kind: "aborted" }, NAME, true), { kind: "aborted" })
})

test("importStep closes the drawer with a toast for the zone that froze, went off or is gone", () => {
  assert.deepEqual(importStep(failed(problem(409, "zone-frozen")), NAME, true), {
    kind: "toast",
    notice: { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
  })
  for (const rule of ["zone-off", "zone-listed", "journal-lost"]) {
    const p = problem(409, rule)
    assert.deepEqual(importStep(failed(p), NAME, true), { kind: "toast", notice: { kind: "failed", problem: p } })
  }
  // A zone that became a catalog zone under the same id names the rule kind, with no setting.
  const kind = problem(409, "zone-kind", { rule: "kind" })
  assert.deepEqual(importStep(failed(kind), NAME, true), { kind: "toast", notice: { kind: "failed", problem: kind } })
  assert.deepEqual(importStep(failed(problem(404, "not-held")), NAME, true), {
    kind: "gone",
    notice: { kind: "info", phrase: { key: "zones.gone", values: { name: NAME } } },
  })
})

test("importStep gives a toast in place of the review where the drawer closed during the send", () => {
  const refusal = problem(422, "lifetime-differs", { list: "file", line: 4 })
  assert.deepEqual(importStep(refused(refusal), NAME, false), {
    kind: "toast",
    notice: { kind: "failed", problem: refusal },
  })
  const moved = problem(409, "version-moved")
  assert.deepEqual(importStep(failed(moved), NAME, false), {
    kind: "toast",
    notice: { kind: "failed", problem: moved },
  })
  const busy = problem(503, "busy")
  assert.deepEqual(importStep(failed(busy), NAME, false), { kind: "toast", notice: { kind: "failed", problem: busy } })
  const network = { type: "console/network", title: "Network failure", status: 0 }
  assert.deepEqual(importStep({ kind: "unknown", problem: network }, NAME, false), {
    kind: "toast",
    notice: { kind: "failedPhrase", phrase: { key: "zones.importRecords.unknownClosed", values: {} } },
  })
  // A step that closes the drawer anyway keeps its own toast.
  assert.equal(importStep({ kind: "saved", answer: answer() }, NAME, false).kind, "saved")
  assert.equal(importStep(failed(problem(404, "not-held")), NAME, false).kind, "gone")
})

test("importPhrase of an applied import gives the serial and the counts", () => {
  assert.deepEqual(importPhrase(answer(), NAME, "hosts.zone", false, 2026102103), {
    tone: "saved",
    title: { key: "zones.importRecords.saved", values: { name: NAME, serial: 2026102104 } },
    lines: [
      { key: "zones.importRecords.added", values: { number: 2 } },
      { key: "zones.importRecords.inEffect", values: { number: 5 } },
    ],
  })
  const replaced = importPhrase(answer({ removed: 3, skipped: 1 }), NAME, "hosts.zone", true, 2026102103)
  assert.deepEqual(
    replaced.lines.map((line) => [line.key, line.values.number]),
    [
      ["zones.importRecords.added", 2],
      ["zones.importRecords.removed", 3],
      ["zones.importRecords.inEffect", 5],
      ["zones.importRecords.skipped", 1],
    ],
  )
})

test("importPhrase says that the serial stays where only notes changed", () => {
  const notes = answer({ added: 0, in_effect: 7, serial: 2026102103 })
  const toast = importPhrase(notes, NAME, "hosts.zone", true, 2026102103)
  assert.deepEqual(toast.title, {
    key: "zones.importRecords.savedSameSerial",
    values: { name: NAME, serial: 2026102103 },
  })
  // Without the serial of the read, the toast names the serial as usual.
  assert.equal(importPhrase(notes, NAME, "hosts.zone", true, null).title.key, "zones.importRecords.saved")
})

test("importPhrase of an unchanged import says so, with the skipped count where there is one", () => {
  const held = importPhrase(answer({ result: "unchanged", added: 0, skipped: 1 }), NAME, "hosts.zone", false, 7)
  assert.deepEqual(held, {
    tone: "info",
    title: { key: "zones.importRecords.unchanged", values: { name: NAME, file: "hosts.zone" } },
    lines: [{ key: "zones.importRecords.skipped", values: { number: 1 } }],
  })
  const skipped = importPhrase(answer({ result: "unchanged", added: 0, in_effect: 0, skipped: 3 }), NAME, "a", false, 7)
  assert.deepEqual(skipped.title, { key: "zones.importRecords.nothingChanged", values: { name: NAME } })
  assert.equal(skipped.lines.length, 1)
  const none = importPhrase(answer({ result: "unchanged", added: 0 }), NAME, "hosts.zone", false, 7)
  assert.deepEqual(none.lines, [])
})
