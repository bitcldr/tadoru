// Holds the words of the blocklists page to the table "Words on the screen"
// of docs/03-filter/02-blocklists.md. Each key of the table has its text in
// common.json, and each key that the helpers of features/blocklists/ can give has
// a text.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { SourceReport } from "../../../lib/api/blocklists.ts"
import { refreshAllSummary, type RunOutcome } from "../../../features/blocklists/refresh-run.ts"
import { actionWords } from "../../../features/blocklists/sources.ts"
import {
  acceptQuestion,
  attemptOf,
  countParts,
  fetchedPhrase,
  intervalPhrase,
  passPhrase,
  rowLabels,
  rowLines,
  ruleParts,
  stateInfoKey,
  stateOf,
  unreadParts,
} from "../../../features/blocklists/view.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { english, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/03-filter/02-blocklists.md"

test("each key of the table has the text of the table", () => {
  const rows = wordsTable(FEATURE)
  assert.ok(rows.length >= 55, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = wordsTable(FEATURE).map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

// A text with a count has a form for one, such as "1 list", in the key that
// ends in "_one". The form for one says the same with no plural.
test("each text with a count has a form for one", () => {
  for (const [key, text] of wordsTable(FEATURE)) {
    if (!text.includes("{{count")) continue
    const one = english(`${key}_one`)
    assert.equal(typeof one, "string", `${key}_one`)
    assert.notEqual(one, text, `${key}_one`)
  }
})

test("the empty page of the blocklists is gone", () => {
  assert.equal(english("emptyPage.blocklists"), undefined)
})

const PASS_FAILED = { type: "/problems/pass-failed", title: "The pass failed", status: 500 }

// The buttons of the three actions, which features/blocklists/actions.tsx
// names with these keys.
test("each action of the page has its text", () => {
  const texts: Record<string, string> = {
    "blocklists.refresh": "Refresh",
    "blocklists.refreshAll": "Refresh all",
    "blocklists.refreshing": "Refreshing {{current, number}} of {{total, number}}",
    "blocklists.refreshingAll": "Refreshing all lists",
    "blocklists.runGoesOn": "The run goes on. The page reads the lists again until it ends.",
    "blocklists.accept": "Accept this copy",
    "blocklists.askAcceptButton": "Serve this copy",
    "blocklists.noChecksum": "The server did not read all of this copy, so it cannot be accepted.",
  }
  for (const [key, text] of Object.entries(texts)) {
    assert.equal(english(key), text, key)
  }
  const source = readFileSync(new URL("../../../features/blocklists/actions.tsx", import.meta.url), "utf8")
  for (const key of Object.keys(texts)) {
    assert.ok(source.includes(`"${key}"`), `actions.tsx does not use ${key}`)
  }
})

// An error says what to do (docs/00-project/03-design-system.md, "Words").
test("each failed toast of Refresh all says what to do", () => {
  const texts: Record<string, string> = {
    "blocklists.refreshFault":
      "{{done, number}} of {{count, number}} lists refreshed. A fault ended the run. Read the log of the server.",
    "blocklists.refreshFaultUnread":
      "A fault ended the run. The lists before it keep what they read. Read the log of the server.",
    "blocklists.refreshBusy": "No list was refreshed. Try again in a moment.",
  }
  for (const [key, text] of Object.entries(texts)) {
    assert.equal(english(key), text, key)
  }
})

test("each key that the helpers give has a text", () => {
  const counts = {
    lines: 1,
    candidates: 1,
    duplicates: 1,
    ignored: 1,
    unsupported: 1,
    invalid: 1,
    cancelled: 1,
    cancels_unmatched: 1,
    unread: { modifier: 1, regex: 1, wildcard: 1, leading_dot: 1, cosmetic: 1, url: 1, other: 1 },
  }
  const source: SourceReport = {
    id: "tiny",
    action: "block",
    uploaded: false,
    origin: "lists/tiny.txt",
    state: "refused",
    serving: { rules: 3, bytes: 40, fetched_at: 1, counts },
    last_attempt: { state: "refused", at: 1, refused: "a".repeat(64), same_body_as: "other", stored: false },
    interval_minutes: 90,
  }
  const lines = rowLines(source).flatMap((line) => (line.kind === "phrase" ? [line] : []))
  const question = acceptQuestion(source)
  // The line under the toast of a run that kept nothing for a source is a
  // text of common.json.
  const partly = refreshAllSummary({
    kind: "done",
    sources: [
      { id: "a", outcome: "ran" },
      { id: "b", outcome: "removed" },
    ],
  })
  const notKept = partly && "detail" in partly ? partly.detail : null
  assert.ok(typeof notKept !== "string", "the line of a source that kept nothing is a text of common.json")
  const problemQuestion = acceptQuestion({ ...source, last_attempt: { state: "refused", at: 1, problem: "Too few" } })
  const phrases: (Phrase | null)[] = [
    ...["ok", "refused", "empty", "something-new"].map((state) => stateOf({ ...source, state: state as never })),
    ...["read", "unchanged", "recompiled", "refused", "unreachable", "failed", "something-new"].map((state) =>
      attemptOf({ state: state as never, at: 1 }),
    ),
    attemptOf(undefined),
    ...(["block", "allow"] as const).flatMap((action) =>
      [stateOf(source), attemptOf(source.last_attempt)].map((word) => ({
        key: stateInfoKey(word, action) ?? "",
        values: {},
      })),
    ),
    ...rowLabels({ id: "tiny", action: "allow" }),
    ...rowLabels({ id: "tiny", action: "redirect" }),
    ...ruleParts({ lists: 2, rules: 3, bytes: 40, byAction: null }),
    ...ruleParts({ lists: 2, rules: 3, bytes: 40, byAction: { block: 3, allow: 0 } }),
    ...(["block", "allow"] as const).flatMap((action) =>
      Object.values(actionWords(action)).map((key) => ({ key, values: {} })),
    ),
    ...lines,
    intervalPhrase(480),
    fetchedPhrase(source.serving),
    ...countParts(counts),
    ...unreadParts(counts.unread),
    question.question,
    question.detail,
    problemQuestion.detail,
    passPhrase("tiny", { kind: "done", source: { ...source, state: "ok" } }),
    passPhrase("tiny", { kind: "done", source }),
    passPhrase("tiny", { kind: "done", source: { ...source, state: "ok", last_attempt: { state: "read", at: 1 } } }),
    passPhrase("tiny", { kind: "running" }),
    ...summaries(),
    notKept,
  ]
  assert.ok(lines.length >= 3, `rowLines gave only ${lines.length} lines`)
  for (const phrase of phrases) {
    assert.ok(phrase, "a helper gave no phrase")
    assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})

// The phrase of each toast of "Refresh all" that has words of the console.
function summaries(): (Phrase | null)[] {
  const outcomes: RunOutcome[] = [
    { kind: "done", sources: [{ id: "a", outcome: "ran" }] },
    { kind: "done", sources: [{ id: "a", outcome: "superseded" }] },
    { kind: "ended", refreshed: 3 },
    { kind: "late" },
    { kind: "failed", refreshed: 1, count: 3, problem: PASS_FAILED },
    { kind: "failed", refreshed: null, count: 3, problem: PASS_FAILED },
    { kind: "refused", problem: { ...PASS_FAILED, status: 409 } },
    { kind: "refused", problem: { ...PASS_FAILED, status: 503 } },
  ]
  return [
    ...outcomes.map((outcome) => {
      const summary = refreshAllSummary(outcome)
      return summary && "key" in summary ? summary : null
    }),
    { key: "blocklists.runGoesOn", values: {} },
    { key: "blocklists.refreshingAll", values: {} },
    { key: "blocklists.saveWaits", values: {} },
  ]
}

// The labels of the header (01-shell.md, the labels of the values): each key is in
// the source and in the words table.
test("the labels of the values use keys of the table", () => {
  const source = ["features/blocklists/page.tsx"]
    .map((path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"))
    .join("\n")
  const table = new Set(wordsTable(FEATURE).map(([key]) => key))
  for (const key of ["blocklists.totalSize"]) {
    assert.ok(source.includes(`"${key}"`), `the page does not use ${key}`)
    assert.ok(table.has(key), `the words table has no ${key}`)
  }
})
