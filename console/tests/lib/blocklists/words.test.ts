// Holds the words of the blocklists page to the table "Words on the screen"
// of docs/03-filter/02-blocklists.md. Each key of the table has its text in
// common.json, and each key that the helpers of lib/blocklists/ can give has
// a text.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { SourceReport } from "../../../lib/api/blocklists.ts"
import { refreshAllSummary } from "../../../lib/blocklists/refresh-all.ts"
import {
  acceptOf,
  acceptQuestion,
  attemptOf,
  countParts,
  fetchedPhrase,
  intervalPhrase,
  passPhrase,
  rowLines,
  stateOf,
  unreadParts,
} from "../../../lib/blocklists/view.ts"
import type { Phrase } from "../../../lib/phrase.ts"

function tableRows(): [string, string][] {
  const text = readFileSync(new URL("../../../docs/03-filter/02-blocklists.md", import.meta.url), "utf8")
  const section = text.split("### Words on the screen")[1]?.split("\n## ")[0] ?? ""
  return section
    .split("\n")
    .filter((line) => line.startsWith("|"))
    .slice(2)
    .map((line) => {
      const [key = "", english = ""] = line
        .split("|")
        .slice(1, 3)
        .map((cell) => cell.trim().replaceAll("`", ""))
      return [key, english]
    })
}

// The text of a key such as "blocklists.stateOf.ok".
function english(key: string): unknown {
  const messages: unknown = JSON.parse(
    readFileSync(new URL("../../../i18n/locales/en/common.json", import.meta.url), "utf8"),
  )
  return key.split(".").reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], messages)
}

test("each key of the table has the text of the table", () => {
  const rows = tableRows()
  assert.ok(rows.length >= 55, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = tableRows().map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

// A text with a count has a form for one, such as "1 list", in the key that
// ends in "_one". The form for one says the same with no plural.
test("each text with a count has a form for one", () => {
  for (const [key, text] of tableRows()) {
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

// The buttons of the three actions, which components/blocklists/actions.tsx
// names with these keys.
test("each action of the page has its text", () => {
  const texts: Record<string, string> = {
    "blocklists.refresh": "Refresh",
    "blocklists.refreshAll": "Refresh all",
    "blocklists.refreshing": "Refreshing {{current, number}} of {{total, number}}",
    "blocklists.accept": "Accept this copy",
    "blocklists.askAcceptButton": "Serve this copy",
  }
  for (const [key, text] of Object.entries(texts)) {
    assert.equal(english(key), text, key)
  }
  const source = readFileSync(new URL("../../../components/blocklists/actions.tsx", import.meta.url), "utf8")
  for (const key of ["blocklists.refresh", "blocklists.refreshAll", "blocklists.refreshing", "blocklists.accept"]) {
    assert.ok(source.includes(`"${key}"`), `actions.tsx does not use ${key}`)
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
    origin: "lists/tiny.txt",
    state: "refused",
    serving: { rules: 3, bytes: 40, fetched_at: 1, counts },
    last_attempt: { state: "refused", at: 1, refused: "a".repeat(64), same_body_as: "other", stored: false },
    interval_minutes: 90,
  }
  const lines = rowLines(source).flatMap((line) => (line.kind === "phrase" ? [line] : []))
  const question = acceptQuestion(source)
  const phrases: (Phrase | null)[] = [
    ...["ok", "refused", "empty", "something-new"].map((state) => stateOf({ ...source, state: state as never })),
    ...["read", "unchanged", "recompiled", "refused", "unreachable", "failed", "something-new"].map((state) =>
      attemptOf({ state: state as never, at: 1 }),
    ),
    attemptOf(undefined),
    ...lines,
    intervalPhrase(480),
    fetchedPhrase(source.serving),
    ...countParts(counts),
    ...unreadParts(counts.unread),
    question.question,
    question.detail,
    { key: question.button, values: {} },
    passPhrase("tiny", { kind: "done", source: { ...source, state: "ok" } }),
    passPhrase("tiny", { kind: "done", source }),
    passPhrase("tiny", { kind: "running" }),
    refreshAllSummary({ done: [] }, 3),
    refreshAllSummary({ done: [], stopped: { kind: "running", id: "tiny" } }, 3),
    refreshAllSummary({ done: [], stopped: { kind: "running", id: "tiny" } }, 3)?.detail ?? null,
    refreshAllSummary({ done: [], stopped: { kind: "problem", id: "tiny", problem: PASS_FAILED } }, 3),
  ]
  const noChecksum = acceptOf({ ...source, last_attempt: { state: "refused", at: 1 } })
  if (noChecksum?.kind === "no-checksum") phrases.push(noChecksum.line)
  assert.ok(lines.length >= 3, `rowLines gave only ${lines.length} lines`)
  for (const phrase of phrases) {
    assert.ok(phrase, "a helper gave no phrase")
    assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})
