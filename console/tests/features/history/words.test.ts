// Holds the words of the History page to the copy of the table "Words on the
// screen" of the design page "The History Page". Each key of the table has its
// text in common.json, and each key that the helpers of features/history/ can
// give has a text.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { Changes, Revision } from "../../../lib/api/revisions.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { type ChangeLines, whatOf } from "../../../features/history/changes.ts"
import { comparedPhrase, previewFiles, previewOf, staleList } from "../../../features/history/preview.ts"
import {
  notInListPhrase,
  revisionRows,
  rollBackQuestion,
  rolledBackPhrase,
  stalePhrase,
  stateInfoKey,
} from "../../../features/history/view.ts"
import { HISTORY_WORDS } from "../../fixtures/words/history.ts"
import { ZONE_TRANSFERS_WORDS } from "../../fixtures/words/zone-transfers.ts"
import { english, laterWord } from "../../helpers.ts"

test("each key of the table has the text of the table", () => {
  const rows = HISTORY_WORDS
  assert.ok(rows.length >= 24, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

// The table of zone replication, on the design page "Zone Transfers and NOTIFY",
// gives the words of the origins witness, dynamic-update and acme. Its other
// rows are the words of the settings and of the page of a zone.
test("each key of the History page in the table of zone replication has the text of the table", () => {
  const rows = ZONE_TRANSFERS_WORDS.filter(([key]) => key.startsWith("revisions."))
  assert.deepEqual(
    rows.map(([key]) => key),
    ["revisions.origin.witness", "revisions.origin.dynamic-update", "revisions.origin.acme"],
  )
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = HISTORY_WORDS.map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

test("the empty page of the history is gone", () => {
  assert.equal(english("emptyPage.history"), undefined)
})

// The keys that the page and its table name in their source.
test("the page and the table use the keys of the table", () => {
  const source = [
    "features/history/page.tsx",
    "features/history/table.tsx",
    "features/history/what.tsx",
    "features/history/roll-back.tsx",
  ]
    .map((path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"))
    .join("\n")
  const used = [
    "revisions.title",
    "revisions.intro",
    "revisions.readAgain",
    "revisions.empty",
    "revisions.revision",
    "revisions.when",
    "revisions.who",
    "revisions.what",
    "revisions.state",
    "revisions.rollBackTo",
    "revisions.older",
    "revisions.oldest",
    "revisions.change.showAll",
    "revisions.change.showFewer",
    "revisions.preview.title",
    "revisions.preview.now",
    "revisions.preview.after",
    "revisions.preview.same",
    "revisions.preview.unknown",
    "revisions.preview.more",
    "revisions.preview.readList",
    "revisions.preview.note",
  ]
  for (const key of used) {
    assert.ok(source.includes(`"${key}"`), `the page does not use ${key}`)
  }
})

function revision(parts: Partial<Revision>): Revision {
  return {
    revision: 42,
    command: "c-42",
    summary: "set max_retries to 4 in server.toml",
    origin: "api",
    actor: "dana",
    state: "activated",
    at: 1,
    running: false,
    restorable: false,
    ...parts,
  }
}

test("each key that the helpers give has a text", () => {
  const rows = revisionRows([
    revision({ revision: 47, state: laterWord("something-new") }),
    revision({ revision: 46, state: "received", origin: "cluster" }),
    revision({ revision: 45, state: "staged", origin: "filesystem" }),
    revision({ revision: 44, state: "failed", origin: laterWord("replica") }),
    revision({ revision: 43, running: true }),
    revision({ revision: 42 }),
    revision({ revision: 41, origin: "witness", actor: undefined }),
    revision({ revision: 40, origin: "dynamic-update", actor: "example.com" }),
    revision({ revision: 39, origin: "acme", actor: "example.com" }),
  ])
  const question = rollBackQuestion(38)
  const phrases: Phrase[] = [
    ...rows.flatMap((row) => [row.state, ...(typeof row.who === "string" ? [] : [row.who])]),
    ...rows.flatMap((row) => {
      const info = stateInfoKey(row.state)
      return info === null ? [] : [{ key: info, values: {} }]
    }),
    question.title,
    question.description,
    question.action,
    rolledBackPhrase(38, 44),
    stalePhrase(),
    notInListPhrase(42),
  ]
  assert.equal(new Set(phrases.map((phrase) => phrase.key)).size, 18)
  for (const phrase of phrases) {
    assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})

// Each change of a file, with and without settings, and each count.
test("each key of the files that a revision changed has a text", () => {
  const renamed = "renamed" as Changes["files"][number]["change"]
  const many = Array.from({ length: 40 }, (_, index) => `s${index}`)
  const what = whatOf({
    files: [
      { file: "a.toml", change: "added" },
      { file: "b.toml", change: "replaced" },
      { file: "c.toml", change: "removed" },
      { file: "d.toml", change: renamed },
      { file: "e.toml", change: "added", settings: ["x"] },
      { file: "f.toml", change: "replaced", settings: many, more_settings: 1 },
      { file: "g.toml", change: "removed", settings: ["x"] },
      { file: "h.toml", change: renamed, settings: ["x"] },
      { file: "i.toml", change: "replaced", settings: [] },
      { file: "j.toml", change: "replaced", more_settings: 2 },
    ],
    more: 1,
  })
  assert.ok(what)
  const alone = whatOf({ files: [], more: 2 })
  assert.ok(alone)
  const of = (lines: ChangeLines | null): Phrase[] =>
    lines === null
      ? []
      : [
          ...lines.lines.flatMap((line) => [line.text, ...(line.more ? [line.more] : [])]),
          ...(lines.more ? [lines.more] : []),
        ]
  const phrases = [...of(what.short), ...of(what.all), ...of(alone.short)]
  assert.equal(new Set(phrases.map((phrase) => phrase.key)).size, 13)
  for (const phrase of phrases) {
    assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})

// Each line of the preview of a rollback: the files, a value that is absent,
// and the running revision.
test("each key of the preview of a rollback has a text", () => {
  const moved = "moved" as Changes["files"][number]["change"]
  const preview = previewOf({ ok: true, data: { revision: 38, running: 43, tag: '"43.a"', files: [] } })
  assert.equal(preview.kind, "ready")
  if (preview.kind !== "ready") return
  const files = previewFiles([
    { file: "a.toml", change: "added", settings: [{ setting: "x", restored: 1 }] },
    { file: "b.toml", change: "replaced", settings: [] },
    { file: "c.toml", change: "removed" },
    { file: "d.toml", change: moved },
  ])
  const phrases: Phrase[] = [
    comparedPhrase(preview),
    ...[
      staleList(preview, { revision: 42, tag: '"42.b"' }),
      staleList(preview, { revision: 43, tag: '"43.b"' }),
    ].filter((phrase) => phrase !== null),
    ...files.map((file) => file.line.text),
    ...files.flatMap((file) => (file.settings ?? []).flatMap((line) => [line.now, line.after])),
  ].filter((text): text is Phrase => typeof text !== "string")
  assert.equal(new Set(phrases.map((phrase) => phrase.key)).size, 8)
  for (const phrase of phrases) {
    assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})
