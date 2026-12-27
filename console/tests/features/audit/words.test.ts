// Holds the words of the tab "Revisions" to REVISION_WORDS, and those of the whole Audit page to
// AUDIT_WORDS.
// Each key of the table has its text in common.json, and each key that the
// helpers of features/audit/ can give has a text.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Changes, Revision } from "../../../lib/api/revisions.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { type ChangeLines, whatOf } from "../../../features/audit/changes.ts"
import { comparedPhrase, previewFiles, previewOf, staleList } from "../../../features/audit/preview.ts"
import {
  notInListPhrase,
  revisionRows,
  rollBackQuestion,
  rolledBackPhrase,
  stalePhrase,
  stateInfoKey,
} from "../../../features/audit/revision-view.ts"
import { AUDIT_WORDS, REVISION_WORDS } from "../../fixtures/words/audit.ts"
import { ZONE_TRANSFERS_WORDS } from "../../fixtures/words/zone-transfers.ts"
import { english, laterWord } from "../../helpers.ts"

test("each key of the table has the text of the table", () => {
  const rows = [...REVISION_WORDS, ...AUDIT_WORDS]
  assert.ok(rows.length >= 24, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

// ZONE_TRANSFERS_WORDS, the table of zone replication, gives the words of the origins witness,
// dynamic-update and acme. Its other rows are the words of the settings and of the page of a zone.
test("each key of the revisions in the table of zone replication has the text of the table", () => {
  const rows = ZONE_TRANSFERS_WORDS.filter(([key]) => key.startsWith("revisions."))
  assert.deepEqual(
    rows.map(([key]) => key),
    ["revisions.origin.witness", "revisions.origin.dynamic-update", "revisions.origin.acme"],
  )
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("the table has each word of the Audit page", () => {
  const count = (node: unknown): number =>
    typeof node === "string" ? 1 : Object.values(node as object).reduce<number>((sum, part) => sum + count(part), 0)
  assert.equal(count(english("audit")), AUDIT_WORDS.length)
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = REVISION_WORDS.map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

test("the empty page of the history is gone", () => {
  assert.equal(english("emptyPage.history"), undefined)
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
    revision({ revision: 38, origin: "catalog", actor: "catalog-example" }),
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
  assert.equal(new Set(phrases.map((phrase) => phrase.key)).size, 19)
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
