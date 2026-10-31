// Holds the words of the cache page to the table "Words on the screen" of
// docs/02-monitor/04-cache.md. Each key of the table has its text in
// common.json, and each key that the helpers of features/cache/view.ts can give
// has a text.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { CacheView } from "../../../lib/api/cache.ts"
import { entryWhat, flushQuestion, flushSummary, toAsciiName, validationOf } from "../../../features/cache/view.ts"
import { english, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/02-monitor/04-cache.md"

test("each key of the table has the text of the table", () => {
  const rows = wordsTable(FEATURE)
  assert.ok(rows.length >= 50, `the table gave only ${rows.length} rows`)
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

// A text with a count has a form for one, such as "1 name", in the key that
// ends in "_one". The form for one says the same with no plural.
test("each text with a count has a form for one", () => {
  for (const [key, text] of wordsTable(FEATURE)) {
    if (!text.includes("{{count")) continue
    const one = english(`${key}_one`)
    assert.equal(typeof one, "string", `${key}_one`)
    assert.notEqual(one, text, `${key}_one`)
  }
})

test("each key that the helpers give has a text", () => {
  const view = { name: "example.com.", totals: { answers: { names: 3 } } } as CacheView
  const phrases = [
    ...["records", "no-records", "failed", "something-new"].map((kind) => entryWhat(kind as never)),
    ...["unchecked", "secure", "insecure", "bogus", "indeterminate", "something-new"].map((state) =>
      validationOf(state as never),
    ),
    ...(["name", "below", "all"] as const).flatMap((kind) => {
      const { question, button } = flushQuestion({ kind, name: "example.com." }, view)
      return [question, { key: button, values: {} }]
    }),
    ...flushSummary({ answers: 1, tailored: 1, delegations: 1, links: 1, spans: 1 }),
  ]
  phrases.push({ key: "cache.flushed", values: {} }, { key: "cache.flushedNone", values: {} })
  const invalid = toAsciiName("")
  assert.ok(!invalid.ok)
  phrases.push(invalid.error)
  for (const phrase of phrases) {
    assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})
