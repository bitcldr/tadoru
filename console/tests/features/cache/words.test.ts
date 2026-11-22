// Holds the words of the cache page to the table "Words on the screen" of the design page "The
// Cache", from its copy in tests/fixtures/words/cache.ts (decision 918). Each key of the table has
// its text in common.json, and each key that the helpers of features/cache/view.ts can give has a
// text.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { CacheView } from "../../../lib/api/cache.ts"
import {
  entryWhat,
  flushQuestion,
  flushSummary,
  VALIDATION_STATES,
  validationOf,
} from "../../../features/cache/view.ts"
import { tabsOf } from "../../../features/cache/tabs.ts"
import { labeledParts, splitRecord } from "../../../lib/record-line.ts"
import { CACHE_WORDS } from "../../fixtures/words/cache.ts"
import { english } from "../../helpers.ts"

const ROWS: [string, string][] = CACHE_WORDS.map(([key, text]) => [key, text])

test("each key of the table has the text of the table", () => {
  const rows = ROWS
  assert.ok(rows.length >= 50, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = ROWS.map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

// A text with a count has a form for one, such as "1 name", in the key that
// ends in "_one". The form for one says the same with no plural.
test("each text with a count has a form for one", () => {
  for (const [key, text] of ROWS) {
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
  // The label and the count of each tab, with a count that says more come.
  const parts = { ...view, below: [{ label: "www", names: 1 }], entries: [], tailored: [], names_hidden: false }
  const cut = { ttl: 60, failing: false, servers: [] }
  for (const tab of tabsOf({ ...parts, more: "www", denied_by: "com.", delegation: cut })) {
    phrases.push({ key: tab.label, values: {} })
    if (tab.count) phrases.push(tab.count)
  }
  phrases.push(...tabsOf({ ...parts, more: null }).flatMap((tab) => (tab.count ? [tab.count] : [])))
  phrases.push({ key: "cache.tabs", values: {} })
  phrases.push({ key: "cache.flushed", values: {} }, { key: "cache.flushedNone", values: {} })
  // toAsciiName of lib/dns-name.ts gives no words, so the page gives its own for a refused name.
  phrases.push({ key: "cache.nameInvalid", values: {} })
  for (const phrase of phrases) {
    assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})

// The tip of DNSSEC gives each state its word and what it means, one line
// each (the maintainer, 2026-11-07). Each state that validationOf names is in
// it once, and each line has its two texts in the words table.
test("the tip of DNSSEC has each state with its word and its meaning", () => {
  const table = new Map(ROWS)
  const named = Object.keys(english("cache.validation") as Record<string, string>).filter((state) => state !== "other")
  assert.deepEqual([...VALIDATION_STATES].sort(), named.sort())
  assert.deepEqual(Object.keys(english("cache.validationInfo") as Record<string, string>).sort(), named.sort())
  for (const state of VALIDATION_STATES) {
    assert.equal(validationOf(state).key, `cache.validation.${state}`, state)
    for (const key of [`cache.validation.${state}`, `cache.validationInfo.${state}`]) {
      assert.equal(typeof english(key), "string", key)
      assert.equal(table.get(key), english(key), key)
    }
  }
})

// The labels of a record line come from labeledParts of the core. The words
// of the core are in the table of the design page "The Shell", because the
// Cache and the Zones pages both use them. A copy of its rows of a record line (decision 918): a
// change of the table changes the design page, this copy and common.json together.
const SHELL_RECORD_WORDS: readonly (readonly [string, string])[] = [
  ["recordLine.owner", "Name"],
  ["recordLine.ttl", "TTL"],
  ["recordLine.type", "Type"],
  ["recordLine.data", "Data"],
]

test("each label of a record line is in the table of the shell", () => {
  const table = new Map(SHELL_RECORD_WORDS.map(([key, text]): [string, string] => [key, text]))
  const parts = labeledParts(splitRecord("example.com. 212 IN A 93.184.215.14", null))
  assert.equal(parts.length, 4)
  for (const { key } of parts) {
    assert.ok(table.has(key), `the words table of the shell has no ${key}`)
    assert.equal(english(key), table.get(key), key)
  }
})
