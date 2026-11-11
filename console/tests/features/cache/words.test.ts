import { readFileSync } from "node:fs"
// Holds the words of the cache page to the table "Words on the screen" of
// docs/02-monitor/04-cache.md. Each key of the table has its text in
// common.json, and each key that the helpers of features/cache/view.ts can give
// has a text.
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
  const table = new Map(wordsTable(FEATURE))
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

// The labels of the cache (01-shell.md, the labels of the values): each key is in
// the source and in the words table.
test("the labels of the values use keys of the table", () => {
  const source = ["features/cache/page.tsx", "features/cache/entries.tsx", "features/cache/dnssec-tip.tsx"]
    .map((path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"))
    .join("\n")
  const table = new Set(wordsTable(FEATURE).map(([key]) => key))
  for (const key of [
    "cache.totalSize",
    "cache.timeLeft",
    "cache.soa",
    "cache.addresses",
    "cache.staleSent",
    "cache.ttl",
    "cache.ttlInfo",
    "cache.staleTtlInfo",
    "cache.dnssecTip",
  ]) {
    assert.ok(source.includes(`"${key}"`), `the page does not use ${key}`)
    assert.ok(table.has(key), `the words table has no ${key}`)
  }
})

// The labels of a record line come from labeledParts of the core. The words
// of the core are in the table of 01-foundation/01-shell.md, because the
// Cache and the Zones pages both use them.
test("each label of a record line is in the table of the shell", () => {
  const table = new Map(wordsTable("docs/01-foundation/01-shell.md"))
  const parts = labeledParts(splitRecord("example.com. 212 IN A 93.184.215.14", null))
  assert.equal(parts.length, 4)
  for (const { key } of parts) {
    assert.ok(table.has(key), `the words table of the shell has no ${key}`)
    assert.equal(english(key), table.get(key), key)
  }
})
