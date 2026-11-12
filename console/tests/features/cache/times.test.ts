// Each time on the cache page is a time left, so it shows in its two
// largest units with spanText, such as "23 h 56 min", and never as a count
// of seconds (decision 502). A record line keeps its TTL as a count of
// seconds: the same time left in the form of a line of a zone file, which
// LabeledRecord draws from the line itself. These tests read the source,
// because the tests run no browser. The rules are spanParts of lib/format.ts
// and spanText of features/cache/view.ts, with their own tests.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { english, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/02-monitor/04-cache.md"

const sourceOf = (path: string) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8")

const count = (text: string, pattern: RegExp) => (text.match(pattern) ?? []).length

test("no time on the cache page is a bare count of seconds", () => {
  for (const path of ["features/cache/page.tsx", "features/cache/entries.tsx", "features/cache/parts.tsx"]) {
    assert.doesNotMatch(sourceOf(path), /cache\.seconds/, path)
  }
  assert.equal(english("cache.seconds"), undefined)
  assert.match(english("cache.staleSent") as string, /\{\{span\}\}/)
})

// Each read of a TTL in the entries goes to Span or to spanText, except the
// one that hands the TTL of a row to Ttl, which draws it with Span. So a new
// time drawn in another form fails here.
test("each time of the entries goes through Span or spanText", () => {
  const entries = sourceOf("features/cache/entries.tsx")
  // A read of the field ttl of a value, not the key cache.ttl of a label.
  const reads = count(entries, /(?<!cache)\.ttl\b/g)
  const handed = count(entries, /<Ttl ttl=\{[^}]*\.ttl\}/g)
  const shown = count(entries, /<Span seconds=\{[^}]*\.ttl\}/g) + count(entries, /spanText\([^)]*\.ttl\b/g)
  assert.equal(handed, 1, "the TTL of a row does not go to Ttl")
  assert.match(entries, /function Ttl\([^)]*\)[^]*?<Span seconds=\{ttl\} \/>/)
  assert.ok(reads >= 5, `only ${reads} reads of a TTL`)
  assert.equal(shown + handed, reads, "a time of the entries does not go through Span or spanText")
})

test("each part of a time left has its text in the words table", () => {
  const table = new Map(wordsTable(FEATURE))
  for (const unit of ["day", "hour", "minute", "second"]) {
    const key = `cache.span.${unit}`
    assert.equal(typeof english(key), "string", key)
    assert.equal(table.get(key), english(key), key)
  }
})
