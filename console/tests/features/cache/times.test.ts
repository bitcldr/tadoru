// Each time on the cache page is a time left, so it shows in its two largest units with
// spanText, such as "23 h 56 min", and never as a count of seconds (decision 502). A record line
// keeps its TTL as a count of seconds, as a line of a zone file does. The rules are spanParts of
// lib/format.ts and spanText of features/cache/view.ts, with their own tests, and
// tests/features/cache/page.test.tsx holds the page. The words come from the copy of the table of
// the design page "The Cache" (decision 918).
import assert from "node:assert/strict"
import { test } from "node:test"

import { CACHE_WORDS } from "../../fixtures/words/cache.ts"
import { english } from "../../helpers.ts"

// The page holds no word of a bare count of seconds, and a stale answer names its time left as a
// span. tests/features/cache/page.test.tsx holds each time of the page in words.
test("the words hold no bare count of seconds, and a stale answer names its span", () => {
  assert.equal(english("cache.seconds"), undefined)
  assert.match(english("cache.staleSent") as string, /\{\{span\}\}/)
})

test("each part of a time left has its text in the words table", () => {
  const table = new Map(CACHE_WORDS.map(([key, text]): [string, string] => [key, text]))
  for (const unit of ["day", "hour", "minute", "second"]) {
    const key = `cache.span.${unit}`
    assert.equal(typeof english(key), "string", key)
    assert.equal(table.get(key), english(key), key)
  }
})
