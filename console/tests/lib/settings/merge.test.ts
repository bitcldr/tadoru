import assert from "node:assert/strict"
import { test } from "node:test"

import { changesOf, newDraft } from "../../../lib/settings/draft.ts"
import { mergeAfterConflict, mergePhrase } from "../../../lib/settings/merge.ts"

const BASE = {
  resolution: "forward",
  forwarders: ["1.1.1.1", "9.9.9.9"],
  max_retries: 2,
  cache_bytes: 1024,
  root_hints: null,
  "zones.retry": 900,
}

test("a setting that the user did not change shows the value of theirs", () => {
  const theirs = { ...BASE, max_retries: 5, forwarders: ["8.8.8.8"] }
  const merged = mergeAfterConflict(BASE, theirs, {})
  assert.equal(merged.base, theirs)
  assert.deepEqual(merged.edits, {})
  assert.deepEqual(merged.conflicts, [])
})

test("an edit stays when the other revision did not change its setting", () => {
  const theirs = { ...BASE, cache_bytes: 2048 }
  const merged = mergeAfterConflict(BASE, theirs, { max_retries: "4", forwarders: "1.1.1.1" })
  assert.deepEqual(merged.edits, { max_retries: "4", forwarders: "1.1.1.1" })
  assert.deepEqual(merged.conflicts, [])
})

test("an edit goes when the other revision changed its setting to the same value", () => {
  const theirs = { ...BASE, max_retries: 4, forwarders: ["8.8.8.8", "8.8.4.4"] }
  const merged = mergeAfterConflict(BASE, theirs, { max_retries: " 4 ", forwarders: "8.8.8.8\n\n8.8.4.4\n" })
  assert.deepEqual(merged.edits, {})
  assert.deepEqual(merged.conflicts, [])
})

test("an edit and another value of the other revision give a conflict", () => {
  const theirs = { ...BASE, max_retries: 6, forwarders: ["8.8.4.4"] }
  const merged = mergeAfterConflict(BASE, theirs, { max_retries: "4", forwarders: "8.8.8.8" })
  assert.deepEqual(merged.edits, { max_retries: "4", forwarders: "8.8.8.8" })
  assert.deepEqual(merged.conflicts, ["forwarders", "max_retries"])
})

test("a list in another order is another value", () => {
  const theirs = { ...BASE, forwarders: ["9.9.9.9", "1.1.1.1"] }
  const merged = mergeAfterConflict(BASE, theirs, { forwarders: "8.8.8.8" })
  assert.deepEqual(merged.conflicts, ["forwarders"])
})

test("an input that does not parse is a conflict when the other revision changed its setting", () => {
  const theirs = { ...BASE, max_retries: 6 }
  const merged = mergeAfterConflict(BASE, theirs, { max_retries: "4a" })
  assert.deepEqual(merged.edits, { max_retries: "4a" })
  assert.deepEqual(merged.conflicts, ["max_retries"])
})

test("two conflicts and one kept edit give the right counts, and the new base is theirs", () => {
  const theirs = { ...BASE, max_retries: 6, cache_bytes: 4096, forwarders: ["8.8.4.4"] }
  const edits = { max_retries: "4", cache_bytes: "2048", "zones.retry": "600" }
  const merged = mergeAfterConflict(BASE, theirs, edits)
  assert.equal(merged.base, theirs)
  assert.deepEqual(merged.edits, edits)
  assert.deepEqual(merged.conflicts, ["max_retries", "cache_bytes"])
  const draft = { ...newDraft(merged.base, '"43"'), edits: merged.edits }
  assert.equal(changesOf(draft).changes.length, 3)
  assert.deepEqual(mergePhrase(43, merged.conflicts.length), {
    message: { key: "settings.merged", values: { revision: 43 } },
    description: { key: "settings.pickCount", values: { count: 2 } },
  })
})

test("the toast with no conflict has no second line", () => {
  assert.deepEqual(mergePhrase(43, 0), {
    message: { key: "settings.merged", values: { revision: 43 } },
    description: null,
  })
})

test("a new read of the same revision keeps every edit with no conflict", () => {
  const again = structuredClone(BASE)
  const edits = { max_retries: "4", forwarders: "8.8.8.8", root_hints: "/etc/hints" }
  const merged = mergeAfterConflict(BASE, again, edits)
  assert.equal(merged.base, again)
  assert.deepEqual(merged.edits, edits)
  assert.deepEqual(merged.conflicts, [])
})

test("a newer read keeps the edits on top of it, as after a 409", () => {
  const newer = { ...BASE, cache_bytes: 4096, max_retries: 4, "zones.retry": 300 }
  const merged = mergeAfterConflict(BASE, newer, { max_retries: "4", forwarders: "8.8.8.8", "zones.retry": "600" })
  assert.deepEqual(merged.edits, { forwarders: "8.8.8.8", "zones.retry": "600" })
  assert.deepEqual(merged.conflicts, ["zones.retry"])
})
