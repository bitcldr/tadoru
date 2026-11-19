import assert from "node:assert/strict"
import { test } from "node:test"

import { changesOf, newDraft } from "../../../lib/drafts/draft.ts"
import { mergeAfterConflict, mergeNotice } from "../../../lib/drafts/merge.ts"
import { serverTag } from "../../helpers.ts"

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
  assert.deepEqual(merged.edits, edits)
  assert.deepEqual(merged.conflicts, ["max_retries", "cache_bytes"])
  const draft = { ...newDraft(theirs, serverTag(43)), edits: merged.edits }
  assert.equal(changesOf(draft).changes.length, 3)
  assert.deepEqual(mergeNotice(43, merged.conflicts.length), {
    kind: "info",
    phrase: { key: "settings.merged", values: { revision: 43 } },
    description: { key: "settings.pickCount", values: { count: 2 } },
  })
})

test("the toast with no conflict has no second line", () => {
  assert.deepEqual(mergeNotice(43, 0), { kind: "info", phrase: { key: "settings.merged", values: { revision: 43 } } })
})

test("a new read of the same revision keeps every edit with no conflict", () => {
  const again = structuredClone(BASE)
  const edits = { max_retries: "4", forwarders: "8.8.8.8", root_hints: "/etc/hints" }
  const merged = mergeAfterConflict(BASE, again, edits)
  assert.deepEqual(merged.edits, edits)
  assert.deepEqual(merged.conflicts, [])
})

test("a newer read keeps the edits on top of it, as after a 409", () => {
  const newer = { ...BASE, cache_bytes: 4096, max_retries: 4, "zones.retry": 300 }
  const merged = mergeAfterConflict(BASE, newer, { max_retries: "4", forwarders: "8.8.8.8", "zones.retry": "600" })
  assert.deepEqual(merged.edits, { forwarders: "8.8.8.8", "zones.retry": "600" })
  assert.deepEqual(merged.conflicts, ["zones.retry"])
})

// docs/07-parity/01-new-settings.md, "The access list": the rows of base and
// an empty row give the value of base. Where the other revision changed the
// list, the edit goes and theirs wins, with no conflict (CA-A-001). Where it
// did not, the edit stays, so the row stays on the screen (decision 395).
test("an access edit of the layout alone goes where theirs changed the list, and gives no conflict", () => {
  const base = { allow_recursion: ["10.0.0.0/8"] }
  const rows = '[{"deny":false,"entry":"10.0.0.0/8"},{"deny":false,"entry":""}]'
  assert.deepEqual(mergeAfterConflict(base, { allow_recursion: ["192.168.0.0/16"] }, { allow_recursion: rows }), {
    edits: {},
    conflicts: [],
  })
  // The second pass: rows that give the new value of theirs go too.
  const theirsRows = '[{"deny":false,"entry":"192.168.0.0/16"},{"deny":false,"entry":""}]'
  assert.deepEqual(mergeAfterConflict(base, { allow_recursion: ["192.168.0.0/16"] }, { allow_recursion: theirsRows }), {
    edits: {},
    conflicts: [],
  })
  // A real edit of the rows still gives a conflict.
  const deny = '[{"deny":true,"entry":"10.0.0.0/8"}]'
  assert.deepEqual(mergeAfterConflict(base, { allow_recursion: ["192.168.0.0/16"] }, { allow_recursion: deny }), {
    edits: { allow_recursion: deny },
    conflicts: ["allow_recursion"],
  })
})

test("an access edit of the layout alone stays where theirs did not change the list", () => {
  const base = { allow_recursion: ["10.0.0.0/8"], max_retries: 2 }
  const rows = '[{"deny":false,"entry":"10.0.0.0/8"},{"deny":false,"entry":""}]'
  assert.deepEqual(mergeAfterConflict(base, { ...base, max_retries: 3 }, { allow_recursion: rows }), {
    edits: { allow_recursion: rows },
    conflicts: [],
  })
})

// PX-A-002: two sets with the same words in another order are one value, so
// a newer revision that only writes outbound_proxy_for in another order did
// not change it. The edit stays, with no conflict.
test("a set that theirs holds in another order gives no conflict and keeps the edit", () => {
  const base = { outbound_proxy_for: ["blocklists", "acme"] }
  const theirs = { outbound_proxy_for: ["acme", "blocklists"] }
  const merged = mergeAfterConflict(base, theirs, { outbound_proxy_for: "blocklists\nacme\nforwarders" })
  assert.deepEqual(merged.conflicts, [])
  assert.deepEqual(merged.edits, { outbound_proxy_for: "blocklists\nacme\nforwarders" })
  const other = mergeAfterConflict(
    base,
    { outbound_proxy_for: ["acme"] },
    { outbound_proxy_for: "blocklists\nacme\nforwarders" },
  )
  assert.deepEqual(other.conflicts, ["outbound_proxy_for"])
})
