import assert from "node:assert/strict"
import { test } from "node:test"

import { editDraft, newDraft } from "../../../lib/drafts/draft.ts"
import { type SettingsFile, TABS } from "../../../lib/drafts/fields.ts"
import { OTHER_TAB, parseTab, tabMarks, tabOf, tabsOf } from "../../../lib/drafts/tabs.ts"
import { english, serverTag } from "../../helpers.ts"

const FILES: readonly SettingsFile[] = ["server", "node"]

for (const file of FILES) {
  test(`each tab of ${file} has a label with English text`, () => {
    for (const tab of TABS[file]) {
      assert.equal(tab.label, `settingsTabs.${file}.${tab.id}`)
      const text = english(tab.label)
      assert.equal(typeof text, "string", tab.id)
      assert.notEqual((text as string).trim(), "", tab.id)
    }
  })

  test(`the tab ids of ${file} are unique and none is the id of Other settings`, () => {
    const ids = TABS[file].map((tab) => tab.id)
    assert.equal(new Set(ids).size, ids.length)
    assert.ok(!ids.includes(OTHER_TAB))
  })
}

test("the DNS page has the five tabs that the maintainer asked for", () => {
  assert.deepEqual(
    TABS.server.map((tab) => [tab.id, tab.sections]),
    [
      ["resolving", ["resolution", "upstreams", "payload", "forwarding"]],
      ["cacheAndDnssec", ["cache", "dnssec", "subnet"]],
      ["safety", ["rebinding", "rateLimits"]],
      ["privacy", ["privacy"]],
      ["zones", ["zones", "transfers"]],
    ],
  )
})

test("the This node page has the four tabs that the maintainer asked for", () => {
  assert.deepEqual(
    TABS.node.map((tab) => [tab.id, tab.sections]),
    [
      ["listening", ["identity", "listeners", "sockets", "whoCanAsk", "proxy", "outboundProxy"]],
      ["encryption", ["encrypted", "acme"]],
      ["loggingAndClock", ["logging", "logFile", "clock"]],
      ["diskAndApi", ["diskAndApi", "store", "updates"]],
    ],
  )
})

test("Other settings is the last tab only when the answer has such settings", () => {
  assert.deepEqual(
    tabsOf("server", false).map((tab) => tab.id),
    ["resolving", "cacheAndDnssec", "safety", "privacy", "zones"],
  )
  const tabs = tabsOf("server", true)
  assert.equal(tabs.length, 6)
  assert.deepEqual(tabs.at(-1), { id: OTHER_TAB, label: "settings.otherSettings", sections: [] })
})

test("tabOf gives the tab of a setting, and null for a key that no field holds", () => {
  assert.equal(tabOf("server", "max_retries"), "resolving")
  assert.equal(tabOf("server", "forward"), "resolving")
  assert.equal(tabOf("server", "ecs_send"), "cacheAndDnssec")
  assert.equal(tabOf("server", "rate_connections"), "safety")
  assert.equal(tabOf("server", "store_names"), "privacy")
  assert.equal(tabOf("server", "zones.retry"), "zones")
  assert.equal(tabOf("server", "zones.transfer.allow"), "zones")
  assert.equal(tabOf("node", "http_path"), "listening")
  assert.equal(tabOf("node", "acme_names"), "encryption")
  assert.equal(tabOf("node", "metrics_listen"), "loggingAndClock")
  assert.equal(tabOf("node", "log_file_mib"), "loggingAndClock")
  assert.equal(tabOf("node", "api_listen"), "diskAndApi")
  assert.equal(tabOf("server", "listen"), null)
  assert.equal(tabOf("server", "new_setting"), null)
})

test("parseTab keeps a known id, and gives the first tab otherwise", () => {
  assert.equal(parseTab("server", "safety", false), "safety")
  assert.equal(parseTab("server", null, false), "resolving")
  assert.equal(parseTab("server", "", false), "resolving")
  assert.equal(parseTab("server", "listening", false), "resolving")
  assert.equal(parseTab("server", "Safety", false), "resolving")
  assert.equal(parseTab("node", "encryption", false), "encryption")
  assert.equal(parseTab("server", OTHER_TAB, true), OTHER_TAB)
  assert.equal(parseTab("server", OTHER_TAB, false), "resolving")
})

const BASE = { resolution: "forward", max_retries: 2, cache_bytes: 1024, store_names: true, "zones.retry": 900 }

test("a tab with no edit, error or conflict has no mark", () => {
  assert.deepEqual(tabMarks("server", newDraft(BASE, serverTag(41)), { errors: [], conflicts: [] }), {})
})

test("a tab with an edit is marked changed", () => {
  let draft = editDraft(newDraft(BASE, serverTag(41)), "max_retries", "4")
  draft = editDraft(draft, "zones.retry", "1200")
  assert.deepEqual(tabMarks("server", draft, { errors: [], conflicts: [] }), {
    resolving: "changed",
    zones: "changed",
  })
})

// CA-A2-002: an edit of the layout of an access list alone, such as a new
// empty row, changes nothing, so its tab has no mark. A deny row has one.
test("an empty access row alone gives no tab mark", () => {
  const draft = newDraft({ allow_recursion: ["10.0.0.0/8"] }, serverTag(41))
  const empty = editDraft(draft, "allow_recursion", '[{"deny":false,"entry":"10.0.0.0/8"},{"deny":false,"entry":""}]')
  assert.equal(Object.keys(empty.edits).length, 1)
  assert.deepEqual(tabMarks("node", empty, { errors: [], conflicts: [] }), {})
  const deny = editDraft(draft, "allow_recursion", '[{"deny":true,"entry":"10.0.0.0/8"}]')
  assert.deepEqual(tabMarks("node", deny, { errors: [], conflicts: [] }), { listening: "changed" })
})

test("an error comes before a conflict, and a conflict before a change", () => {
  let draft = newDraft(BASE, serverTag(41))
  draft = editDraft(draft, "max_retries", "4a")
  draft = editDraft(draft, "cache_bytes", "2048")
  draft = editDraft(draft, "store_names", false)
  draft = editDraft(draft, "zones.retry", "1200")
  const marks = tabMarks("server", draft, {
    errors: ["max_retries", "store_names"],
    conflicts: ["cache_bytes", "store_names"],
  })
  assert.deepEqual(marks, { resolving: "error", cacheAndDnssec: "conflict", privacy: "error", zones: "changed" })
})

test("a key that no field holds gives no mark", () => {
  assert.deepEqual(
    tabMarks("server", newDraft(BASE, serverTag(41)), { errors: ["forward[0].to"], conflicts: ["x"] }),
    {},
  )
})
