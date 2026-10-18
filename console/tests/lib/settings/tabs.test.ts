import assert from "node:assert/strict"
import { test } from "node:test"

import { editDraft, newDraft } from "../../../lib/settings/draft.ts"
import { SECTIONS, type SettingsFile, TABS } from "../../../lib/settings/fields.ts"
import { OTHER_TAB, parseTab, tabMarks, tabOf, tabsOf } from "../../../lib/settings/tabs.ts"
import { english } from "../../helpers.ts"

const FILES: readonly SettingsFile[] = ["server", "node"]

for (const file of FILES) {
  test(`each section of ${file} sits in one tab, in the order of the page`, () => {
    assert.deepEqual(
      TABS[file].flatMap((tab) => tab.sections),
      SECTIONS[file],
    )
  })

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
      ["resolving", ["resolution", "upstreams", "forwarding"]],
      ["cacheAndDnssec", ["cache", "dnssec", "subnet"]],
      ["safety", ["rebinding", "rateLimits"]],
      ["privacy", ["privacy"]],
      ["zones", ["zones"]],
    ],
  )
})

test("the This node page has the four tabs that the maintainer asked for", () => {
  assert.deepEqual(
    TABS.node.map((tab) => [tab.id, tab.sections]),
    [
      ["listening", ["listeners", "whoCanAsk", "proxy"]],
      ["encryption", ["encrypted", "acme"]],
      ["loggingAndClock", ["logging", "clock"]],
      ["diskAndApi", ["diskAndApi"]],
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
  assert.equal(tabOf("node", "http_path"), "listening")
  assert.equal(tabOf("node", "acme_names"), "encryption")
  assert.equal(tabOf("node", "metrics_listen"), "loggingAndClock")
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
  assert.deepEqual(tabMarks("server", newDraft(BASE, '"41"'), { errors: [], conflicts: [] }), {})
})

test("a tab with an edit is marked changed", () => {
  let draft = editDraft(newDraft(BASE, '"41"'), "max_retries", "4")
  draft = editDraft(draft, "zones.retry", "1200")
  assert.deepEqual(tabMarks("server", draft, { errors: [], conflicts: [] }), {
    resolving: "changed",
    zones: "changed",
  })
})

test("an error comes before a conflict, and a conflict before a change", () => {
  let draft = newDraft(BASE, '"41"')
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
  assert.deepEqual(tabMarks("server", newDraft(BASE, '"41"'), { errors: ["forward[0].to"], conflicts: ["x"] }), {})
})
