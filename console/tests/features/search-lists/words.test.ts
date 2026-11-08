// Holds the words of the search of the lists to the table "Words on the screen" of
// docs/07-parity/04-tools.md. Each key of the table has its text in common.json, and each key
// that the helpers of features/search-lists/ can give has a text. A key that another feature changes
// has its row in the words table of that file, as search.policy.disabled has in
// docs/07-parity/03-blocklists.md (its task 9).
import assert from "node:assert/strict"
import { test } from "node:test"

import { askOf } from "../../../features/search-lists/ask.ts"
import { matchRows, stopsOf } from "../../../features/search-lists/answer.ts"
import type { SearchAnswer, SearchAsk } from "../../../lib/api/search.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { english, laterWord, taskWordsTable, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/07-parity/04-tools.md"
const BLOCKLISTS = "docs/07-parity/03-blocklists.md"

// The rows of the keys of this page that the table of the blocklists feature holds.
function movedRows(): [string, string][] {
  return taskWordsTable(BLOCKLISTS)
    .filter(([key]) => key.startsWith("search."))
    .map(([key, text]): [string, string] => [key, text])
}

test("each key that moved to the table of the blocklists has one table", () => {
  const moved = movedRows()
  assert.ok(
    moved.some(([key]) => key === "search.policy.disabled"),
    "search.policy.disabled",
  )
  const here = new Set(wordsTable(FEATURE).map(([key]) => key))
  for (const [key] of moved) assert.ok(!here.has(key), `${key} has a row in both tables`)
})

test("each key of the table has the text of the table", () => {
  const rows = wordsTable(FEATURE)
  assert.ok(rows.length >= 80, `the table gave only ${rows.length} rows`)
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

// Each value of a text is one that the helpers give, so no text shows a bare {{value}}. The moved
// rows count too.
test("each value of a text of the table is a value that the helpers give", () => {
  const given = new Set([
    "client",
    "address",
    "group",
    "policy",
    "decision",
    "rule",
    "list",
    "origin",
    "effect",
    "action",
  ])
  for (const [key, text] of [...wordsTable(FEATURE), ...movedRows()]) {
    for (const [, value] of text.matchAll(/\{\{(\w+)\}\}/g)) {
      assert.ok(given.has(value ?? ""), `${key} has {{${value}}}`)
    }
  }
})

const ORIGINS = ["source", "baseline", "group", "regex", "canary", "private-relay", "feed"]

function answers(): SearchAnswer[] {
  const list: SearchAnswer[] = []
  for (const policy of ["applied", "bypassed", "disabled", "group-off", "paused"]) {
    const decisions: SearchAnswer["decision"][] = ["blocked", "allowed", "unlisted", laterWord("rewritten")]
    for (const decision of decisions) {
      for (const bypass of ["listed", "not-listed", "not-tested"] as const) {
        for (const origin of ORIGINS) {
          list.push({
            name: "ads.example.com",
            qtype: 1,
            client: decision === "allowed" ? "default" : "kids-tablet",
            group: "kids",
            bypass,
            policy,
            decision,
            by: { action: "block", origin, list: "hagezi-pro", rule: "ads.example.com" },
            matches: ["decides", "cancelled", "cancels", "unused", "shadowed"].flatMap((effect) =>
              ["block", "allow", "rewrite"].map((action) => ({
                action,
                origin,
                effect,
                list: "oisd",
                rule: undefined,
              })),
            ),
          })
        }
      }
    }
  }
  return list
}

test("each key that the helpers give has a text", () => {
  const asks: SearchAsk[] = [
    { name: "ads.example.com", device: "192.168.1.20" },
    { name: "ads.example.com", client: "kids-tablet" },
  ]
  const phrases: Phrase[] = []
  for (const each of answers()) {
    for (const ask of asks) {
      const path = stopsOf(each, ask)
      for (const stop of [path.device, path.group, path.decision, path.answer]) phrases.push(stop, ...stop.details)
    }
    for (const row of matchRows(each)) {
      phrases.push(row.effect, row.action, row.where)
      if (row.rule.kind === "origin") phrases.push(row.rule.origin)
    }
  }
  for (const fields of [
    { name: "", device: "" },
    { name: "a..b", device: "phone" },
  ]) {
    const checked = askOf(fields, [])
    assert.ok(!checked.ok)
    phrases.push(...Object.values(checked.errors))
  }
  const table = new Map([...wordsTable(FEATURE), ...movedRows()])
  for (const { key } of new Map(phrases.map((phrase) => [phrase.key, phrase])).values()) {
    assert.equal(typeof english(key), "string", key)
    assert.ok(table.has(key), `the words table has no ${key}`)
  }
})
