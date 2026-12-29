// Holds the words of the search of the lists to WORDS, its table of words. Each key of the table
// has its text in common.json, and each key that the helpers of features/search-lists/ can give has
// a text. A key that another feature changes has its row in the table of words of that feature, as
// search.policy.disabled has in the table of the blocklists.
import assert from "node:assert/strict"
import { test } from "node:test"

import { askOf } from "../../../features/search-lists/ask.ts"
import { matchRows, stopsOf } from "../../../features/search-lists/answer.ts"
import type { SearchAnswer, SearchAsk, SearchMatch } from "../../../lib/api/search.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { PARITY_BLOCKLISTS_WORDS } from "../../fixtures/words/parity-blocklists.ts"
import { english, laterWord } from "../../helpers.ts"

// The words of the search of the lists, a page of the tools. Each row is a key of common.json and
// its English text. A change of a word changes this table and common.json together.
const WORDS: readonly (readonly [string, string])[] = [
  ["nav.tools", "Tools"],
  ["nav.searchLists", "Search lists"],
  ["search.title", "Search lists"],
  ["search.intro", "Find out which rule blocks or allows a name for a device, as the server tests it now."],
  ["search.name", "Name"],
  ["search.nameHelp", "A name such as ads.example.com."],
  ["search.nameMissing", "Type a name."],
  ["search.nameInvalid", "This is not a DNS name. Type a name such as ads.example.com."],
  ["search.device", "Device"],
  ["search.devicePlaceholder", "An address, or a device by name"],
  ["search.deviceMissing", "Type an address, or pick a device."],
  ["search.deviceInvalid", "Type an IPv4 or IPv6 address, or pick a device from the list."],
  ["search.devices.label", "Devices of clients.toml"],
  ["search.devices.none", "No device matches."],
  ["search.devices.open", "Show the devices"],
  ["search.devices.unread", "The devices did not load. You can still type an address."],
  ["search.everyOther", "Every other device"],
  ["search.type", "Type"],
  [
    "search.typeHelp",
    "A record type, such as A, AAAA or HTTPS, or its number. Empty means A. A pattern can apply to some types only.",
  ],
  ["search.submit", "Search"],
  ["search.before", "Type a name and pick a device, then click Search."],
  ["search.picked.address", "{{client}}, picked by the address {{address}}"],
  ["search.picked.name", "{{client}}"],
  ["search.picked.otherAddress", "Every other device, for the address {{address}}"],
  ["search.picked.other", "Every other device"],
  ["search.stop.device", "Device"],
  ["search.stop.group", "Group and policy"],
  ["search.stop.decision", "Decision"],
  ["search.stop.answer", "What a query gets now"],
  ["search.bypass.listed", "The address is on the bypass list."],
  ["search.bypass.not-listed", "The address is not on the bypass list."],
  ["search.bypass.not-tested", "A search by name does not test the bypass list."],
  ["search.policy.applied", "Group {{group}}. Blocking runs"],
  ["search.policy.bypassed", "Group {{group}}. The device skips blocking"],
  ["search.policy.group-off", "Group {{group}}. The group blocks nothing"],
  ["search.policy.other", "Group {{group}}. Policy {{policy}}"],
  ["search.decision.blocked", "The rules block this name"],
  ["search.decision.allowed", "The rules allow this name"],
  ["search.decision.unlisted", "No rule covers this name"],
  ["search.decision.notRun", "Blocking does not run for this query now, so this decision waits until it does."],
  ["search.decision.other", "{{decision}}"],
  ["search.rule", "Rule {{rule}}"],
  ["search.list", "List {{list}}"],
  ["search.origin.source", "A rule on a list"],
  ["search.origin.baseline", "A name on the Rules page"],
  ["search.origin.group", "An own rule of the group"],
  ["search.origin.regex", "A pattern on the Rules page"],
  ["search.origin.canary", "The Firefox canary name"],
  ["search.origin.private-relay", "A Private Relay name"],
  ["search.origin.other", "Origin {{origin}}"],
  ["search.outcome.blocked", "Blocked"],
  ["search.outcome.answered", "Answered as usual"],
  [
    "search.aliasNote",
    "The search tests the rules for this name alone. If the answer holds an alias, the name that it leads to can still be blocked. The query log shows such a block.",
  ],
  ["search.answer", "The answer of the search"],
  ["search.matches.title", "Rules that cover the name"],
  ["search.matches.intro", "Only the lists that group {{group}} uses are searched."],
  ["search.matches.empty", "No rule on the lists of group {{group}} covers this name."],
  ["search.matches.tabs", "Where the rules are"],
  ["search.matches.rulesTab", "Rules"],
  ["search.matches.listsTab", "Blocklists"],
  ["search.matches.noRules", "No rule outside the blocklists covers this name."],
  ["search.matches.noLists", "No blocklist of group {{group}} covers this name."],
  ["search.matches.effect", "Effect"],
  ["search.matches.action", "Action"],
  ["search.matches.rule", "Rule"],
  ["search.matches.where", "Where"],
  ["search.matches.kind", "Kind of rule"],
  ["search.matches.decides", "decides"],
  ["search.effect.decides", "Decides"],
  ["search.effect.cancelled", "Cancelled by an allow on its own list"],
  ["search.effect.cancels", "Cancels a block on its own list"],
  ["search.effect.unused", "Changes nothing"],
  ["search.effect.other", "{{effect}}"],
  ["search.action.block", "Block"],
  ["search.action.allow", "Allow"],
  ["search.action.other", "{{action}}"],
  ["search.where.list", "List {{list}}"],
  ["search.where.baselineBlock", "Blocked names"],
  ["search.where.baselineAllow", "Allowed names"],
  ["search.where.regex", "Patterns"],
  ["search.where.group", "Own rules of group {{group}}"],
  ["search.where.builtIn", "A built-in name"],
  ["search.where.other", "{{origin}}"],
  ["search.busy", "Another search is running on the server. Try again in a moment."],
  ["search.unavailable", "The server cannot search now."],
  ["search.noClient", "clients.toml has no device {{client}} now. Pick another device."],
  [
    "search.deviceHelp",
    "Type the address of a device, such as 192.168.1.20, to test the rules as for a query from that address. The address picks the device by its addresses, then by its subnets. A device that only its listening addresses pick, such as a guest network, needs a pick by its name.",
  ],
]

// The rows of the keys of this page that the table of the blocklists feature holds.
function movedRows(): [string, string][] {
  return PARITY_BLOCKLISTS_WORDS.filter(([key]) => key.startsWith("search.")).map(([key, text]): [string, string] => [
    key,
    text,
  ])
}

test("each key that moved to the table of the blocklists has one table", () => {
  const moved = movedRows()
  assert.ok(
    moved.some(([key]) => key === "search.policy.disabled"),
    "search.policy.disabled",
  )
  const here = new Set(WORDS.map(([key]) => key))
  for (const [key] of moved) assert.ok(!here.has(key), `${key} has a row in both tables`)
})

test("each key of the table has the text of the table", () => {
  const rows = WORDS
  assert.ok(rows.length >= 80, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = WORDS.map(([key]) => key)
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
  for (const [key, text] of [...WORDS, ...movedRows()]) {
    for (const [, value] of text.matchAll(/\{\{(\w+)\}\}/g)) {
      assert.ok(given.has(value ?? ""), `${key} has {{${value}}}`)
    }
  }
})

// Each set of words of the schema, with a word of a later server at its end.
const POLICIES: SearchAnswer["policy"][] = ["applied", "bypassed", "disabled", "group-off", laterWord("paused")]
const ORIGINS: SearchMatch["origin"][] = [
  "source",
  "baseline",
  "group",
  "regex",
  "canary",
  "private-relay",
  laterWord("feed"),
]
const EFFECTS: SearchMatch["effect"][] = ["decides", "cancelled", "cancels", "unused", laterWord("shadowed")]
const ACTIONS: SearchMatch["action"][] = ["block", "allow", laterWord("rewrite")]

function answers(): SearchAnswer[] {
  const list: SearchAnswer[] = []
  for (const policy of POLICIES) {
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
            matches: EFFECTS.flatMap((effect) =>
              ACTIONS.map((action) => ({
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
  const table = new Map([...WORDS, ...movedRows()])
  for (const { key } of new Map(phrases.map((phrase) => [phrase.key, phrase])).values()) {
    assert.equal(typeof english(key), "string", key)
    assert.ok(table.has(key), `the words table has no ${key}`)
  }
})
