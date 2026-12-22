// Holds the words of the Rules page to WORDS, its table of words. Each key of the table has its
// text in common.json, and each key that the helpers of features/rules/ can give, or that the page
// builds from a list or a mode, has a text.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Phrase } from "../../../lib/phrase.ts"
import { MODES, patternInputs, patternOf } from "../../../features/rules/entries.ts"
import { nameEntryOf, otherListLine } from "../../../lib/blocking/names.ts"
import { summaryOf } from "../../../features/rules/summary.ts"
import { emptyPhrase, RULE_LISTS, RULE_TABS, totalsOf } from "../../../features/rules/view.ts"
import { initialLists } from "../../../lib/drafts/lists-draft.ts"
import { english } from "../../helpers.ts"

// The words of the Rules page. Each row is a key of common.json and its English text. A change of a
// word changes this table and common.json together.
const WORDS: readonly (readonly [string, string])[] = [
  ["rules.title", "Rules"],
  ["rules.totalBlock", "{{count, number}} blocked names"],
  ["rules.totalAllow", "{{count, number}} allowed names"],
  ["rules.totalRegex", "{{count, number}} patterns"],
  ["rules.tab.block", "Blocked names"],
  ["rules.tab.allow", "Allowed names"],
  ["rules.tab.regex", "Patterns"],
  ["rules.tabs", "Lists of rules"],
  ["rules.find", "Find a name"],
  ["rules.addBlock", "Add a blocked name"],
  ["rules.addAllow", "Add an allowed name"],
  ["rules.addRegex", "Add a pattern"],
  ["rules.edit", "Edit"],
  ["rules.remove", "Remove"],
  ["rules.askRemove", "Remove {{entry}}?"],
  ["rules.undo", "Undo"],
  ["rules.emptyBlock", "No blocked names yet."],
  ["rules.emptyHelp.block", "Add a name to block it on every device, for example ads.example.net."],
  ["rules.emptyHelp.allow", "Add a name that a blocklist blocks and that you need, for example shop.example.com."],
  [
    "rules.emptyHelp.regex",
    "Add a pattern to block each name that matches it. For most cases, a blocked name is enough.",
  ],
  ["rules.emptyAllow", "No allowed names yet."],
  ["rules.emptyRegex", "No patterns yet."],
  ["rules.noMatch", "No entry holds {{text}}."],
  ["rules.dialog.name", "Name"],
  ["rules.dialog.note", "Note"],
  ["rules.dialog.nameTaken", "This list holds this name already."],
  ["rules.dialog.nameRemoved", 'This list holds this name, struck out. Click "Undo" on its row to keep it.'],
  ["rules.dialog.allowWins", "The allowed names hold {{name}} too, and an allowed name wins."],
  ["rules.dialog.blockedToo", "The blocked names hold {{name}} too. This allowed name wins."],
  ["rules.dialog.pattern", "Pattern"],
  ["rules.dialog.action", "What a match does"],
  ["rules.dialog.invert", "Match the names that the pattern does not match"],
  ["rules.dialog.answer", "Answer"],
  ["rules.dialog.groupAnswer", "The answer of the group"],
  ["rules.dialog.types", "Types"],
  ["rules.dialog.groups", "Groups"],
  ["rules.dialog.groupsUnread", "The groups did not load."],
  ["rules.dialog.actionOf.block", "Block"],
  ["rules.dialog.actionOf.allow", "Allow"],
  ["rules.dialog.modeOf.zero", "The zero address"],
  ["rules.dialog.modeOf.nodata", "No data"],
  ["rules.dialog.modeOf.nxdomain", "NXDOMAIN"],
  ["rules.dialog.modeOf.address", "The addresses below"],
  ["rules.dialog.block_v4", "IPv4 address"],
  ["rules.dialog.block_v6", "IPv6 address"],
  ["rules.dialog.help.action", "An allow rule takes no answer and no address."],
  ["rules.dialog.help.answer", "What a blocked name gets. With the answer of the group, the group decides."],
  ["rules.dialog.help.address", "Give one address or both. A question of the other type gets an empty answer."],
  ["rules.dialog.help.types", "One query type on each line, such as A or AAAA. Empty means every type."],
  ["rules.rowActions", "Actions of {{entry}}"],
  ["rules.mark.new", "new"],
  ["rules.mark.changed", "changed"],
  ["rules.mark.removed", "removed"],
  ["rules.conflict", "Another change of blocking.toml came first, in revision {{revision}}."],
  ["lists.keepMine", "Keep your list"],
  ["lists.takeTheirs", "Take the list of revision {{revision}}"],
  ["rules.pickFirst", "Pick a list first in each tab that shows a newer revision."],
  ["rules.reviewAbout", '"Save changes" sends each list that changed to the server.'],
  ["rules.dialog.about", 'Nothing goes to the server before "Save changes".'],
  ["rules.dialog.editTitle", "Change {{name}}"],
  ["rules.dialog.help.name", "It covers the names under it too, so ads.example.com also covers img.ads.example.com."],
  [
    "rules.dialog.help.note",
    "Why you added the name, for whoever reads blocking.toml later. The server does not read it.",
  ],
  ["rules.summary.block", "Blocks {{types}} for {{groups}}"],
  ["rules.summary.blockAs", "Blocks {{types}} for {{groups}}, as {{answer}}"],
  ["rules.summary.blockInverted", "Blocks {{types}} for {{groups}} where the pattern does not match"],
  ["rules.summary.blockInvertedAs", "Blocks {{types}} for {{groups}} where the pattern does not match, as {{answer}}"],
  ["rules.summary.allow", "Allows {{types}} for {{groups}}"],
  ["rules.summary.allowInverted", "Allows {{types}} for {{groups}} where the pattern does not match"],
  ["rules.summary.everyType", "every type"],
  ["rules.summary.everyGroup", "every group"],
  ["rules.summary.mode.zero", "the zero address"],
  ["rules.summary.mode.nodata", "no data"],
  ["rules.summary.mode.nxdomain", "NXDOMAIN"],
  ["rules.summary.mode.address", "{{addresses}}"],
  ["rules.summary.mode.addressNone", "an address, with none set"],
  [
    "rules.dialog.help.pattern",
    "A regular expression, a short text that describes the shape of a name. It matches anywhere in the name, in lower case and with no dot at the end. A dot alone matches any character, so write \\. for a dot. For example, ads\\. matches img.ads.example.com, and ^ads\\. matches only a name whose first label is ads, such as ads.example.com.",
  ],
  [
    "rules.dialog.help.invert",
    "An inverted block blocks every name that the pattern does not match, and an inverted allow allows every such name. For example, an inverted block of ^school\\. for the group kids blocks every name whose first label is not school.",
  ],
  [
    "rules.dialog.help.groups",
    "The groups of the Devices page that the rule applies to. None checked means every group. For example, check only kids to block a pattern for the devices of that group alone.",
  ],
]

test("each key of the table has the text of the table", () => {
  const rows = WORDS
  assert.ok(rows.length >= 70, `the table gave only ${rows.length} rows`)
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

test("each text with a count has a form for one", () => {
  for (const [key, text] of WORDS) {
    if (!text.includes("{{count")) continue
    const one = english(`${key}_one`)
    assert.equal(typeof one, "string", `${key}_one`)
    assert.notEqual(one, text, `${key}_one`)
  }
})

function hasText(phrase: Phrase | string) {
  const key = typeof phrase === "string" ? phrase : phrase.key
  assert.equal(typeof english(key), "string", key)
}

test("each key that the helpers give has a text", () => {
  for (const tab of RULE_TABS) {
    hasText(tab.label)
    hasText(emptyPhrase(tab.id, ""))
  }
  hasText(emptyPhrase("block", "ads"))
  for (const total of totalsOf(initialLists(RULE_LISTS, "blocking"))) hasText(total)
  for (const action of ["block", "allow"]) {
    for (const invert of [false, true]) {
      for (const mode of [undefined, ...MODES]) {
        const summary = summaryOf({ pattern: "x", action, invert, mode, block_v4: "0.0.0.0" })
        hasText(summary.key)
        if (summary.answer) hasText(`rules.summary.mode.${summary.answer.mode}`)
      }
    }
  }
  for (const key of ["everyType", "everyGroup", "mode.addressNone"]) hasText(`rules.summary.${key}`)
  for (const list of ["block", "allow"] as const) {
    const line = otherListLine(list, "a.example", ["a.example"])
    assert.ok(line)
    hasText(line)
  }
  const taken = nameEntryOf({ name: "a.example", note: "" }, ["a.example"])
  const removed = nameEntryOf({ name: "a.example", note: "" }, ["a.example"], undefined, ["a.example"])
  const empty = patternOf({ ...patternInputs(), pattern: " " })
  for (const built of [taken, removed, empty]) {
    assert.ok(!built.ok)
    for (const error of Object.values(built.errors)) hasText(error)
  }
})

test("the dialog of a pattern names each action and each answer", () => {
  for (const action of ["block", "allow"]) hasText(`rules.dialog.actionOf.${action}`)
  for (const mode of MODES) hasText(`rules.dialog.modeOf.${mode}`)
  for (const key of ["pattern", "invert", "answer", "types", "groups", "address", "note", "name"]) {
    hasText(`rules.dialog.help.${key}`)
  }
})
