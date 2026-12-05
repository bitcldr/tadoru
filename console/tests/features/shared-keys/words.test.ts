// Holds the words of the Shared keys page to SHARED_KEYS_WORDS, its table of words. Each key of the
// table has its text in common.json, common.json has no other key of the page, and each key that
// the rules of features/shared-keys/ give has a text.
import assert from "node:assert/strict"
import { test } from "node:test"

import { TSIG_ALGORITHMS, type TsigFault } from "../../../lib/api/tsig-keys.ts"
import { faultLines, secretLine, useLines } from "../../../features/shared-keys/view.ts"
import { SHARED_KEYS_WORDS } from "../../fixtures/words/shared-keys.ts"
import { english } from "../../helpers.ts"

const FAULTS: readonly TsigFault[] = [
  "link",
  "not_a_file",
  "wrong_owner",
  "wrong_mode",
  "too_large",
  "unread",
  "not_toml",
  "version",
  "bad_entry",
  "duplicate",
  "too_many",
  "directory_link",
  "directory_not_a_directory",
  "directory_wrong_owner",
  "directory_wrong_mode",
  "directory_unread",
  "unsettled",
]

type Messages = { [key: string]: string | Messages }

function keysOf(node: Messages, prefix: string): string[] {
  return Object.entries(node).flatMap(([key, value]) =>
    typeof value === "string" ? [`${prefix}${key}`] : keysOf(value, `${prefix}${key}.`),
  )
}

test("each key of the table has the text of the table", () => {
  assert.ok(SHARED_KEYS_WORDS.length >= 50, `the table gave only ${SHARED_KEYS_WORDS.length} rows`)
  for (const [key, text] of SHARED_KEYS_WORDS) assert.equal(english(key), text, key)
})

test("common.json has no key of the page that the table does not hold", () => {
  const table = new Set(SHARED_KEYS_WORDS.map(([key]) => key))
  for (const key of keysOf(english("sharedKeys") as Messages, "sharedKeys.")) assert.ok(table.has(key), key)
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = SHARED_KEYS_WORDS.map(([key]) => key)
  for (const key of keys) assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
})

test("each word of a fault and its fix has a text, and the box never says to remove the file", () => {
  for (const word of [...FAULTS, "melted"]) {
    const lines = faultLines(word)
    for (const line of [lines.what, lines.fix, lines.noKey]) {
      const text = english(line.key)
      assert.equal(typeof text, "string", `${word}: ${line.key}`)
      // The file holds every key, so the one word of a delete is "Do not delete the file".
      const told = String(text).replace("Do not delete the file", "")
      assert.ok(!/(remove|delete) (the|its) (key )?file/i.test(told), line.key)
    }
  }
})

test("each algorithm has its plain words", () => {
  for (const name of TSIG_ALGORITHMS) assert.equal(typeof english(`sharedKeys.algorithms.${name}`), "string", name)
})

test("the keys of the column Secret and of the uses have a text", () => {
  for (const made of [true, false]) {
    const { key } = secretLine({ made, secret_octets: 32 })
    assert.equal(typeof english(key), "string", key)
    assert.equal(typeof english(`${key}_one`), "string", key)
  }
  for (const line of useLines([{ zone: "home-arpa", setting: "a" }, { setting: "b" }])) {
    assert.equal(typeof english(line.key), "string", line.key)
  }
})

// The status icon of the overview repeats the words of the box of a fault, because a feature does
// not import the words of another. Its help is the fix of the group with the line of no key after it.
test("the words of the status icon are the words of the box of a fault", () => {
  const all = Object.fromEntries(SHARED_KEYS_WORDS)
  const faults = Object.keys(all).filter((key) => key.startsWith("sharedKeys.fault."))
  for (const key of faults) {
    const word = key.slice("sharedKeys.fault.".length)
    assert.equal(english(`overview.health.tsigKeys.${word}`), all[key], word)
  }
  const fixes = Object.keys(all).filter((key) => key.startsWith("sharedKeys.faultFix."))
  assert.equal(fixes.length, 6)
  for (const key of fixes) {
    const group = key.slice("sharedKeys.faultFix.".length)
    assert.equal(
      english(`overview.health.help.tsigKeys.${group}`),
      `${all[key]} ${all["sharedKeys.faultNoKey"]}`,
      group,
    )
  }
})
