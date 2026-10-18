// Holds the words of the blocking switch to the table "Words on the screen"
// of docs/03-filter/01-blocking-switch.md.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { CHOICES, changedPhrase, endPhrase } from "../../../lib/blocking/switch.ts"

function tableRows(): [string, string][] {
  const text = readFileSync(new URL("../../../docs/03-filter/01-blocking-switch.md", import.meta.url), "utf8")
  const section = text.split("### Words on the screen")[1]?.split("\n## ")[0] ?? ""
  return section
    .split("\n")
    .filter((line) => line.startsWith("|"))
    .slice(2)
    .map((line) => {
      const [key = "", english = ""] = line
        .split("|")
        .slice(1, 3)
        .map((cell) => cell.trim().replaceAll("`", ""))
      return [key, english]
    })
}

// The text of a key such as "blocking.choice.oneHour".
function english(key: string): unknown {
  const messages: unknown = JSON.parse(
    readFileSync(new URL("../../../i18n/locales/en/common.json", import.meta.url), "utf8"),
  )
  return key.split(".").reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], messages)
}

test("each key of the table has the text of the table", () => {
  const rows = tableRows()
  assert.ok(rows.length >= 16, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key that the rules give is in the table", () => {
  const keys = new Set(tableRows().map(([key]) => key))
  const given = [
    ...CHOICES.map((choice) => choice.label.key),
    endPhrase(0).key,
    changedPhrase({ kind: "off", seconds: 300 }).key,
    changedPhrase({ kind: "off", seconds: 3600 }).key,
    changedPhrase({ kind: "off-until-on" }).key,
    changedPhrase({ kind: "on" }).key,
  ]
  for (const key of given) assert.ok(keys.has(key), key)
})

test("the texts of one hour and one minute have a form for one", () => {
  assert.equal(english("blocking.changed.offHours_one"), "Blocking is off for {{count, number}} hour")
  assert.equal(english("blocking.changed.offMinutes_one"), "Blocking is off for {{count, number}} minute")
})
