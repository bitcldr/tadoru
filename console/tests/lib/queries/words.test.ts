// Holds the words of the query log to the table "Words on the screen" of
// docs/02-monitor/03-query-log.md. The parts of the page that are built have
// their keys in common.json, with the text of the table.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

// The parts of the page that are built: the filters, the columns, the result
// words, the lines above the table, and the line of new rows.
const BUILT = [
  "queries.range.",
  "queries.device",
  "queries.name",
  "queries.type",
  "queries.resultLabel",
  "queries.result.",
  "queries.time",
  "queries.elapsed",
  "queries.waiting",
  "queries.hidden",
  "queries.dropped",
  "queries.empty",
  "queries.newRows",
  "queries.older",
]

function tableRows(): [string, string][] {
  const text = readFileSync(new URL("../../../docs/02-monitor/03-query-log.md", import.meta.url), "utf8")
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

// The text of a key such as "queries.result.failed".
function english(key: string): unknown {
  const messages: unknown = JSON.parse(
    readFileSync(new URL("../../../i18n/locales/en/common.json", import.meta.url), "utf8"),
  )
  return key.split(".").reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], messages)
}

test("each key of the built parts has the text of the table", () => {
  const rows = tableRows().filter(([key]) => BUILT.some((prefix) => key.startsWith(prefix)))
  assert.ok(rows.length >= 25, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

// i18next cannot give a key both a text and keys below it. So the label of
// the result filter has a key of its own, apart from the result words.
test("no key of the table is both a text and the parent of other keys", () => {
  const keys = tableRows().map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})
