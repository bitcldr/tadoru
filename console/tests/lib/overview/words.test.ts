// Holds the words of the overview to the table "Words on the screen" of
// docs/02-monitor/02-overview.md. The parts of the page that are built have
// their keys in common.json, with the text of the table.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

// The parts of the page that are built: the range control, the health line,
// the cards, the chart, the top lists, the donuts and the waiting panels.
const BUILT = [
  "overview.range.",
  "overview.health.",
  "overview.cards.",
  "overview.chart.",
  "overview.series.",
  "overview.top.",
  "overview.donut.",
  "overview.devices",
  "overview.qtypes",
  "overview.transports",
  "overview.waiting",
]

function tableRows(): [string, string][] {
  const text = readFileSync(new URL("../../../docs/02-monitor/02-overview.md", import.meta.url), "utf8")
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

// The text of a key such as "overview.health.certificate.expired".
function english(key: string): unknown {
  const messages: unknown = JSON.parse(
    readFileSync(new URL("../../../i18n/locales/en/common.json", import.meta.url), "utf8"),
  )
  return key.split(".").reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], messages)
}

test("each key of the built parts has the text of the table", () => {
  const rows = tableRows().filter(([key]) => BUILT.some((prefix) => key.startsWith(prefix)))
  assert.ok(rows.length >= 40, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})
