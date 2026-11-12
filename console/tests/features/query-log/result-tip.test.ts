// Decision 241: the name of the column Result opens what each result word means, and the path
// panel says beside the result of a row what it means, which a phone needs, because it has no
// column names. The tests run no browser, so they read the source.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { ROOT } from "../../helpers.ts"

const source = (path: string) => readFileSync(`${ROOT}/${path}`, "utf8")

test("the name of the column Result opens a tip with every result word and its meaning", () => {
  const table = source("features/query-log/table.tsx")
  assert.match(table, /header: \(\) => <ResultTip \/>,\s*cell: \(\{ row \}\) => <ResultCell/)
  const tip = source("features/query-log/result-tip.tsx")
  // Decision 536: a popup of help opens on a tap, a click or a key, never on a resting pointer.
  assert.match(tip, /<PopoverTrigger\s+render=/)
  assert.doesNotMatch(tip, /openOnHover|delay=/)
  assert.match(tip, /render=\{\s*<button\s+type="button"/)
  assert.match(tip, /\{RESULT_WORDS\.map\(\(word\) =>/)
  assert.match(tip, /t\(`queries\.resultInfo\.\$\{word\}`\)/)
  assert.match(tip, /max-h-\(--available-height\)[^"]*overflow-y-auto/)
})

test("the path panel says what the result of its row means, beside the result", () => {
  const panel = source("features/query-log/path-panel.tsx")
  const result = panel.indexOf('{t("queries.resultLabel")}</dt>')
  const info = panel.indexOf("{t(resultInfoKey(result))}")
  assert.ok(result > 0 && info > result)
})
