// Holds common.json to the tables "Words on the screen" of
// docs/07-parity/03-blocklists.md. Each row names the task that adds or
// changes its key, and only the rows of a task that landed count. A task
// that lands adds its number to LANDED.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { english, ROOT, taskWordsTable } from "../../helpers.ts"

const FEATURE = "docs/07-parity/03-blocklists.md"

const LANDED = new Set(["1", "3", "4a", "5b", "5c", "6", "7a", "7b", "8", "9", "10a"])

function landedRows(): [string, string][] {
  return taskWordsTable(FEATURE)
    .filter(([, , task]) => LANDED.has(task))
    .map(([key, text]): [string, string] => [key, text])
}

test("each row names a task", () => {
  const rows = taskWordsTable(FEATURE)
  assert.ok(rows.length >= 100, `the tables gave only ${rows.length} rows`)
  for (const [key, , task] of rows) assert.match(task, /^\d+[a-z]?$/, key)
})

test("each key of a landed task has the text of the table", () => {
  const rows = landedRows()
  assert.ok(rows.length >= 15, `the landed tasks gave only ${rows.length} rows`)
  for (const [key, text] of rows) assert.equal(english(key), text, key)
})

test("no key of a landed task is both a text and the parent of other keys", () => {
  const keys = taskWordsTable(FEATURE).map(([key]) => key)
  for (const [key] of landedRows()) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

// A text with a count has a form for one, such as "1 block rule", in the key
// that ends in "_one".
test("each text with a count of a landed task has a form for one", () => {
  for (const [key, text] of landedRows()) {
    if (!text.includes("{{count")) continue
    const one = english(`${key}_one`)
    assert.equal(typeof one, "string", `${key}_one`)
    assert.notEqual(one, text, `${key}_one`)
  }
})

// The line of the setting off of task 9. The tests run no browser, so they
// read the source of the page: it reads the setting with settingOffShown from
// the read of blocking.toml, it uses both keys of the line, in ochre with the
// icon of the off switch, and its link opens the setting.
test("the line of the setting off uses its keys and links to the setting", () => {
  const page = readFileSync(`${ROOT}/features/blocklists/page.tsx`, "utf8")
  const line = page.slice(page.indexOf("function SettingOff()"), page.indexOf("function StateProblem("))
  for (const key of ["blocklists.settingOff", "blocklists.openSetting"]) {
    assert.ok(line.includes(`t("${key}")`), key)
  }
  assert.match(line, /className="text-ochre /)
  assert.match(line, /<RiShieldCrossLine aria-hidden="true"/)
  assert.match(line, /to="\/settings\/blocking\/"\s+search=\{\{ setting: "enabled" \}\}/)
  assert.match(page, /\{off && state\.loaded \? <SettingOff \/> : null\}/)
  // The page reads the setting from the query of the draft of the sources.
  assert.ok(page.includes('useQuery({ ...settingsQuery("blocking"), select: settingOff })'), "the query")
  assert.ok(page.includes("settingOffShown(read.settings)"), "settingOffShown")
})
