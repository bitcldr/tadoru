// The filters in the head of the table of the query log (decision 620), and decision 241: the
// list of the header Result says what each result word means, and the path panel says beside the
// result of a row what it means. The tests run no browser, so they read the source.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { ROOT } from "../../helpers.ts"

const source = (path: string) => readFileSync(`${ROOT}/${path}`, "utf8")
const table = source("features/query-log/table.tsx")
const heads = source("features/query-log/heads.tsx")

test("the head of each column that does not sort holds its filter", () => {
  assert.match(
    table,
    /\) : id === "time" \|\| id === "elapsed" \? null : \(\s*\/\/[^\n]*\n\s*<ColumnHead column=\{id\}/,
  )
  assert.doesNotMatch(table, /<table\.FlexRender header=/)
  // Response code sits in the head of Result, beside it.
  assert.match(heads, /<ResultHead \{\.\.\.props\} \/>\s*<CodeHead \{\.\.\.props\} \/>/)
  // A phone has no head, so the same five filters stand over the rows.
  assert.match(table, /\{phone \? <PhoneHeads filters=\{filters\} refusals=\{refusals\} focus=\{focus\} \/> : null\}/)
  for (const head of ["DeviceHead", "NameHead", "TypeHead", "ResultHead", "CodeHead"]) {
    assert.match(heads, new RegExp(`<${head} \\{\\.\\.\\.props\\} chip />`), head)
  }
})

test("a filtered header has a dot, and its name says filtered", () => {
  assert.match(
    heads,
    /\{filtered \? <span aria-hidden="true" className="bg-foreground size-1\.5 shrink-0 rounded-full" \/> : null\}/,
  )
  assert.match(heads, /filtered \? t\("queries\.head\.filtered", \{ name \}\) : name/)
  assert.equal(heads.match(/headFiltered\("(device|name)", filters\)/g)?.length, 2)
  assert.match(heads, /const filtered = value !== null/)
})

test("each header filter opens on a click, never on a resting pointer", () => {
  assert.doesNotMatch(heads, /openOnHover|delay=/)
  // The trigger of a choice is the button of the header, and its search box is in the list.
  assert.equal(heads.match(/<ComboboxTrigger\s+render=\{<button type="button"/g)?.length, 2)
  assert.match(heads, /<ComboboxContent align="start" className="w-72">\s*<ComboboxInput showTrigger=\{false\}/)
  assert.match(heads, /<PopoverTrigger\s+render=\{<button type="button"/)
  // The search of a head has the words of the choice box, and Enter picks its first match.
  assert.match(heads, /placeholder=\{t\("forms\.choice\.search"\)\}/)
  assert.match(heads, /<ComboboxEmpty>\{t\("forms\.choice\.none"\)\}<\/ComboboxEmpty>/)
  assert.match(heads, /filter=\{itemMatches\}\s*autoHighlight/)
})

test("the list of the header Result gives the meaning of each word", () => {
  assert.match(heads, /text: t\(RESULT_KEYS\[result\]\), info: t\(RESULT_INFO_KEYS\[result\]\)/)
  assert.match(
    heads,
    /\{item\.info === null \? null : <span className="text-muted-foreground text-xs">\{item\.info\}<\/span>\}/,
  )
})

test("the bar holds no filter of a column, and the filters no native select", () => {
  const bar = source("features/query-log/filters.tsx")
  for (const key of ["queries.type", "queries.resultLabel", "queries.code", "queries.device", "queries.name"]) {
    assert.doesNotMatch(bar, new RegExp(`t\\("${key.replace(".", "\\.")}"\\)`), key)
  }
  // Blocking and Group are the choice box of the console (ADR-076), with "Any" first.
  assert.equal(bar.match(/<ChoiceBox\b/g)?.length, 2)
  assert.match(bar, /\{ value: "", label: t\("queries\.policyAny"\) \}/)
  assert.match(bar, /\{ value: "", label: t\("queries\.groupAny"\) \}/)
  assert.match(bar, /label: group, mono: true/)
  for (const file of [bar, heads]) assert.doesNotMatch(file, /NativeSelect|<select/)
})

// HD-A-001: the keyed panel mounts again after a pick, so the head that the user used takes the
// focus once, as the box of the size does after "Rows per page".
test("the head of a move takes the focus once in the new panel", () => {
  const page = source("features/query-log/page.tsx")
  assert.match(page, /const \[focusHead, setFocusHead\] = useState<FilterHead \| null>\(null\)/)
  assert.match(page, /onFocused: \(\) => setFocusHead\(null\), onMove: setFocusHead/)
  assert.match(page, /<LogPanel[^>]*heads=\{heads\}/)
  assert.match(page, /focus=\{heads\}/)
  assert.match(heads, /autoFocus: focus\.head === head, onFocus: focus\.head === head \? focus\.onFocused : undefined/)
  assert.match(heads, /if \(!movesFilters\(filters, next\)\) return\s*focus\.onMove\(head\)/)
  assert.match(heads, /\{\.\.\.focusProps\(head, focus\)\}/)
  assert.match(heads, /\{\.\.\.focusProps\("device", focus\)\}/)
  assert.match(heads, /\{\.\.\.focusProps\("name", focus\)\}/)
})

// HD-A-002: the cell of Result holds two buttons, so it takes its own name.
test("the head of Result is named Result", () => {
  assert.match(table, /aria-label=\{id === "result" \? t\("queries\.resultLabel"\) : undefined\}/)
})

// HD-A-004: the state shows under the head, so a filter that leaves no row can change again.
test("the table draws the state in one row under its head", () => {
  assert.match(table, /<td colSpan=\{span\} className="p-3">\s*\{state\}\s*<\/td>/)
  assert.match(
    source("features/query-log/page.tsx"),
    /<QueryTable\s+rows=\{data\?\.rows \?\? NO_ROWS\}\s+state=\{state\}/,
  )
})

// HD-A-004: a refused text shows its error under the head, and a close of Device with no pick
// and no Apply drops the typed text, so the next open shows the applied device.
test("the refused table has the state, and a close of a head resets its text", () => {
  const page = source("features/query-log/page.tsx")
  assert.match(page, /<QueryTable\s+rows=\{NO_ROWS\}\s+state=\{errors\}/)
  assert.match(page, /<RefusedLog[^>]*heads=\{heads\}/)
  assert.match(heads, /onOpenChange=\{\(next\) => \{\s*setOpen\(next\)\s*if \(!next\) setText\(shown\)\s*\}\}/)
  // A close of Name drops the typed name and the box, as Device does.
  assert.match(
    heads,
    /setOpen\(next\)\s*if \(next\) return\s*setName\(filters\.name \?\? ""\)\s*setSubtree\(filters\.subtree\)/,
  )
})

test("the path panel says what the result of its row means, beside the result", () => {
  const panel = source("features/query-log/path-panel.tsx")
  const result = panel.indexOf('{t("queries.resultLabel")}</dt>')
  const info = panel.indexOf("{t(resultInfoKey(result))}")
  assert.ok(result > 0 && info > result)
})
