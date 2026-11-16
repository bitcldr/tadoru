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
  // Response code has its own column, so its filter is in its own head, not in the head of Result.
  assert.match(
    heads,
    /if \(column === "result"\) return <ResultHead \{\.\.\.props\} \/>\s*return <CodeHead \{\.\.\.props\} \/>/,
  )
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

// C63, the maintainer (2026-11-15): the head "Code" stood over no cell, so the column looked
// empty. Code is a column of its own now, and each row names its response code, as Type names
// the record type.
test("each row names its response code in the column Code", () => {
  assert.match(table, /type ColumnId = "time" \| "device" \| "name" \| "type" \| "result" \| "code" \| "elapsed"/)
  assert.match(
    table,
    /helper\.display\(\{\s*id: "code" satisfies ColumnId,\s*header: t\("queries\.code"\),\s*cell: \(\{ row \}\) => rcodeName\(row\.original\.rcode\),\s*\}\)/,
  )
  assert.match(table, /code: \{ head: "w-28", cell: "font-mono" \}/)
  // Code stands after Result and before Time taken, as the head of the page map shows.
  const columns = table.slice(table.indexOf("helper.columns(["))
  const at = (id: string) => columns.indexOf(`id: "${id}" satisfies ColumnId`)
  assert.ok(at("result") > 0 && at("result") < at("code") && at("code") < at("elapsed"))
  // Result holds one head now, so its head takes its name from its button, as the others do.
  assert.doesNotMatch(table, /aria-label=\{id === "result"/)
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
  // A close of Name drops the typed text, as Device does.
  assert.match(heads, /setOpen\(next\)\s*if \(!next\) setName\(filters\.name \?\? ""\)/)
})

// Decision 620: Name finds each name that holds the text, so the box of the names under a name
// went. The server builds its console (ADR-071), so the head always has its control.
test("the head Name has no box, and a line says what the text finds", () => {
  assert.doesNotMatch(heads, /Checkbox|subtree|probeView/)
  assert.match(heads, /<FieldDescription id=\{`\$\{id\}-help`\}>\{t\("queries\.nameHelp"\)\}<\/FieldDescription>/)
})

// CN-A-002: a 400 of a read with a part of a name shows the words of the server under the head,
// the field names them, and a read that got no place among the other searches gets the words of
// the page in the place of the rows and in the poll bar.
test("the panel shows a refusal of the part of the name under the head, and the busy words", () => {
  const page = source("features/query-log/page.tsx")
  assert.match(page, /const refused = data === undefined && nameRefused\(filters, page\?\.error \?\? null\)/)
  assert.match(
    page,
    /if \(refused && page\?\.error\) state = <FieldError id=\{nameError\}>\{problemText\(page\.error, t\)\}<\/FieldError>/,
  )
  assert.match(page, /refusals=\{refused \? \{ device: null, name: nameError \} : NO_REFUSALS\}/)
  assert.match(page, /<Failure problem=\{shownProblem\(page\.error, t\)\}/)
  assert.match(
    page,
    /pollFailure\(\[\{ data: top \?\? null, problem: polledProblem && shownProblem\(polledProblem, t\) \}\]\)/,
  )
})

test("the path panel says what the result of its row means, beside the result", () => {
  const panel = source("features/query-log/path-panel.tsx")
  const result = panel.indexOf('{t("queries.resultLabel")}</dt>')
  const info = panel.indexOf("{t(resultInfoKey(result))}")
  assert.ok(result > 0 && info > result)
})
