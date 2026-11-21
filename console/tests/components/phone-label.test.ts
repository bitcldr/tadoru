// On a phone, a table that hides its header row loses the label of each
// cell. The rule of labels (03-design-system.md, "Words") then needs a label
// in the cell. Each such table uses the one PhoneLabel of the core, with the
// keys of the table below, and each key is a header of its table. No file
// keeps a label of its own.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

// The header row goes on a phone, or stays for a screen reader alone. A table
// that draws its own phone rows (useIsMobile) leaves the header out instead.
// A table of DataTable says so through its props (dataTables below).
const HIDDEN_HEADER =
  /<thead[^>]*max-md:(hidden|sr-only)|\{phone \? null : \(\s*(<>\s*)?(<colgroup>[\s\S]*?<\/colgroup>\s*)?<thead/
// The shared table draws the header row of each table of DataTable, and holds no cell of its own.
const SHARED_TABLE = "components/tables/data-table.tsx"

// The props of each <DataTable of a source, by name, each with its raw value: a string in quotes,
// or an expression in braces. A value in braces can hold quotes, template strings, braces and
// JSX, so the scan follows them to the brace that closes the value.
function dataTables(source: string): Map<string, string>[] {
  const tables: Map<string, string>[] = []
  for (const start of source.matchAll(/<DataTable\b/g)) {
    const props = new Map<string, string>()
    let at = (start.index ?? 0) + start[0].length
    while (at < source.length) {
      const rest = source.slice(at)
      const space = /^\s+|^\/\/[^\n]*/.exec(rest)
      if (space) {
        at += space[0].length
        continue
      }
      if (rest.startsWith("/>") || rest.startsWith(">")) break
      const prop = /^([\w-]+)(=?)/.exec(rest)
      if (prop === null) break
      at += prop[0].length
      if (prop[2] === "") {
        props.set(prop[1] ?? "", "{true}")
        continue
      }
      const end = source[at] === '"' ? source.indexOf('"', at + 1) + 1 : braceEnd(source, at)
      props.set(prop[1] ?? "", source.slice(at, end))
      at = end
    }
    tables.push(props)
  }
  return tables
}

// The place after the brace that closes the brace at `open`.
function braceEnd(source: string, open: number): number {
  let depth = 0
  for (let at = open; at < source.length; at++) {
    const char = source[at]
    if (char === '"' || char === "'") at = source.indexOf(char, at + 1)
    else if (char === "`") {
      // A template string, whose ${ opens a brace of its own.
      for (at += 1; at < source.length && source[at] !== "`"; at++) {
        if (source[at] === "$" && source[at + 1] === "{") at = braceEnd(source, at + 1) - 1
      }
    } else if (char === "{") depth += 1
    else if (char === "}") {
      depth -= 1
      if (depth === 0) return at + 1
    }
  }
  return source.length
}

// A table of DataTable hides its header on a phone with phone="stack", or leaves it out with a
// withHead that is not always true.
function hidesHeader(props: Map<string, string>): boolean {
  const withHead = props.get("withHead")
  return props.get("phone") === '"stack"' || (withHead !== undefined && withHead !== "{true}")
}

// Whether the source holds a table that hides its header row on a phone.
function hidden(source: string): boolean {
  return HIDDEN_HEADER.test(source) || dataTables(source).some(hidesHeader)
}

const IMPORT = 'import { PhoneLabel } from "@/components/tables/phone-label"'

// The labels of each table, by its file. A value that names itself, or that
// leads the row, has none.
const LABELS: Readonly<Record<string, readonly string[]>> = {
  "features/accounts/history.tsx": ["accounts.historyWhen", "accounts.historyWho"],
  "features/accounts/table.tsx": ["accounts.display", "accounts.role", "accounts.password", "accounts.changed"],
  "features/accounts/tokens.tsx": ["tokens.label", "tokens.account", "tokens.made"],
  "features/blocklists/table.tsx": ["blocklists.size", "blocklists.lastRead", "blocklists.nextRead"],
  "features/devices/tables.tsx": [
    "devices.groups.devices",
    "devices.groups.blocking",
    "devices.groups.lists",
    "devices.groups.rules",
    "devices.groups.answer",
  ],
  "features/history/table.tsx": ["revisions.revision", "revisions.when", "revisions.who"],
  "features/server-log/table.tsx": ["serverLog.column.time", "serverLog.column.level", "serverLog.column.line"],
  "features/zones/aname-table.tsx": ["zones.aname.checked", "zones.aname.succeeded"],
  "features/zones/records-table.tsx": ["zones.type", "zones.ttl", "zones.data"],
  "features/zones/table.tsx": ["zones.kind", "zones.records", "zones.serial"],
}

// A table that labels its phone cells another way. The query log draws its
// phone row as one cell with plain labels in small text, in a virtual row of
// fixed height, and keeps them until it moves to PhoneLabel.
const OWN_LABELS: readonly string[] = ["features/query-log/table.tsx"]

const files = sourceFiles().filter((path) => path.endsWith(".tsx"))
const sourceOf = (path: string) => readFileSync(path, "utf8")
const name = (path: string) => relative(ROOT, path)

// The keys of the headers of a file: `header: t("key")` of TanStack Table, and
// t("key") inside a <th>.
function headerKeys(source: string): Set<string> {
  const keys = [...source.matchAll(/header: (?:\(\) => [^\n]*)?t\("([^"]+)"\)/g)].map((match) => match[1] ?? "")
  for (const cell of source.matchAll(/<th[^>]*>([\s\S]*?)<\/th>/g)) {
    for (const match of (cell[1] ?? "").matchAll(/t\("([^"]+)"\)/g)) keys.push(match[1] ?? "")
  }
  return new Set(keys)
}

// The closed line of a card of Search lists has no header at any width. So each value of it that
// does not name itself has a label, with the words of the open card. "List hagezi-pro" and "Rule
// ads.example.com" name themselves. The action, the effect and the place of a rule take a label.
const CARD_FILE = "features/search-lists/matches.tsx"
const CARD_LABELS = ["search.matches.action", "search.matches.effect", "search.matches.where"]

test(`${CARD_FILE} labels each value of the closed line of a card`, () => {
  const source = sourceOf(`${ROOT}/${CARD_FILE}`)
  const line = source.slice(source.indexOf("<button"), source.indexOf("</button>"))
  assert.ok(line.length > 0, "the card has no button")
  const used = [...line.matchAll(/<ValueLabel text=\{t\("([^"]+)"\)/g)].map((match) => match[1] ?? "")
  const fact = [...line.matchAll(/<ValueLabel text=\{t\((\w+)\)/g)].map((match) => match[1] ?? "")
  assert.deepEqual([...new Set(used)].sort(), ["search.matches.action", "search.matches.effect"])
  // The place takes its label from cardLine, which the tests of the feature hold to "Where".
  assert.deepEqual(fact, ["factLabel"])
  for (const key of CARD_LABELS) {
    assert.ok(
      source.includes(`<dt className="text-muted-foreground">{t("${key}")}</dt>`),
      `${key} is no label of the open card`,
    )
  }
})

test("each table that hides its header on a phone is in the table of labels", () => {
  const tables = files
    .filter((path) => hidden(sourceOf(path)))
    .map(name)
    .filter((path) => path !== SHARED_TABLE && !OWN_LABELS.includes(path))
  assert.deepEqual(tables.sort(), Object.keys(LABELS).sort())
  // A table that labels its phone cells another way still hides its header.
  for (const path of OWN_LABELS) assert.ok(hidden(sourceOf(`${ROOT}/${path}`)), `${path} shows its header on a phone`)
})

test("each DataTable names its phone layout as a word", () => {
  const tables = files.flatMap((path) => dataTables(sourceOf(path)).map((props) => [name(path), props] as const))
  assert.ok(tables.length >= 11, `the scan found only ${tables.length} tables of DataTable`)
  for (const [path, props] of tables) {
    assert.ok(['"stack"', '"keep"'].includes(props.get("phone") ?? ""), `${path}: phone=${props.get("phone")}`)
  }
})

test("the scan of DataTable reads its props past functions, JSX and template strings", () => {
  const source = [
    "<DataTable",
    "  table={table}",
    '  group={(row) => ({ under: <p className="a">{`${row.id} }`}</p> })}',
    "  // A comment.",
    '  phone="keep"',
    '  tableClass={`table-fixed ${phone ? "" : "min-w-4xl"}`}',
    "  withHead={!phone}",
    "  stacked",
    "/>",
    "<DataTable phone={layout} withHead={true} />",
  ].join("\n")
  const [first, second] = dataTables(source)
  assert.equal(first?.get("phone"), '"keep"')
  assert.equal(first?.get("withHead"), "{!phone}")
  assert.equal(first?.get("stacked"), "{true}")
  assert.equal(first !== undefined && hidesHeader(first), true)
  assert.equal(second?.get("phone"), "{layout}")
  assert.equal(second !== undefined && hidesHeader(second), false)
})

for (const [file, wanted] of Object.entries(LABELS)) {
  test(`${file} labels its cells with PhoneLabel and the keys of its headers`, () => {
    const source = sourceOf(`${ROOT}/${file}`)
    assert.ok(source.includes(IMPORT), file)
    const used = [...source.matchAll(/<PhoneLabel text=\{t\("([^"]+)"\)/g)].map((match) => match[1] ?? "")
    assert.deepEqual([...new Set(used)].sort(), [...wanted].sort(), file)
    const headers = headerKeys(source)
    for (const key of wanted) assert.ok(headers.has(key), `${file}: ${key} is no header`)
  })
}

test("no file keeps its own label of a phone cell", () => {
  for (const path of files) {
    if (path.endsWith("components/tables/phone-label.tsx")) continue
    const source = sourceOf(path)
    assert.ok(!/function (PhoneLabel|Labeled)\b/.test(source), name(path))
    // A span shown only on a phone that holds a bare word of i18next is a
    // label outside PhoneLabel.
    assert.ok(!/className="[^"]*\bmd:hidden[^"]*">\s*\{t\("[^"]+"\)\}/.test(source), name(path))
    assert.ok(!/className="[^"]*\bmd:hidden[^"]*">\s*\{label\}/.test(source), name(path))
  }
})
