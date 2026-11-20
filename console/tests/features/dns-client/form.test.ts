// The form of the DNS client (docs/07-parity/04-tools.md, "The layout of the DNS client" and "The
// form of the DNS client"). The tests run no browser, so they read the source of form.tsx: every
// field has its info button and its short help, the rows keep their order, and the button
// "Options" gives the count of the changed options.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { FORM_ORDER, NEW_FIELDS } from "../../../features/dns-client/ask.ts"
import { ROOT } from "../../helpers.ts"

const SOURCE = readFileSync(join(ROOT, "features", "dns-client", "form.tsx"), "utf8")

// The fields of the form, as the source names them in fieldId(id, "<field>").
const FIELDS = Object.keys(NEW_FIELDS)

// The part of the source that builds one field: from the tag that first names its id to the first
// place after it that names the id of another field.
function partOf(field: string): string {
  const places = [...SOURCE.matchAll(/fieldId\(id, "(\w+)"\)/g)]
  const first = places.findIndex((place) => place[1] === field)
  assert.ok(first >= 0, `form.tsx has no field ${field}`)
  const next = places.slice(first).find((place) => place[1] !== field)
  return SOURCE.slice(SOURCE.lastIndexOf("<", places[first]?.index), next?.index)
}

test("each field of the form and of Options has its short help and its whole help in the info button", () => {
  for (const field of FIELDS) {
    const part = partOf(field)
    assert.match(part, new RegExp(`help=\\{t\\("dnsClient\\.${field}Help"\\)\\}`), `${field} has no whole help`)
    assert.match(
      part,
      new RegExp(
        `(short=\\{t\\("dnsClient\\.${field}Short"\\)\\}|>\\{t\\("dnsClient\\.${field}Short"\\)\\}</FieldDescription>)`,
      ),
      `${field} has no short help`,
    )
    // The head of a field is the label and its info button.
    assert.match(part, /^<(FieldHead|Toggle|NumberField)\s/, `${field} has no head`)
  }
})

test("the whole help never shows under a field, only in the popup of the info button", () => {
  assert.doesNotMatch(SOURCE, /<FieldDescription[^>]*>\{t\("dnsClient\.\w+Help"\)\}/)
  assert.doesNotMatch(SOURCE, /<FieldDescription[^>]*>\{help\}/)
  assert.match(SOURCE, /<HelpTip label=\{label\} help=\{help\} about=\{t\("dnsClient\.about", \{ label \}\)\} \/>/)
  // The short help takes the whole width of its field, with no cut.
  assert.doesNotMatch(SOURCE, /max-w-prose/)
})

test("the source keeps the order Name, Server, Transport, Type, Ask, Options", () => {
  const at = (text: string) => {
    const place = SOURCE.indexOf(text)
    assert.ok(place >= 0, `form.tsx has no ${text}`)
    return place
  }
  const order = [
    at('id={fieldId(id, "name")}'),
    at('id={fieldId(id, "server")}'),
    at('id={fieldId(id, "transport")}'),
    at('id={fieldId(id, "type")}'),
    at('type="submit"'),
    at("aria-expanded={opened}"),
  ]
  assert.deepEqual(
    order,
    [...order].sort((a, b) => a - b),
  )
})

// From 56rem of the form, the groups of Options fill two columns row by row, across the full width
// of the form, and narrower they stand in one column at most 42rem wide (ADR-085, ADR-086). The grid
// places them in the order of the source, so the eye, the Tab key and a screen reader meet them in
// one order: no class of the panel, or of the parts that draw its fields, moves a field out of it.
const MOVES_A_FIELD = /grid-flow-(col|dense|row-dense)|columns-\d|["\s:]order-|(col|row)-(start|end|span)-|-reverse\b/

// The body of a function of form.tsx, from its name to the brace that closes it.
function bodyOf(name: string): string {
  const start = SOURCE.indexOf(`function ${name}(`)
  assert.ok(start >= 0, `form.tsx has no function ${name}`)
  const end = SOURCE.indexOf("\n}\n", start)
  assert.ok(end > start, `form.tsx does not close ${name}`)
  return SOURCE.slice(start, end)
}

// The panel of Options in form.tsx, from its layout to the end of the form.
function panelOf(): string {
  const start = SOURCE.indexOf("<ColumnLayout columns={2} id={optionsId}")
  const end = SOURCE.indexOf("\n        </ColumnLayout>\n      </div>\n    </form>")
  assert.ok(start >= 0 && end > start, "form.tsx has no panel of Options")
  return SOURCE.slice(start, end)
}

// The fields of a part of the source, each once, in the order of the source.
const fieldsIn = (text: string) =>
  [...text.matchAll(/fieldId\(id, "(\w+)"\)/g)].map((place) => place[1]).filter((f, i, all) => all.indexOf(f) === i)

test("from 56rem of the form, the groups of Options fill two columns, row by row, in the order of the source", () => {
  const panel = panelOf()
  assert.match(SOURCE, /<form onSubmit=\{onSubmit\} noValidate className="@container flex flex-col gap-5">/)
  assert.match(SOURCE, /<div className="flex flex-col gap-4">/)
  assert.match(panel, /className="max-w-2xl gap-y-8 @4xl:gap-x-12"/)
  for (const [part, text] of [
    ["the panel of Options", panel],
    ["OptionGroup", bodyOf("OptionGroup")],
    ["Toggle", bodyOf("Toggle")],
    ["NumberField", bodyOf("NumberField")],
    ["FieldHead", bodyOf("FieldHead")],
  ] as const) {
    assert.doesNotMatch(text, MOVES_A_FIELD, `${part} moves a field out of the order of the source`)
  }
})

// Task 8h: Options stands in three groups, each a fieldset with its heading, in a fixed order, and
// each cell of the grid is one whole group (ADR-086). In each group the switches come first, and the
// field with an input last.
test("Options stands in three groups: the question, EDNS and the attempts", () => {
  const panel = panelOf()
  const groups = panel.split("<OptionGroup ").slice(1)
  assert.deepEqual(
    groups.map((group) => /^legend=\{t\("dnsClient\.options\.groups\.(\w+)"\)\}>/.exec(group)?.[1]),
    ["question", "edns", "attempts"],
  )
  assert.deepEqual(groups.map(fieldsIn), [
    ["recursion", "checkingDisabled", "class"],
    ["edns", "dnssec", "payloadSize"],
    ["tcpAfterTruncation", "timeout"],
  ])
  // Each group is a direct cell of the grid: the panel holds the three groups and nothing else.
  assert.equal(
    [...panel.matchAll(/^ {10}<(\w+)/gm)].map((place) => place[1]).join(" "),
    "OptionGroup OptionGroup OptionGroup",
  )
  // The group is a fieldset with the legend of shadcn, so a screen reader names it.
  const group = bodyOf("OptionGroup")
  assert.match(group, /<FieldSet className="min-w-0 gap-5">\s*<FieldLegend className="mb-3">\{legend\}<\/FieldLegend>/)
  // Options has no border and no indent of its own.
  assert.doesNotMatch(panel.slice(0, panel.indexOf(">")), /\bborder|\bp[lx]-/)
})

// Task 8h: the DO bit and the payload size stand under "Send EDNS", and
// they are disabled while EDNS is off, in place of a hide, so no field moves (ADR-086).
test("the DO bit and the payload size stand under Send EDNS and are disabled without it", () => {
  const panel = panelOf()
  assert.doesNotMatch(SOURCE, /fields\.edns \?/, "a part of the form hides without EDNS")
  assert.match(SOURCE, /const locked = lockedFields\(fields\)/)
  assert.match(partOf("dnssec"), /disabled=\{locked\.has\("dnssec"\)\}/)
  assert.match(partOf("payloadSize"), /disabled=\{locked\.has\("payloadSize"\)\}/)
  // The two sit in one block after the switch of EDNS, on its edge with no indent, so the switch of
  // DO and the input of the payload size line up with the switch of EDNS (task 8j, ADR-087).
  const blockAt = panel.indexOf('<div className="flex flex-col gap-5">')
  const ednsAt = panel.indexOf('fieldId(id, "edns")')
  assert.ok(blockAt >= 0, "no block under Send EDNS")
  assert.ok(ednsAt >= 0, "no switch of EDNS in the panel")
  const block = panel.slice(blockAt)
  assert.deepEqual(fieldsIn(block.slice(0, block.indexOf("</div>"))), ["dnssec", "payloadSize"])
  assert.ok(ednsAt < blockAt, "the block comes after the switch of EDNS")
  assert.doesNotMatch(block.slice(0, block.indexOf(">")), /\b(pl|ml|ps|ms)-/, "the block under EDNS has an indent")
  // While locked, the two name the short help of EDNS too, so a screen reader says why
  // (C88-A-005). describedIds adds it only while the control is disabled.
  for (const field of ["dnssec", "payloadSize"]) {
    assert.match(partOf(field), /lockedBy=\{helpId\("edns"\)\}/, field)
  }
  assert.match(SOURCE, /const helpId = \(field: AskField\) => `\$\{fieldId\(id, field\)\}-help`/)
  for (const name of ["Toggle", "NumberField"]) {
    assert.match(
      bodyOf(name),
      /aria-describedby=\{describedIds\(id, disabled \? lockedBy : undefined, error !== null\)\}/,
      name,
    )
  }
  assert.match(
    bodyOf("describedIds"),
    /\[`\$\{id\}-help`, lockedBy, error \? `\$\{id\}-error` : undefined\]\.filter\(\(part\) => part !== undefined\)\.join\(" "\)/,
  )
  // A disabled field passes the lock to its control and dims its label (data-disabled of shadcn).
  for (const name of ["Toggle", "NumberField"]) {
    const body = bodyOf(name)
    assert.match(body, /data-disabled=\{disabled \|\| undefined\}/, name)
    assert.match(body, /\n\s+disabled=\{disabled\}\n/, name)
  }
})

// Task 8h: the switch sits in the middle of a box as high as the line of the label, so the switch,
// the label and its info button share one line, and the short help starts under the label.
test("the switch shares the line of its label", () => {
  const toggle = bodyOf("Toggle")
  assert.match(toggle, /<Field\s+orientation="horizontal"/)
  assert.match(toggle, /<span className="flex h-6 shrink-0 items-center">\s*<Switch\n/)
  assert.match(
    toggle,
    /<\/span>\s*<FieldContent>\s*<FieldHead id=\{id\} label=\{label\} help=\{help\} \/>\s*<FieldDescription/,
  )
  // The box is as high as the line of FieldHead.
  assert.match(bodyOf("FieldHead"), /<div className="min-h-6 leading-6">/)
})

// From 56rem of the form, the main fields fill two columns row by row, as Options does: Name and
// Server, then Transport and Type, with Ask at the end of the second row (ADR-083). Both are a
// ColumnLayout of two columns across the full width of the form, with no cap from 56rem (ADR-085).
// The gap of the main fields is the gap of Options, which has no indent, so their columns are the
// columns of Options (ADR-086). No class moves a field out of the order of the source, and Options
// opens under the grid, so its opening never moves Ask.
test("from 56rem of the form, the main fields fill two rows of two columns, with Ask at the end", () => {
  const grid = SOURCE.indexOf('<ColumnLayout columns={2} className="max-w-2xl @4xl:gap-x-12">')
  const options = SOURCE.indexOf("aria-expanded={opened}")
  const gridEnd = SOURCE.lastIndexOf(
    "</div>\n      </ColumnLayout>\n      {/* The options stand in three groups",
    options,
  )
  assert.ok(grid >= 0 && gridEnd > grid && gridEnd < options, "Options is inside the grid of the main fields")
  const part = SOURCE.slice(grid, gridEnd)
  assert.doesNotMatch(part, MOVES_A_FIELD, "the grid of the main fields moves a field out of the order of the source")
  // The grid holds four fields, so they fill two rows. Type and Ask share the last cell.
  assert.deepEqual(
    [...part.matchAll(/fieldId\(id, "(\w+)"\)/g)].map((place) => place[1]).filter((f, i, all) => all.indexOf(f) === i),
    ["name", "server", "transport", "type"],
  )
  const cell = part.slice(part.indexOf('<div className="flex flex-col gap-5 @4xl:flex-row'))
  assert.ok(
    cell.indexOf('fieldId(id, "type")') >= 0 && cell.indexOf('type="submit"') > cell.indexOf('fieldId(id, "type")'),
  )
  assert.match(cell, /<Field data-invalid=\{invalid\("type"\)\} className="min-w-0 @4xl:flex-1">/)
  // Ask sits on the line of the input of Type, under an empty line as high as a label.
  assert.match(cell, /<span aria-hidden="true" className="hidden min-h-6 @4xl:block" \/>/)
  // The columns are the columns of Options: one layout of two columns, one cap of the one column
  // that stops at 56rem, and one gap.
  const classes = (text: string) => {
    const start = text.indexOf('className="') + 'className="'.length
    return text.slice(start, text.indexOf('"', start))
  }
  const mainClasses = classes(part)
  const panelClasses = classes(SOURCE.slice(SOURCE.indexOf("<ColumnLayout columns={2} id={optionsId}")))
  const number = (text: string, pattern: RegExp) => Number(pattern.exec(text)?.[1] ?? Number.NaN)
  for (const text of [mainClasses, panelClasses]) {
    assert.match(text, /\bmax-w-2xl\b/)
    assert.doesNotMatch(text, /@4xl:max-w-(?!none)/, "a cap from 56rem")
  }
  assert.equal([...SOURCE.matchAll(/<ColumnLayout columns=\{2\}/g)].length, 2)
  assert.equal(number(mainClasses, /@4xl:gap-x-(\d+)/), 12)
  assert.equal(number(panelClasses, /@4xl:gap-x-(\d+)/), number(mainClasses, /@4xl:gap-x-(\d+)/))
  assert.doesNotMatch(panelClasses, /\bborder|\bp[lx]-/)
})

// From 56rem of the form, each field fills its column (ADR-085): the inputs of the main fields at
// every width, and the class and the two numbers of Options, which stay short in the one column.
test("from 56rem of the form, each field fills its column", () => {
  assert.match(partOf("class"), /className="w-full sm:w-80 @4xl:w-full"/)
  assert.match(bodyOf("NumberField"), /className="w-full tabular-nums sm:w-40 @4xl:w-full"/)
  // The Input of components/ui is w-full, and the main fields add no width of their own.
  for (const field of ["name", "type"]) {
    assert.match(partOf(field), /<Input\n(?:(?!\/>)[\s\S])*\n\s+className="font-mono"\n/)
  }
  assert.match(partOf("transport"), /<ChoiceBox\n(?:(?!\/>)[\s\S])*\n\s+className="w-full"\n/)
})

// The head of a field is as high as the empty line above Ask, so Ask starts on the line of the input
// of Type. Its line is 1.5rem, and the info button sits at the top of it: in the middle, the button
// makes the line a pixel higher than the empty line.
test("the head of a field is as high as the empty line above Ask", () => {
  const head = bodyOf("FieldHead")
  assert.match(head, /<div className="min-h-6 leading-6">/)
  assert.match(head, /<FieldLabel htmlFor=\{id\} className="inline align-middle">/)
  assert.match(head, /<span className="inline-flex align-top">\s*<HelpTip /)
  assert.doesNotMatch(head, /<span className="[^"]*align-(middle|baseline|bottom)/)
  assert.match(SOURCE, /<span aria-hidden="true" className="hidden min-h-6 @4xl:block" \/>/)
})

test("the button Options gives the count of the changed options", () => {
  assert.match(SOURCE, /const changed = changedOptions\(fields\)/)
  assert.match(
    SOURCE,
    /\{changed === 0 \? t\("dnsClient\.options\.title"\) : t\("dnsClient\.options\.changed", \{ count: changed \}\)\}/,
  )
})

// The focus of a refusal of the form follows FORM_ORDER, so the order of FORM_ORDER is the order of
// the fields in form.tsx (C77-A-102).
test("the fields of form.tsx come in the order of FORM_ORDER, and a refusal focuses firstError", () => {
  const firsts: string[] = []
  for (const place of SOURCE.matchAll(/fieldId\(id, "(\w+)"\)/g)) {
    const field = place[1] ?? ""
    if (!firsts.includes(field)) firsts.push(field)
  }
  assert.deepEqual(firsts, [...FORM_ORDER])
  const submit = SOURCE.slice(SOURCE.indexOf("function onSubmit"), SOURCE.indexOf("onAsk(check.query)"))
  assert.match(submit, /const first = firstError\(check\.errors\)/)
  assert.match(submit, /document\.getElementById\(fieldId\(id, first\)\)\?\.focus\(\)/)
})

test("the placeholders of Payload size and Time of one attempt show the defaults that the count reads", () => {
  assert.match(SOURCE, /placeholder=\{String\(PAYLOAD_SIZE_DEFAULT\)\}/)
  assert.match(SOURCE, /placeholder=\{String\(TIMEOUT_DEFAULT_MS\)\}/)
  assert.doesNotMatch(SOURCE, /placeholder="(1232|3000)"/)
})

// Task 8f: while Server starts with a scheme that the server reads, Transport shows its transport
// and cannot change, and its line says that the scheme sets it and names the transport (ADR-084).
// The choice of the user stays in the fields, so it shows again when the scheme goes. The test of
// ask.ts holds the body, shownTransport and transportAfterPick.
test("Transport shows the transport of the scheme of Server, disabled, with its own line", () => {
  assert.match(SOURCE, /const scheme = schemeTransport\(fields\.server\)/)
  const part = partOf("transport")
  assert.match(part, /value=\{shownTransport\(fields\)\}/)
  assert.match(part, /disabled=\{locked\.has\("transport"\)\}/)
  assert.match(
    part,
    /\{scheme === null \? \(\s*<FieldDescription[^>]*>\{t\("dnsClient\.transportShort"\)\}<\/FieldDescription>/,
  )
  assert.match(
    part,
    /t\("dnsClient\.transportSet", \{ scheme: `\$\{scheme\}:\/\/`, transport: textOf\(transportWord\(scheme\), t\) \}\)/,
  )
  // Both lines are the help of the box, for a screen reader.
  assert.equal([...part.matchAll(/<FieldDescription id=\{`\$\{fieldId\(id, "transport"\)\}-help`\}>/g)].length, 2)
})

test("the form sets the transport in two places alone: a choice in the box, and a pick", () => {
  // The fields keep the choice of the user under a scheme, so nothing else writes the transport:
  // not the input of Server, and no call of setFields.
  assert.deepEqual(
    [...SOURCE.matchAll(/set\("transport", ([^\n]*)\)\}$/gm)].map((place) => place[1]),
    // In the order of the source: the pick of Server comes before the box of Transport.
    ["transportAfterPick(fields.transport, text)", "value as TransportChoice"],
  )
  assert.equal([...SOURCE.matchAll(/set\("transport"/g)].length, 2)
  assert.match(partOf("transport"), /onValueChange=\{\(value\) => set\("transport", value as TransportChoice\)\}/)
  assert.match(
    partOf("server"),
    /onPick=\{\(text\) => set\("transport", transportAfterPick\(fields\.transport, text\)\)\}/,
  )
  for (const place of SOURCE.matchAll(/setFields\(/g)) {
    const call = SOURCE.slice(place.index, SOURCE.indexOf("\n", place.index))
    assert.doesNotMatch(call, /transport/, call)
  }
  assert.match(partOf("server"), /onChange=\{\(text\) => set\("server", text\)\}/)
})

// The test of ask.ts holds shownErrors: the error of a locked field, such as Transport under a
// scheme, does not show.
test("a refusal of a locked field from an ask before the lock does not show under it", () => {
  assert.match(SOURCE, /const errors = shownErrors\(checked \?\? refusal, fields\)/)
})

// C88-A-006: the form tells the page each change of its locked fields, and the page keeps the lock
// that held as the last problem landed. A refusal of a field that was locked then shows under the
// form (placeOf of states.ts, whose test holds the places), and a later change of the lock does
// not move it.
test("the page places a refusal by the lock that held as it landed", () => {
  assert.match(SOURCE, /useEffect\(\(\) => onLockChange\(locked\), \[locked, onLockChange\]\)/)
  const page = readFileSync(join(ROOT, "features", "dns-client", "page.tsx"), "utf8")
  assert.match(page, /onLockChange=\{setLocked\}/)
  assert.match(page, /const \[landed, setLanded\] = useState\(\{ problem, locked \}\)/)
  assert.match(page, /if \(landed\.problem !== problem\) setLanded\(\{ problem, locked \}\)/)
  assert.match(page, /const place = placeOf\(problem, landed\.locked\)/)
  assert.match(page, /refusalOf\(problem, landed\.locked\)/)
  assert.doesNotMatch(page, /placeOf\(problem\)|refusalOf\(problem\)/)
})
