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

// From 56rem of the form, the options fill two columns row by row, across the full width of the
// form, and narrower they stand in one column at most 42rem wide (ADR-082, ADR-085). The grid places them in the order of the source, so
// the eye, the Tab key and a screen reader meet them in one order: no class of the panel, or of
// the parts that draw its fields, moves a field out of it.
const MOVES_A_FIELD = /grid-flow-(col|dense|row-dense)|columns-\d|["\s:]order-|(col|row)-(start|end|span)-|-reverse\b/

// The body of a function of form.tsx, from its name to the brace that closes it.
function bodyOf(name: string): string {
  const start = SOURCE.indexOf(`function ${name}(`)
  assert.ok(start >= 0, `form.tsx has no function ${name}`)
  const end = SOURCE.indexOf("\n}\n", start)
  assert.ok(end > start, `form.tsx does not close ${name}`)
  return SOURCE.slice(start, end)
}

test("from 56rem of the form, the options fill two columns, row by row, in the order of the source", () => {
  const start = SOURCE.indexOf("<ColumnLayout columns={2} id={optionsId}")
  const end = SOURCE.indexOf("\n        </ColumnLayout>\n      </div>\n    </form>")
  assert.ok(start >= 0 && end > start, "form.tsx has no panel of Options")
  const panel = SOURCE.slice(start, end)
  assert.match(SOURCE, /<form onSubmit=\{onSubmit\} noValidate className="@container flex flex-col gap-5">/)
  assert.match(SOURCE, /<div className="flex flex-col gap-4">/)
  assert.match(panel, /className="max-w-2xl border-l pl-4 @4xl:gap-x-8"/)
  for (const [part, text] of [
    ["the panel of Options", panel],
    ["Toggle", bodyOf("Toggle")],
    ["NumberField", bodyOf("NumberField")],
    ["FieldHead", bodyOf("FieldHead")],
  ] as const) {
    assert.doesNotMatch(text, MOVES_A_FIELD, `${part} moves a field out of the order of the source`)
  }
  // "Ask for DNSSEC records" and "Payload size" hide together. They are the fifth and sixth field
  // of Options, so they fill one row, and a switch of EDNS moves no field to the other column.
  const options = FORM_ORDER.slice(FORM_ORDER.indexOf("class"))
  assert.equal(options.length, 8)
  assert.equal(options.indexOf("dnssec") % 2, 0)
  assert.equal(options.indexOf("payloadSize"), options.indexOf("dnssec") + 1)
  const hidden = panel.slice(panel.indexOf("{fields.edns ? ("), panel.indexOf(") : null}"))
  assert.deepEqual(
    [...hidden.matchAll(/fieldId\(id, "(\w+)"\)/g)].map((place) => place[1]),
    ["dnssec", "payloadSize"],
  )
})

// From 56rem of the form, the main fields fill two columns row by row, as Options does: Name and
// Server, then Transport and Type, with Ask at the end of the second row (ADR-083). Both are a
// ColumnLayout of two columns across the full width of the form, with no cap from 56rem (ADR-085).
// The gap of the main fields is the gap of Options and its indent, so their columns are as wide as
// those of Options, and the second columns start on one line. The first column of Options starts
// after its border and its indent. No class moves a field out of the
// order of the source, and Options opens under the grid, so its opening never moves Ask.
test("from 56rem of the form, the main fields fill two rows of two columns, with Ask at the end", () => {
  const grid = SOURCE.indexOf('<ColumnLayout columns={2} className="max-w-2xl @4xl:gap-x-12">')
  const options = SOURCE.indexOf("aria-expanded={opened}")
  const gridEnd = SOURCE.lastIndexOf("</div>\n      </ColumnLayout>\n      {/* The options read across", options)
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
  // The columns are as wide as those of Options, and the second columns start on one line: one
  // layout of two columns, one cap of the one column that stops at 56rem, and the gap of Options
  // with its indent.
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
  assert.equal(
    number(mainClasses, /@4xl:gap-x-(\d+)/),
    number(panelClasses, /@4xl:gap-x-(\d+)/) + number(panelClasses, /\bpl-(\d+)/),
  )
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
  assert.match(part, /disabled=\{scheme !== null\}/)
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

test("a refusal of Transport from an ask before the scheme does not show under the disabled box", () => {
  assert.match(SOURCE, /const errors = scheme === null \? shown : \{ \.\.\.shown, transport: undefined \}/)
})
