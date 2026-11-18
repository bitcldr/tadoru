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

test("the source keeps the order Transport, Name, Type, Server, Ask, Options", () => {
  const at = (text: string) => {
    const place = SOURCE.indexOf(text)
    assert.ok(place >= 0, `form.tsx has no ${text}`)
    return place
  }
  const order = [
    at('id={fieldId(id, "transport")}'),
    at('id={fieldId(id, "name")}'),
    at('id={fieldId(id, "type")}'),
    at('id={fieldId(id, "server")}'),
    at('type="submit"'),
    at("aria-expanded={opened}"),
  ]
  assert.deepEqual(
    order,
    [...order].sort((a, b) => a - b),
  )
})

test("from 40rem, Ask is at the end of the first row and Server fills the second row", () => {
  assert.match(SOURCE, /<Field data-invalid=\{invalid\("server"\)\} className="sm:col-span-4 sm:row-start-2">/)
  assert.match(SOURCE, /<div className="flex flex-col gap-2 sm:col-start-4 sm:row-start-1">/)
  // Options sits outside the grid of the two rows, so its opening never moves Ask.
  const grid = SOURCE.indexOf("sm:grid-cols-[")
  const options = SOURCE.indexOf("aria-expanded={opened}")
  const gridEnd = SOURCE.lastIndexOf('</div>\n      </div>\n      <div className="flex flex-col gap-4">', options)
  assert.ok(grid >= 0 && gridEnd > grid && gridEnd < options, "Options is inside the grid of the two rows")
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
