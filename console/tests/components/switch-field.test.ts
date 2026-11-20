// A switch with its label and its help beside it (03-design-system.md, "Layout", ADR-086). The
// switch sits on the first line of its label, and the help starts under the label. The source form
// of Blocklists, the group form of Devices and the pattern form of Rules use it (task 8i of
// docs/07-parity/04-tools.md). These tests read the source, because the tests run no browser.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { ROOT } from "../helpers.ts"

const SOURCE = readFileSync(join(ROOT, "components/forms/switch-field.tsx"), "utf8")
const FIELD = SOURCE.slice(SOURCE.indexOf("export function SwitchField"))

test("the switch sits in the middle of a box as high as the first line of its label", () => {
  assert.match(FIELD, /<Field orientation="horizontal">/)
  // The box and the line of the label are both 1.25rem high, so their middles meet.
  assert.match(FIELD, /<span className="flex h-5 shrink-0 items-center">\s*<Switch\n/)
  assert.match(FIELD, /<FieldLabel htmlFor=\{id\} className="leading-5">/)
  // The label and the help stand in FieldContent, after the switch, so the help starts under the
  // label, and the Field of shadcn sets its children at the top (items-start).
  assert.match(FIELD, /<\/span>\s*<FieldContent>\s*<FieldLabel /)
  assert.match(FIELD, /<FieldDescription id=\{`\$\{id\}-help`\}>\{help\}<\/FieldDescription>/)
})

test("the switch takes its id and its state, and names its help only where it shows", () => {
  for (const prop of ["id={id}", "checked={checked}", "onCheckedChange={onCheckedChange}"]) {
    assert.ok(FIELD.includes(prop), prop)
  }
  assert.match(FIELD, /aria-describedby=\{help === undefined \? undefined : `\$\{id\}-help`\}/)
  assert.match(FIELD, /\{help === undefined \? null : \(?\s*<FieldDescription /)
})

// The source between two places of a form, without its JSX comments and its spaces. Between an
// action and the field that it controls stands nothing else, so a hide of the field, in any form,
// fails the guard (SR-A-004).
function between(text: string, from: string, to: string): string {
  const start = text.indexOf(from)
  const end = text.indexOf(to, start)
  assert.ok(start >= 0 && end > start, `no ${from} before ${to}`)
  return text
    .slice(start + from.length, end)
    .replace(/\{\/\*[\s\S]*?\*\/\}/g, "")
    .trim()
}

// Each form of task 8i draws its switch with SwitchField, and no bare switch of its own.
const FORMS = [
  "features/blocklists/source-dialog.tsx",
  "features/devices/group-form.tsx",
  "features/rules/pattern-dialog.tsx",
]

test("the three forms of task 8i draw each switch with SwitchField", () => {
  for (const path of FORMS) {
    const form = readFileSync(join(ROOT, path), "utf8")
    assert.match(form, /import \{ SwitchField \} from "@\/components\/forms\/switch-field"/, path)
    assert.match(form, /<SwitchField\n/, path)
    assert.doesNotMatch(form, /<Switch\b(?!Field)/, `${path} draws a bare switch`)
    assert.doesNotMatch(form, /from "@\/components\/ui\/switch"/, path)
  }
})

// Task 8i: a field that an on/off choice controls stands under that choice and is grayed out in
// place while the choice rules it out, so no field moves (ADR-086, decision 841). An allowlist takes no
// "Its allow rules cancel", so the source form disables it for an allowlist, right under "What the
// list does". The value stays in the inputs, and sourceOf sends no exceptions for an allowlist
// (tests/features/blocklists/sources.test.ts).
test("Exceptions of the source form stands under the action and is disabled for an allowlist", () => {
  const form = readFileSync(join(ROOT, "features/blocklists/source-dialog.tsx"), "utf8")
  assert.doesNotMatch(form, /action === "allow" \? null/, "a field hides for an allowlist")
  const body = form.slice(form.indexOf("<FormDrawerBody>"), form.indexOf("</FormDrawerBody>"))
  const actionAt = body.indexOf("{actionField}")
  const exceptionsAt = body.indexOf("id={`${id}-exceptions`}")
  const formatAt = body.indexOf("id={`${id}-format`}")
  assert.ok(actionAt >= 0 && exceptionsAt >= 0 && formatAt >= 0, "the form lacks a field")
  assert.ok(actionAt < exceptionsAt && exceptionsAt < formatAt, "Exceptions is not right under the action")
  assert.equal(between(body, "{actionField}", "<Row\n          id={`${id}-exceptions`}"), "")
  const row = body.slice(body.lastIndexOf("<Row", exceptionsAt), body.indexOf("</Row>", exceptionsAt))
  assert.match(row, /disabled=\{action === "allow"\}/)
  assert.match(row, /\{choice\("exceptions", action === "allow"\)\}/)
  // A disabled choice names the help of the action too, so a screen reader says why.
  const choice = form.slice(form.indexOf("const choice = "), form.indexOf("// The place and the path"))
  assert.match(choice, /disabled=\{disabled\}/)
  assert.match(
    choice,
    /aria-describedby=\{disabled \? `\$\{describe\(key\)\} \$\{id\}-action-help` : describe\(key\)\}/,
  )
  // The row dims its label while disabled, as the Field of shadcn does.
  const rowPart = readFileSync(join(ROOT, "features/blocklists/form-row.tsx"), "utf8")
  assert.match(rowPart, /<Field data-disabled=\{disabled \|\| undefined\} data-invalid=\{error \? true : undefined\}>/)
})

// Task 8i: an allow rule takes no answer and no address, so "Answer" of the pattern form stands
// right under "What a match does" and is disabled for an allow rule, in place of a hide. The two
// addresses still show only for the answer "address", and they are disabled for an allow rule too.
// The inputs keep the mode and the addresses, and patternOf leaves them out of an allow rule
// (tests/features/rules/entries.test.ts).
test("Answer of the pattern form stands under the action and is disabled for an allow rule", () => {
  const form = readFileSync(join(ROOT, "features/rules/pattern-dialog.tsx"), "utf8")
  const body = form.slice(form.indexOf("<FormDrawerBody>"), form.indexOf("</FormDrawerBody>"))
  assert.doesNotMatch(body, /\{block \?/, "a field hides for an allow rule")
  const at = (text: string) => {
    const place = body.indexOf(text)
    assert.ok(place >= 0, `the form has no ${text}`)
    return place
  }
  const order = [
    at("id={`${id}-action`}"),
    at("id={`${id}-mode`}"),
    at('{inputs.mode === "address" ? ('),
    at("<SwitchField"),
  ]
  assert.deepEqual(
    order,
    [...order].sort((a, b) => a - b),
    "Answer and the addresses do not stand under the action",
  )
  // Nothing but a comment stands between the field of the action and the field of the answer.
  const actionField = body.slice(at("id={`${id}-action`}"))
  assert.equal(between(actionField, "</Field>", "<Field data-disabled={allow || undefined}>"), "")
  // The two addresses stand right after the answer, inside the one choice of "address".
  assert.equal(between(body, '{help("answer")}\n        </Field>', '{inputs.mode === "address" ? ('), "")
  // The action has a short help, which the answer and the addresses name while they are disabled,
  // so a screen reader says why (SR-A-001).
  assert.match(
    actionField.slice(0, actionField.indexOf("</Field>")),
    /aria-describedby=\{`\$\{id\}-action-help`\}\s*\/>\s*\{help\("action"\)\}/,
  )
  assert.match(
    body,
    /aria-describedby=\{allow \? `\$\{id\}-answer-help \$\{id\}-action-help` : `\$\{id\}-answer-help`\}/,
  )
  assert.match(body, /<Field data-disabled=\{allow \|\| undefined\}>\s*<FieldLabel htmlFor=\{`\$\{id\}-mode`\}>/)
  const mode = body.slice(at("id={`${id}-mode`}"), body.indexOf("/>", at("id={`${id}-mode`}")))
  assert.match(mode, /disabled=\{allow\}/)
  assert.match(form, /const allow = inputs\.action === "allow"/)
  const text = form.slice(form.indexOf("const text = "), form.indexOf("const allow = "))
  assert.match(text, /<Field data-disabled=\{disabled \|\| undefined\}>/)
  assert.match(text, /disabled=\{disabled\}/)
  assert.match(text, /disabled \? `\$\{id\}-action-help` : null/)
  for (const key of ["block_v4", "block_v6"]) {
    assert.ok(body.includes(`{text("${key}", true, "address", allow)}`), key)
  }
})
