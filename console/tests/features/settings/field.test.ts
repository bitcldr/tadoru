// The input of a setting says "Not set" and the line under it names what a
// save of "Use the default" does, from showsNotSet and resetLine of
// lib/drafts/values.ts. The component keeps no rule of its own for them, so
// a field with no default never says that it goes back to its default.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { ROOT } from "../../helpers.ts"

const SOURCE = readFileSync(join(ROOT, "features/settings/field.tsx"), "utf8")

test("the placeholder of an input comes from showsNotSet", () => {
  assert.match(SOURCE, /showsNotSet\(field, value, input\) \? t\("settings\.notSet"\)/)
  assert.doesNotMatch(SOURCE, /value === null \|\| value === undefined \? t\("settings\.notSet"\)/)
})

test("the line after Use the default comes from resetLine", () => {
  assert.match(SOURCE, /t\(resetLine\(field\)\)/)
  assert.doesNotMatch(SOURCE, /"settings\.goesToDefault"/)
})

// ADR-067: from 56rem of form, the label, the short text, the limits and the
// error are in the left column, and the input is in the right column, over
// both lines. The parts keep the order label, button, input, short text in
// the page.
const classes = (name: string) => SOURCE.match(new RegExp(`^const ${name} =\\s+"([^"]*)"`, "m"))?.[1]?.split(" ") ?? []

test("a wide row has the label and the short text on the left and the input on the right", () => {
  const text = classes("TEXT")
  assert.ok(text.includes("@4xl:col-start-1") && text.includes("@4xl:row-start-2"), "the short text is under the label")
  assert.ok(
    !text.some((name) => name.startsWith("@4xl:col-span") || name.startsWith("@4xl:max-w")),
    "TEXT stays in its column",
  )
  const control = classes("CONTROL")
  for (const name of ["@4xl:col-start-2", "@4xl:row-start-1", "@4xl:row-span-2"]) {
    assert.ok(control.includes(name), `CONTROL has ${name}`)
  }
  assert.ok(classes("ROW").includes("@4xl:grid-rows-[auto_1fr]"))
  const label = classes("LABEL")
  for (const name of ["@4xl:col-start-1", "@4xl:row-start-1", "@4xl:self-start"]) {
    assert.ok(label.includes(name), `LABEL has ${name}`)
  }
  // A switch meets the middle of the line of the label (HP-A-006).
  assert.deepEqual(classes("SWITCH_BESIDE_LABEL"), ["@4xl:pt-0.75"])
  assert.match(SOURCE, /cn\(CONTROL, editable && field\.kind === "switch" && SWITCH_BESIDE_LABEL\)/)
})

test("the label, its button, the input and the short text keep their order in the page", () => {
  const label = SOURCE.indexOf("<FieldLabel")
  const labelEnd = SOURCE.indexOf("</FieldLabel>")
  const button = SOURCE.indexOf("<HelpTip label={label} help={help} />")
  const control = SOURCE.indexOf("<div className={cn(CONTROL,")
  const text = SOURCE.indexOf("<div className={TEXT}>")
  assert.ok(label > 0 && label < labelEnd && labelEnd < button && button < control && control < text)
})

// The input names the short text and the limits in aria-describedby. The
// whole help is in the popup, which a screen reader reaches from the button.
test("the input is described by the short text, and the help is only in the popup", () => {
  assert.match(SOURCE, /"aria-describedby": describedBy/)
  assert.match(SOURCE, /<div id=\{describedBy\}[^>]*>\s*<FieldDescription>\{short\}<\/FieldDescription>/)
  assert.match(SOURCE, /const short = t\(`\$\{names\}\.short`\)/)
  assert.match(SOURCE, /const help = t\(`\$\{names\}\.help`\)/)
  assert.equal(SOURCE.split(">{help}<").length - 1, 1, "the help shows once, in the popup")
  assert.match(SOURCE, /\{help !== short \? <HelpTip label=\{label\} help=\{help\} \/> : null\}/)
})

// Decision 318: the button opens the whole help on a tap, a click, Enter or
// Space, as the popup of a donut legend does, and not on a pointer that only
// passes over the form. Base UI closes the popup on Escape and gives the
// focus back to the button, so the source sets no focus of its own. On a
// phone, the popup opens above the button, so it does not cover the input,
// and a help taller than the room above scrolls inside.
test("the button beside the label opens the help in a popup named by the label", () => {
  const tip = SOURCE.slice(SOURCE.indexOf("function HelpTip"))
  assert.match(tip, /<PopoverTrigger\s+render=\{\s*<Button\s+variant="ghost"\s+size="icon-xs"/)
  assert.doesNotMatch(tip, /openOnHover|delay=/)
  assert.match(tip, /aria-label=\{t\("settings\.about", \{ label \}\)\}/)
  assert.match(tip, /<RiInformationLine aria-hidden="true"/)
  assert.match(tip, /side=\{phone \? "top" : "bottom"\}/)
  // A phone keeps the popup above, and never flips it below over the input.
  assert.match(tip, /collisionAvoidance=\{phone \? ABOVE : undefined\}/)
  assert.match(SOURCE, /const ABOVE = \{ side: "none", align: "shift", fallbackAxisSide: "none" \} as const/)
  assert.match(tip, /max-h-\(--available-height\)[^"]*overflow-y-auto/)
  assert.match(tip, /<PopoverTitle[^>]*>\{label\}<\/PopoverTitle>/)
  assert.match(tip, /<PopoverDescription[^>]*>\{help\}<\/PopoverDescription>/)
  assert.doesNotMatch(tip, /initialFocus|finalFocus|modal=/)
})

// One width for the popups of help text: the popup of a donut legend and the
// help of a setting are 24rem wide, and never wider than the screen.
test("the popup of the help is as wide as the popup of a donut legend", () => {
  const donut = readFileSync(join(ROOT, "features/overview/donut.tsx"), "utf8")
  for (const source of [SOURCE.slice(SOURCE.indexOf("function HelpTip")), donut]) {
    assert.match(source, /"[^"]*\bw-96 max-w-\(--available-width\)/)
  }
})

// docs/07-parity/01-new-settings.md, "The value that another setting gives":
// the line of an inherited value is one more line under the limits, inside
// the part that describes the input, so a screen reader hears it too. The
// form gives the phrase from inheritedPhrase of lib/drafts/values.ts, and the
// component only puts the words of the label and of the unit in it.
test("the line of an inherited value is under the limits, in the description of the input", () => {
  const described = SOURCE.slice(SOURCE.indexOf("<div id={describedBy}"), SOURCE.indexOf("{error ? ("))
  const limits = described.indexOf("{limits ? <FieldDescription>{limits}</FieldDescription> : null}")
  const line = described.indexOf(
    "{inherited ? <FieldDescription>{inheritedText(inherited, t)}</FieldDescription> : null}",
  )
  assert.ok(limits > 0 && line > limits, "the line follows the limits inside the description")
  const text = SOURCE.slice(SOURCE.indexOf("function inheritedText"))
  assert.match(text, /const label = t\(String\(values\.label\)\)/)
  assert.match(text, /unit: t\(`settings\.unit\.\$\{values\.unit\}`\)/)
  const form = readFileSync(join(ROOT, "features/settings/form.tsx"), "utf8")
  assert.match(form, /inherited=\{inheritedPhrase\(field, draft, props\.fields\)\}/)
})

// docs/07-parity/01-new-settings.md, "The access list": a writer gets the
// rows of AccessField, and a viewer the lines of ValueView. The names of the
// parts of a row come from rowNames, and the focus after "Add an entry" and
// "Remove" from addRow and removeRow of lib/drafts/access.ts, which
// tests/lib/drafts/access.test.ts holds to the design.
const ACCESS = readFileSync(join(ROOT, "features/settings/access-field.tsx"), "utf8")

test("an access list gives a writer its rows, and a viewer the value as lines", () => {
  const writer = SOURCE.indexOf('editable && field.kind === "access" ? (')
  const viewer = SOURCE.indexOf("<ValueView value={value} field={field} />")
  assert.ok(writer > 0 && viewer > writer, "the rows are for a writer, the lines for the rest")
  assert.match(SOURCE, /invalid=\{invalidRows\(rows, refusal !== undefined, refusedAt\)\}/)
  assert.match(ACCESS, /aria-invalid=\{invalid\[index\] === true \|\| undefined\}/)
  const form = readFileSync(join(ROOT, "features/settings/form.tsx"), "utf8")
  assert.match(form, /refusedAt=\{refusal\?\.field === field\.key \? refusal\.problem\.setting : undefined\}/)
  // The label names the group of rows, not one input.
  assert.match(SOURCE, /const GROUPS: readonly SettingField\["kind"\]\[\] = \["table", "access"\]/)
})

test("each part of a row takes its name from rowNames", () => {
  assert.match(ACCESS, /const names = rowNames\(index\)/)
  assert.match(ACCESS, /aria-label=\{t\(names\.action\.key, names\.action\.values\)\}/)
  assert.match(ACCESS, /aria-label=\{t\(names\.entry\.key, names\.entry\.values\)\}/)
  assert.match(ACCESS, /aria-label=\{t\(names\.remove\.key, names\.remove\.values\)\}/)
  assert.match(ACCESS, /<span className="@max-sm:hidden">\{t\("settings\.access\.remove"\)\}<\/span>/)
})

test("Add an entry and Remove move the focus where addRow and removeRow say", () => {
  assert.match(ACCESS, /onClick=\{\(\) => change\(addRow\(rows\)\)\}/)
  assert.match(ACCESS, /onClick=\{\(\) => change\(removeRow\(rows, index\)\)\}/)
  assert.match(ACCESS, /focus\.current = target/)
  assert.match(ACCESS, /target === "add" \? addId : entryId\(id, target\)/)
  assert.match(ACCESS, /<Button id=\{addId\}/)
  assert.match(ACCESS, /id=\{entryId\(id, index\)\}/)
})

// CA-A2-002: the mark of a changed field reads changedKeys, as the save bar
// and the tabs do, so an empty access row alone gives no mark.
test("the mark of a changed field comes from changedKeys", () => {
  const form = readFileSync(join(ROOT, "features/settings/form.tsx"), "utf8")
  assert.match(form, /const changed = changedKeys\(draft\)/)
  assert.match(form, /changed=\{changed\.includes\(field\.key\)\}/)
  assert.doesNotMatch(form, /changed=\{edited !== undefined\}/)
})
