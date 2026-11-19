// The review table of a settings form keeps a short value whole (review
// RF-A-004 of 07.01 task 10a). A value of the setting breaks at any letter
// (ValueView of features/settings/value.tsx), so in a table of automatic
// layout the column of a short value shrank to one letter beside a long
// refusal or a long list, and "24/56" showed as "24/5" and "6". The tests
// run no browser, so the classes come from the source.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { ROOT } from "../../helpers.ts"

const REVIEW = readFileSync(join(ROOT, "features/settings/review.tsx"), "utf8")
const VALUE = readFileSync(join(ROOT, "features/settings/value.tsx"), "utf8")

// The class list of the first element in the source that matches the start.
function classesAfter(source: string, start: RegExp): string[] {
  const at = source.search(start)
  assert.ok(at >= 0, `no ${start}`)
  const found = source.slice(at).match(/className="([^"]*)"/)?.[1]
  assert.ok(found !== undefined, `no className after ${start}`)
  return found.split(" ")
}

function assertClasses(start: RegExp, wanted: string[]) {
  const classes = classesAfter(REVIEW, start)
  for (const name of wanted) assert.ok(classes.includes(name), `${start} has no ${name}: ${classes.join(" ")}`)
}

// A class that gives an element a width of its own, with or without a
// prefix such as md:.
const WIDTH = /(^|:)((min-|max-)?w-|basis-|size-)/

test("the width guard finds a width with a prefix", () => {
  for (const name of ["w-1/4", "md:w-1/4", "max-md:min-w-20", "basis-1/3", "md:size-8"]) {
    assert.match(name, WIDTH, name)
  }
  for (const name of ["px-3", "font-normal", "max-md:hidden", "break-words"]) assert.doesNotMatch(name, WIDTH, name)
})

// From the width of md, a fixed layout gives each of the three columns a
// third of the table, whatever the others hold. The table is as wide as the
// drawer, so nothing overflows.
test("on a wide drawer the review table gives each column its own third", () => {
  assertClasses(/<table\b/, ["w-full", "table-fixed"])
  assert.doesNotMatch(REVIEW, /<colgroup|<col\b/, "a column of its own width can squeeze the others again")
  const heads = [...REVIEW.matchAll(/<th scope="col" className="([^"]*)"/g)]
  assert.equal(heads.length, 3, "the review table has three heads")
  for (const head of heads) {
    const width = (head[1] ?? "").split(" ").find((name) => WIDTH.test(name))
    assert.equal(width, undefined, `a head sets a width: ${head[1]}`)
  }
})

// Below md, the drawer is as wide as the phone. The label of a setting takes
// its own line over the two values, so each value has half of the drawer, in
// place of a third. The head "Setting" stays for a screen reader alone.
test("on a phone the label takes its own line over the two values", () => {
  assertClasses(/<table\b/, ["max-md:block"])
  assertClasses(/<thead\b/, ["max-md:block"])
  assertClasses(/<tbody\b/, ["max-md:block"])
  const rows = [...REVIEW.matchAll(/<tr className="([^"]*)"/g)].map((row) => (row[1] ?? "").split(" "))
  const grids = rows.filter((row) => row.includes("max-md:grid") && row.includes("max-md:grid-cols-2"))
  assert.equal(grids.length, 2, "the head row and the row of a change are each a grid of two columns")
  assertClasses(/<th scope="col"/, ["max-md:sr-only"])
  assertClasses(/<th\s+scope="row"/, ["max-md:col-span-2"])
})

// The label of a setting breaks a long word only where it does not fit its
// column, in place of running into the column of the old value.
test("the label of a row breaks a word only where it must", () => {
  assertClasses(/<th\s+scope="row"/, ["break-words"])
})

// A refusal of the server is a row of its own under its change, as wide as
// the table, so it does not take a third of the table on its own.
test("a refusal takes its own row under its change", () => {
  const refusal =
    /\{refused\?\.field === change\.key \? \(\s*<tr className="max-md:block">\s*<td colSpan=\{3\} className="([^"]*)">\s*\{problemText\(refused\.problem, t\)\}/
  const found = REVIEW.match(refusal)
  assert.ok(found, "no row of the refusal with a cell over the three columns")
  for (const name of ["text-crimson", "break-words", "max-md:block"]) {
    assert.ok((found[1] ?? "").split(" ").includes(name), `the refusal has no ${name}`)
  }
  assert.equal(REVIEW.split("problemText(refused.problem, t)").length - 1, 1, "the refusal shows once")
  const row = REVIEW.slice(REVIEW.indexOf("<ValueView value={change.new}"), REVIEW.indexOf("{refused?.field"))
  assert.ok(row.includes("</tr>"), "the refusal is not inside the row of the change")
})

// An entry of a list that wraps has a hanging indent in the review, so its
// next line does not look like the next entry. The class goes through the
// prop entry of ValueView, so the viewer and the conflict view keep theirs.
test("a wrapped entry of a list has a hanging indent in the review only", () => {
  const entry = REVIEW.match(/^const ENTRY = "([^"]*)"/m)?.[1]?.split(" ") ?? []
  assert.deepEqual(entry, ["pl-[2ch]", "-indent-[2ch]"])
  assert.equal(REVIEW.match(/<ValueView [^>]*entry=\{ENTRY\}/g)?.length, 2, "both values of a change take ENTRY")
  // Each entry of a list, an access list and the rules of a transfer.
  assert.equal(VALUE.match(/<span key=\{index\} className=\{entry\}>/g)?.length, 3)
  assert.doesNotMatch(VALUE, /<span key=\{index\}>/, "an entry without the class of the caller")
  for (const file of ["features/settings/field.tsx", "features/settings/conflict.tsx"]) {
    const source = readFileSync(join(ROOT, file), "utf8")
    assert.match(source, /<ValueView /)
    assert.doesNotMatch(source, /<ValueView [^>]*entry=/, `${file} gives ValueView an entry class`)
  }
})

// A long list or name still breaks inside its column.
test("a long value still breaks inside its column", () => {
  assert.match(VALUE, /<span className="flex flex-col font-mono break-all">/)
  assert.match(VALUE, /return <span className="font-mono break-all">\{shape\.text\}<\/span>/)
})

// PX-A-003: the review gets the fields of the form with their rules, so a set
// shows its old and its new words in the order of the schema.
test("the review takes the ruled fields of the form for the words of a value", () => {
  assert.match(REVIEW, /<ValueView value=\{change\.old\} field=\{reviewField\(fields, change\.key\)\}/)
  assert.match(REVIEW, /<ValueView value=\{change\.new\} field=\{reviewField\(fields, change\.key\)\}/)
  assert.doesNotMatch(REVIEW, /fieldsOf\(/)
  const form = readFileSync(join(ROOT, "features/settings/form.tsx"), "utf8")
  assert.match(form, /<Review\s+file=\{file\}\s+fields=\{fields\}/)
})
