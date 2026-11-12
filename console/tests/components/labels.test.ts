// Every value on a page has a label or a heading that says what it is, and
// every heading has the weight 600 (03-design-system.md, "Type" and "Words").
// These tests read the source, because the tests run no browser.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

const sourceOf = (file: string) => readFileSync(`${ROOT}/${file}`, "utf8")

// The headings of the pages, and the titles of the dialogs, the sheets and
// the drawers. The shadcn files give a title the weight 500, so each title
// that the console draws sets 600, in a plain class string: a class that a
// condition picks could hold 600 in one branch only. The files of
// components/ui are the CLI's.
const HEADING = /<(h[1-6]|AlertDialogTitle|DialogTitle|SheetTitle|DrawerTitle)\b([^>]*)>/g
const SEMIBOLD = /className="[^"]*\bfont-semibold\b[^"]*"/

test("every heading and every title of a dialog has the weight 600", () => {
  const files = sourceFiles().filter((path) => path.endsWith(".tsx") && !path.includes("/components/ui/"))
  for (const path of files) {
    const file = relative(ROOT, path)
    const source = readFileSync(path, "utf8")
    for (const match of source.matchAll(HEADING)) {
      assert.match(match[2] ?? "", SEMIBOLD, `${file}: ${match[0]}`)
    }
  }
})

// The title of a card of numbers is a heading at 600, which the test above
// holds. The label of each number is small gray text at 400, not a heading
// (03-design-system.md, "Type"; decision 145 of the maintainer).
test("the label of a number of a card is small gray text at 400", () => {
  const source = sourceOf("features/overview/cards.tsx")
  const labels = [...source.matchAll(/<dt className="([^"]*)"/g)].map((match) => match[1] ?? "")
  assert.equal(labels.length, 1, "the cards draw their labels in more than one place")
  for (const label of labels) {
    assert.match(label, /\btext-muted-foreground\b/)
    assert.match(label, /\btext-sm\b/)
    assert.doesNotMatch(label, /\bfont-(semibold|medium|bold)\b/)
  }
})

// A record shown as a line of a zone file labels each part: the name, the
// TTL, the type and the data (03-design-system.md, "Words"). The maintainer
// chose this on 2026-11-04. LabeledRecord of the core draws a label for each
// part that labeledParts gives (tests/lib/record-line.test.ts), and each list
// of records draws it in place of the bare line. The page gives the
// description of the TTL, because the TTL means another thing on each page:
// in a zone, how long other servers keep the record, and in the cache, the
// time that is left or the TTL of a stale answer.
test("a record shown as a line labels its name, its TTL, its type and its data", () => {
  const source = sourceOf("components/records/labeled-record.tsx")
  assert.match(source, /\{labeledParts\(record\)\.map\(/)
  assert.ok(source.includes("t(part.key)"), "LabeledRecord draws no label of a part")
  assert.match(source, /<CodeTip info=\{ttlInfo\}>\{t\("recordLine\.ttl"\)\}<\/CodeTip>/)
})

// Each record of the cache is a line with its labels: the records of an
// entry, of an answer for a client network, and the SOA of a denial. The
// cache names no zone, so the name stays whole. A stale value goes out with
// the TTL of a stale answer, so its lines take the tip of that TTL, not the
// tip of the time that is left.
test("the records of the cache label each part", () => {
  const source = sourceOf("features/cache/entries.tsx")
  const staleTip = (flag: string) => `ttlInfo={${flag} ? t("cache.staleTtlInfo") : t("cache.ttlInfo")}`
  assert.match(source, /<LabeledRecord\s+key=\{index\}\s+record=\{splitRecord\(line, null\)\}/)
  assert.ok(source.includes(staleTip("stale")), "the lines of an entry do not follow stale")
  assert.match(source, /<RecordList lines=\{lines\} muted=\{entry\.kind !== "records"\} stale=\{entry\.stale\} \/>/)
  assert.match(source, /<RecordList lines=\{answer\.records\} \/>/)
  assert.match(source, /<LabeledRecord\s+record=\{splitRecord\(denial\.soa, null\)\}/)
  assert.ok(source.includes(staleTip("denial.stale")), "the SOA of a denial does not follow stale")
  assert.doesNotMatch(source, /\{line\}<\/div>/)
  assert.doesNotMatch(source, /\{denial\.soa\}/)
})

test("the new records, the new TTLs, the review and the line of the record dialog label each part", () => {
  const newRecords = sourceOf("features/zones/new-records.tsx")
  // New records, new TTLs, and the names and types to replace.
  assert.equal(newRecords.match(/<LabeledRecord\s/g)?.length, 3, "new-records.tsx draws a bare record")
  assert.doesNotMatch(newRecords, />\{edit\.line\}</)
  assert.doesNotMatch(newRecords, />\s*\{set\}/)
  const review = sourceOf("features/zones/records-review.tsx")
  assert.match(
    review,
    /<span>\{t\(row\.verb\)\}<\/span>\s*<LabeledRecord record=\{row\.record\} ttlInfo=\{t\("zones\.ttlInfo"\)\} \/>/,
  )
  assert.match(
    review,
    /<p className=\{className\}>\{note\.text\}<\/p>\s*<LabeledRecord record=\{note\.record\} ttlInfo=\{t\("zones\.ttlInfo"\)\} \/>/,
  )
  assert.equal(review.split("<Note ").length - 1, 2, "the review draws a dropped line or an empty set with no labels")
  // The records that a replace removes, under "These records leave:".
  assert.match(review, /<li key=\{index\}>\s*<LabeledRecord record=\{record\} ttlInfo=\{t\("zones\.ttlInfo"\)\} \/>/)
  // The note of an empty set ends with ":" before the record, and its
  // instruction comes after the record.
  assert.match(
    review,
    /<LabeledRecord record=\{note\.record\} ttlInfo=\{t\("zones\.ttlInfo"\)\} \/>\s*\{note\.after \?/,
  )
  const page = sourceOf("features/zones/zone-page.tsx")
  assert.ok(page.includes('text: t("zones.edit.emptySetLead")'), "the empty set has no short note")
  assert.ok(page.includes('after: t("zones.edit.emptySetUndo")'), "the empty set has no instruction after it")
  const dialog = sourceOf("features/zones/record-dialog.tsx")
  assert.match(
    dialog,
    /<p className="text-muted-foreground">\{t\("zones\.fields\.line"\)\}<\/p>\s*<LabeledRecord record=\{preview\} ttlInfo=\{t\("zones\.ttlInfo"\)\} \/>/,
  )
})

// The file and the setting of a refusal in the review of a list each have the
// label of placeOfProblem, so the two values never show as a bare line.
test("the file and the setting of a refusal in the review keep their labels", () => {
  const source = sourceOf("components/forms/list-parts.tsx")
  assert.ok(source.includes("{above ? <RefusalLines problem={above} /> : null}"), "the review draws no RefusalLines")
  assert.match(source, /const places = placeOfProblem\(problem\)/)
  assert.match(source, /<dt[^>]*>\{t\(place\.label\)\}<\/dt>\s*<dd[^>]*>\{place\.value\}<\/dd>/)
})

// A refusal that names no row shows above the table of Blocklists and above
// the tabs of Rules, with the file and the setting of RefusalLines. A refusal
// that names a row shows under the row alone, so refusalAbove picks it.
test("the Blocklists and Rules pages show a refusal that names no row with its file and its setting", () => {
  assert.match(sourceOf("components/forms/list-parts.tsx"), /^export function RefusalLines\(/m)
  for (const file of ["features/blocklists/page.tsx", "features/rules/page.tsx"]) {
    const source = sourceOf(file)
    assert.ok(source.includes("const above = refusalAbove(state)"), `${file} does not pick the refusal above`)
    assert.ok(source.includes("<RefusalLines problem={above.problem} />"), `${file} draws no RefusalLines`)
    assert.doesNotMatch(source, /<ProblemLines problem=\{[^}]*refusal/, `${file} draws a refusal without its place`)
  }
  // The link to the Devices page stays under a refusal of clients.toml.
  const blocklists = sourceOf("features/blocklists/page.tsx")
  assert.match(
    blocklists,
    /<RefusalLines problem=\{above\.problem\} \/>\s*\{aboutDevices\(above\) \? \(\s*<NavLink to="\/devices\/"/,
  )
})

// Under 640 px the blocking switch hides its words, so "on" and every other
// state differ in the icon, not in the color alone (03-design-system.md,
// "Color").
test("the blocking switch draws another icon for off than for on", () => {
  const source = sourceOf("components/shell/blocking-switch.tsx")
  const on = source.slice(source.indexOf("function SwitchOn("), source.indexOf("function SwitchOff("))
  const off = source.slice(source.indexOf("function SwitchOff("), source.indexOf("function EndTime("))
  assert.match(on, /<RiShieldLine aria-hidden="true" className="text-pine/)
  assert.match(off, /<RiShieldCrossLine aria-hidden="true" className="text-ochre/)
  assert.doesNotMatch(off, /<RiShieldLine\b/)
  assert.match(on, /max-sm:sr-only/)
  assert.match(off, /max-sm:sr-only/)
  // The setting off of blocking.toml draws the shield with a cross too, and
  // hides its two words under 640 px.
  const setting = sourceOf("components/shell/blocking-setting.tsx")
  assert.match(setting, /<RiShieldCrossLine aria-hidden="true" className="text-ochre/)
  assert.doesNotMatch(setting, /<RiShieldLine\b/)
  assert.match(setting, /\{t\("blocking\.off"\)\}/)
  assert.match(setting, /max-sm:sr-only">\{t\("blocking\.settingOff"\)\}/)
})

// The token that the server shows once has a label on the screen, as each
// field has, and not only a name for a screen reader.
test("the new token has a label on the screen", () => {
  const source = sourceOf("features/accounts/new-token.tsx")
  assert.match(source, /<FieldLabel htmlFor=\{tokenId\}>\{t\("tokens\.token"\)\}<\/FieldLabel>/)
  assert.match(source, /<Input\s+id=\{tokenId\}/)
  assert.doesNotMatch(source, /aria-label=\{t\("tokens\.token"\)\}/)
})

// Each new TTL of the zone page says that its number is a TTL, as the
// review of the records does: LabeledRecord labels it with its tip.
test("the new TTLs of a zone label their number", () => {
  const source = sourceOf("features/zones/new-records.tsx")
  assert.match(
    source,
    /<LabeledRecord\s+record=\{\{ \.\.\.shownSet\(entry, apex\), ttl: String\(entry\.ttl\) \}\}\s+ttlInfo=\{t\("zones\.ttlInfo"\)\}/,
  )
})
