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

// The one title at 400: the small gray title of a card of PanelSection is
// the label of its number, not a heading (03-design-system.md, "Type").
const CARD_FILE = "components/feedback/states.tsx"
const CARD_TITLE = '<h2 className={card ? "text-muted-foreground text-sm" : "font-semibold"}>'

test("every heading and every title of a dialog has the weight 600", () => {
  const files = sourceFiles().filter((path) => path.endsWith(".tsx") && !path.includes("/components/ui/"))
  for (const path of files) {
    const file = relative(ROOT, path)
    const source = readFileSync(path, "utf8")
    for (const match of source.matchAll(HEADING)) {
      if (file === CARD_FILE && match[0] === CARD_TITLE) continue
      assert.match(match[2] ?? "", SEMIBOLD, `${file}: ${match[0]}`)
    }
  }
})

test("the title of a card is the one title at 400", () => {
  const source = sourceOf(CARD_FILE)
  assert.equal(source.split(CARD_TITLE).length - 1, 1)
})

// A record shown as a line of a zone file is one value. The heading of its
// list is its label (03-design-system.md, "Words"): "New records" on the page
// of a zone, and the title of the review drawer, with the verb of each line.
test("the lines of new records keep the heading that names them", () => {
  const source = sourceOf("features/zones/new-records.tsx")
  assert.match(source, /<h2 id="new-records"[^>]*>\s*\{t\("zones\.edit\.newTitle"\)\}\s*<\/h2>/)
  assert.match(source, /<section aria-labelledby="new-records"/)
})

test("the lines of the review of records keep their title and their verb", () => {
  const source = sourceOf("features/zones/records-review.tsx")
  assert.match(source, /title=\{t\("zones\.edit\.reviewTitle", \{ name \}\)\}/)
  assert.match(source, /<span className="font-medium">\{t\(row\.verb\)\}<\/span>\s*<span[^>]*>\{row\.record\}<\/span>/)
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
// review of the records does.
test("the new TTLs of a zone label their number", () => {
  const source = sourceOf("features/zones/new-records.tsx")
  assert.match(source, /<CodeTip info=\{t\("zones\.ttlInfo"\)\}>\{t\("zones\.ttl"\)\}<\/CodeTip>/)
})
