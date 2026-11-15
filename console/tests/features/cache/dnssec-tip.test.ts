// The word DNSSEC of the cache opens what DNSSEC tells, and then each state
// with what it means, one line each (the maintainer, 2026-11-07). The tip has
// the form of a popup of help text (03-design-system.md, "Words"). The tests
// run no browser, so they read the source.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { ROOT } from "../../helpers.ts"

const source = (path: string) => readFileSync(`${ROOT}/${path}`, "utf8")

// Decision 536: a popup of help opens on a tap, a click or a key, never on a resting pointer.
test("DnssecTip opens from a button on a tap, a click or a key, and not on a pointer that rests", () => {
  const tip = source("features/cache/dnssec-tip.tsx")
  assert.match(tip, /<PopoverTrigger\s+render=/)
  assert.doesNotMatch(tip, /openOnHover|delay=/)
  assert.match(tip, /render=\{\s*<button\s+type="button"/)
  assert.match(tip, /\{t\("cache\.dnssec"\)\}\s*<\/PopoverTrigger>/)
})

test("DnssecTip has the line of DNSSEC as its title, and a line for each state", () => {
  const tip = source("features/cache/dnssec-tip.tsx")
  assert.match(tip, /<PopoverTitle className="font-semibold">\{t\("cache\.dnssecTip"\)\}<\/PopoverTitle>/)
  assert.match(tip, /<dl\b[^>]*>\s*\{VALIDATION_STATES\.map\(\(state\) =>/)
  assert.match(tip, /<dt\b[^>]*>\{t\(`cache\.validation\.\$\{state\}`\)\}<\/dt>/)
  assert.match(tip, /<dd\b[^>]*>\{t\(`cache\.validationInfo\.\$\{state\}`\)\}<\/dd>/)
  // A popup of help text (03-design-system.md, "Words").
  assert.match(tip, /w-96 max-w-\(--available-width\)/)
  assert.match(tip, /max-h-\(--available-height\)[^"]*overflow-y-auto/)
})

test("the header of the entries and the DNSSEC of a denial open DnssecTip", () => {
  const entries = source("features/cache/entries.tsx")
  assert.ok(entries.includes('import { DnssecTip } from "@/features/cache/dnssec-tip"'))
  assert.match(
    entries,
    /header: \(\) => <DnssecTip \/>,\s*cell: \(\{ row \}\) => <Validation state=\{row\.original\.validation\}/,
  )
  assert.match(entries, /<DnssecTip \/>\s*<\/span>\s*<Validation state=\{denial\.validation\} \/>/)
  assert.equal(entries.split("<DnssecTip />").length - 1, 2)
  // The word DNSSEC shows only as the trigger of its tip.
  assert.ok(!entries.includes('t("cache.dnssec")'))
})
