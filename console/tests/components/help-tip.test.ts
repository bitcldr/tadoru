// The info button beside a label opens the whole help of a field
// (03-design-system.md, "Layout" and "Words"). The settings pages and the DNS
// client use it. These tests read the source, because the tests run no
// browser.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { ROOT } from "../helpers.ts"

const SOURCE = readFileSync(join(ROOT, "components/forms/help-tip.tsx"), "utf8")
const TIP = SOURCE.slice(SOURCE.indexOf("export function HelpTip"))

// Decision 318: the button opens the whole help on a tap, a click, Enter or
// Space, as the popup of a donut legend does, and not on a pointer that only
// passes over the form. Base UI closes the popup on Escape and gives the
// focus back to the button, so the source sets no focus of its own. On a
// phone, the popup opens above the button, so it does not cover the input,
// and a help taller than the room above scrolls inside.
test("the button beside the label opens the help in a popup named by the label", () => {
  assert.match(TIP, /<PopoverTrigger\s+render=\{\s*<Button\s+variant="ghost"\s+size="icon-xs"/)
  assert.doesNotMatch(TIP, /openOnHover|delay=/)
  // The page gives the name of the button from its own words, such as settings.about.
  assert.match(TIP, /aria-label=\{about\}/)
  assert.match(TIP, /<RiInformationLine aria-hidden="true"/)
  assert.match(TIP, /side=\{phone \? "top" : "bottom"\}/)
  // A phone keeps the popup above, and never flips it below over the input.
  assert.match(TIP, /collisionAvoidance=\{phone \? ABOVE : undefined\}/)
  assert.match(SOURCE, /const ABOVE = \{ side: "none", align: "shift", fallbackAxisSide: "none" \} as const/)
  assert.match(TIP, /max-h-\(--available-height\)[^"]*overflow-y-auto/)
  assert.match(TIP, /<PopoverTitle[^>]*>\{label\}<\/PopoverTitle>/)
  assert.match(TIP, /<PopoverDescription[^>]*>\{help\}<\/PopoverDescription>/)
  assert.doesNotMatch(TIP, /initialFocus|finalFocus|modal=/)
})

// One width for the popups of help text: the popup of a donut legend and the
// help of a field are 24rem wide, and never wider than the screen.
test("the popup of the help is as wide as the popup of a donut legend", () => {
  const donut = readFileSync(join(ROOT, "features/overview/donut.tsx"), "utf8")
  for (const source of [TIP, donut]) {
    assert.match(source, /"[^"]*\bw-96 max-w-\(--available-width\)/)
  }
})

// The core holds no words of a page, so the button has no key of its own.
test("the info button takes its name from the page", () => {
  assert.doesNotMatch(SOURCE, /useTranslation|\bt\(/)
})
