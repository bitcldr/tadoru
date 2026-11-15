// Each row of the legend of a donut is a button that opens a popover with the meaning of its part
// and more facts (decision 216). The rules of the open popover and of the part that is lit are in
// features/overview/donuts.ts, with their tests in donuts.test.ts. This test reads the source,
// because the tests run no browser: it fails when a row loses its button, or when the popover
// opens on a resting pointer, which only lights the part.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { ROOT } from "../../helpers.ts"

test("a row of the legend opens its popover from a button, on a click, Enter or Space", () => {
  const source = readFileSync(`${ROOT}/features/overview/donut.tsx`, "utf8")
  assert.match(source, /<PopoverTrigger\s+render=\{\s*<button\s+type="button"/)
  assert.doesNotMatch(source, /openOnHover/)
})

// Decision 241: the facts and the examples make some popovers tall. A popover taller than the
// screen, such as the one of Written by this server on a short phone, scrolls inside, so no line
// is cut off.
test("a popover of a part is never taller than the screen, and scrolls inside", () => {
  const source = readFileSync(`${ROOT}/features/overview/donut.tsx`, "utf8")
  const popup = /<PopoverPrimitive\.Popup[\s\S]*?className="([^"]*)"/.exec(source)?.[1] ?? ""
  assert.match(popup, /(^| )max-h-\(--available-height\)( |$)/)
  assert.match(popup, /(^| )overflow-y-auto( |$)/)
})

// Decision 241: a fact can define a term that a row of "It holds" uses, such as the time to live
// of the rows of Cached, so the facts come before the rows.
test("the facts of a part come before what it holds", () => {
  const source = readFileSync(`${ROOT}/features/overview/donut.tsx`, "utf8")
  const facts = source.indexOf("{detail.facts.map((fact) => (")
  const holds = source.indexOf('{t("overview.donut.info.holds")}')
  assert.ok(facts > 0 && holds > facts)
})

// The link under "How answered" opens the query log over the range of the page, with its Result
// filter on Failed, which asks the server for `failure=true`. The log can hold fewer rows than the
// line counts, because it keeps its rows for less time and its range does not start at an hour.
test("the link of the failed queries keeps the range and picks the result Failed", () => {
  const page = readFileSync(`${ROOT}/features/overview/page.tsx`, "utf8")
  assert.match(page, /how\.kind === "sources" && how\.failedLink/)
  assert.match(page, /logHref\(\{ range, device: null, result: "failed" \}\)/)
  assert.match(page, /t\("overview\.parts\.showFailed"\)/)
  const donut = readFileSync(`${ROOT}/features/overview/donut.tsx`, "utf8")
  assert.match(donut, /\{note \? <p className="text-muted-foreground text-sm">\{note\}<\/p> : null\}\s*\{link\}/)
})
