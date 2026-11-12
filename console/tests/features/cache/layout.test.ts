// The layout of the cache page that the maintainer chose (decision 502): the
// title with the buttons of the page, the strip of the whole cache, then
// "Browse" with the field, the breadcrumb, the name with its flushes and its
// tabs (decisions 504 and 505 keep "Flush this name" at the root and the name
// in the field). These tests read the source, because the tests run no browser.
// The rules themselves are pure functions of features/cache/view.ts, with
// their tests in view.test.ts.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { english } from "../../helpers.ts"

const sourceOf = (path: string) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8")

// The body of one function of a source file: from its line to the next
// function at the start of a line.
function body(source: string, name: string): string {
  const start = source.indexOf(`function ${name}(`)
  assert.ok(start >= 0, `no function ${name}`)
  const end = source.indexOf("\nfunction ", start + 1)
  const next = source.indexOf("\nexport function ", start + 1)
  const stops = [end, next].filter((at) => at > 0)
  return source.slice(start, stops.length > 0 ? Math.min(...stops) : undefined)
}

function assertOrder(text: string, parts: readonly string[]) {
  let at = -1
  for (const part of parts) {
    const found = text.indexOf(part, at + 1)
    assert.ok(found > at, `${part} is missing or comes before the part above it`)
    at = found
  }
}

test("the page shows the title and its buttons, the whole cache, then Browse", () => {
  const page = body(sourceOf("features/cache/page.tsx"), "CacheName")
  assertOrder(page, [
    't("cache.title")',
    't("cache.readAgain")',
    "<FlushAll ",
    "<WholeCache ",
    't("cache.browse")',
    "{field}",
    "<Crumbs ",
    "<NameHeading ",
    "<NameParts ",
  ])
})

test("a name that is not valid keeps the title and Browse with the field", () => {
  const page = body(sourceOf("features/cache/page.tsx"), "CacheBrowser")
  assertOrder(page, ["<CacheName ", 't("cache.title")', 't("cache.browse")', "{field}"])
})

test("the strip of the numbers says that they count the whole cache", () => {
  const strip = body(sourceOf("features/cache/page.tsx"), "WholeCache")
  assert.ok(strip.includes('<PanelSection title={t("cache.whole")}'), "the strip has no label")
  assert.ok(strip.includes('t("cache.totals"'), "the strip does not count the names")
  assert.equal(english("cache.whole"), "Whole cache")
})

test("the strip has a loading state and an error state of its own", () => {
  const strip = body(sourceOf("features/cache/page.tsx"), "WholeCache")
  assert.match(strip, /<Loading /)
  assert.match(strip, /<ProblemLines /)
  assert.match(strip, /t\("feedback\.tryAgain"\)/)
})

// The kinds come from nameFlushes, which leaves out "Flush with below" at
// the root (decision 504). Its test is in view.test.ts.
test("the flushes of the name show beside the name, with the kinds of nameFlushes", () => {
  const heading = body(sourceOf("features/cache/page.tsx"), "NameHeading")
  assert.match(heading, /<NameFlushes [^>]*kinds=\{nameFlushes\(view\.name\)\}/)
  const flush = body(sourceOf("features/cache/flush.tsx"), "NameFlushes")
  assert.match(flush, /\{kinds\.map\(\(kind\) =>/)
  assert.doesNotMatch(flush, /kind: "below"|kind: "name"/, "a flush of the name does not follow its kinds")
  const page = body(sourceOf("features/cache/page.tsx"), "CacheName")
  assert.doesNotMatch(page, /<NameFlushes /, "the title row holds a flush of the name")
})

// The field holds the name of the address after a look-up, as before the
// layout (decision 505), so a name can be changed in place.
test("the field holds the name of the address", () => {
  const page = body(sourceOf("features/cache/page.tsx"), "CacheBrowser")
  assert.match(page, /<LookUp key=\{`field \$\{typed \?\? ""\}`\} typed=\{typed \?\? ""\}/)
  const field = body(sourceOf("features/cache/page.tsx"), "LookUp")
  assert.match(field, /defaultValue=\{typed\}/)
  assert.doesNotMatch(field, /\.reset\(\)/, "the field empties after a look-up")
})

// After a failed first read, "Whole cache" names the problem, and "Browse"
// holds the field alone: no breadcrumb and no bare heading.
test("after a failed first read, Browse holds only the field", () => {
  const page = body(sourceOf("features/cache/page.tsx"), "CacheName")
  assert.match(page, /const failedFirst = view === undefined && query\.isError && !busy/)
  assertOrder(page, ["{field}", "{failedFirst ? null : (", "<Crumbs ", "<NameHeading ", "<NameParts "])
})

// No heading is drawn larger than the heading of the level above it
// (03-design-system.md, "Type"): "Whole cache" and "Browse" are at the size
// of the body, so the name under "Browse" is too.
test("the name heading is not larger than Browse above it", () => {
  const heading = body(sourceOf("features/cache/page.tsx"), "NameHeading")
  const sizes = [...heading.matchAll(/<h3 className="([^"]*)"/g)].map((match) => match[1] ?? "")
  assert.equal(sizes.length, 2)
  for (const size of sizes) assert.doesNotMatch(size, /\btext-(lg|xl|2xl)\b/)
  const page = body(sourceOf("features/cache/page.tsx"), "CacheName")
  assert.match(page, /<h2 id=\{browseId\} className="font-semibold">/)
})

// "Answers for client networks" is one level below what is above it: level
// 4 under the tabs, and level 5 under the label of the one tab.
test("the heading of the answers for client networks takes its level from the layout", () => {
  const parts = sourceOf("features/cache/parts.tsx")
  assert.match(parts, /<Answers view=\{view\} level=\{underLabel \? 5 : 4\} \/>/)
  assert.match(parts, /\{part\(layout\.tab\.id, true\)\}/)
  assert.match(parts, /<h4 className="flex items-baseline gap-2 font-semibold">/)
})
