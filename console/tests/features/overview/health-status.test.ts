// The status icon of the overview, beside its title, and its popup. The words
// come from healthSummary, a pure function. The tests run no browser, so the
// parts of the component come from the source.
import assert from "node:assert/strict"
import { existsSync, readFileSync } from "node:fs"
import { test } from "node:test"

import { type HealthProblem, healthSummary } from "../../../features/overview/health.ts"
import { english, ROOT } from "../../helpers.ts"

const sourceOf = (file: string) => readFileSync(`${ROOT}/${file}`, "utf8")
const STATUS = "features/overview/health-status.tsx"

const degraded: HealthProblem = { key: "overview.health.discovery", level: "degraded", values: {} }
const failing: HealthProblem = { key: "overview.health.dnssec", level: "failing", values: {} }

test("healthSummary says all systems normal with no problem", () => {
  assert.deepEqual(healthSummary([]), { key: "overview.health.normal", values: {} })
})

test("healthSummary counts the problems that need attention", () => {
  assert.deepEqual(healthSummary([degraded]), { key: "overview.health.degraded", values: { count: 1 } })
  assert.deepEqual(healthSummary([degraded, degraded]), { key: "overview.health.degraded", values: { count: 2 } })
})

test("healthSummary counts the parts that fail, not the problems that need attention", () => {
  assert.deepEqual(healthSummary([degraded, failing]), { key: "overview.health.failing", values: { count: 1 } })
  assert.deepEqual(healthSummary([failing, degraded, failing]), {
    key: "overview.health.failing",
    values: { count: 2 },
  })
})

test("the summary of a failing state has a form for one part and for more", () => {
  assert.equal(english("overview.health.failing_one"), "{{count, number}} part of the server fails")
  assert.equal(english("overview.health.failing"), "{{count, number}} parts of the server fail")
})

test("each summary, the loading line and the unknown state have words", () => {
  for (const key of [
    "overview.health.normal",
    "overview.health.degraded_one",
    "overview.health.degraded",
    "overview.health.failing_one",
    "overview.health.failing",
    "overview.health.loading",
    "overview.health.unknown",
    "overview.health.label",
  ]) {
    assert.equal(typeof english(key), "string", key)
  }
})

test("each level has an icon of its own shape and its state color", () => {
  const source = sourceOf(STATUS)
  assert.match(source, /normal: \{ icon: RiCheckboxCircleLine, color: "text-pine" \}/)
  assert.match(source, /degraded: \{ icon: RiErrorWarningLine, color: "text-ochre" \}/)
  assert.match(source, /failing: \{ icon: RiCloseCircleLine, color: "text-crimson" \}/)
})

test("a tap, a click, Enter, Space and a resting pointer open the popup", () => {
  const source = sourceOf(STATUS)
  assert.match(source, /<PopoverTrigger\s+openOnHover\b/)
  assert.match(source, /render=\{\s*<Button\b[^>]*aria-label=\{t\("overview\.health\.label", \{ summary: title \}\)\}/)
})

test("the popup is named by its title, and fits a screen of 360 px", () => {
  const source = sourceOf(STATUS)
  assert.match(source, /<PopoverTitle\b[^>]*>\s*\{title\}\s*<\/PopoverTitle>/)
  assert.match(source, /max-w-\(--available-width\)/)
})

test("the popup lists the problems with their links, and since when the server runs", () => {
  const source = sourceOf(STATUS)
  assert.match(source, /problems\.map\(/)
  assert.match(source, /<NavLink\s+to=\{problem\.href\}/)
  // A problem that names a setting opens the settings page at it (ADR-064).
  assert.match(source, /search=\{problem\.setting === undefined \? undefined : \{ setting: problem\.setting \}\}/)
  assert.match(source, /runningPhrase\(read\.info, read\.readAt\)/)
})

test("before the first read the icon is a gray circle, and a failed first read is a red question mark", () => {
  const source = sourceOf(STATUS)
  assert.match(source, /<LiveLine text=\{t\("overview\.health\.loading"\)\} \/>/)
  assert.match(source, /icon: RiQuestionLine,\s*color: "text-crimson",\s*title: t\("overview\.health\.unknown"\),/)
  assert.match(source, /<PanelFailure problem=\{panel\.problem\} \{\.\.\.retry\} \/>/)
})

// The live line is the second child in the loading state and in the others,
// so it stays in the page, and a screen reader hears the change to a failure.
test("a screen reader hears a first read that fails, in a polite live line by the icon", () => {
  const source = sourceOf(STATUS)
  assert.match(source, /<span role="status" className="sr-only">/)
  assert.match(source, /<StatusPopup \{\.\.\.popup\} \/>\s*<LiveLine text=\{popup\.failed \? popup\.title : ""\} \/>/)
})

test("after a Try again that works, the focus goes to the title of the open popup", () => {
  const source = sourceOf(STATUS)
  assert.match(source, /<Popover open=\{open\} onOpenChange=\{setOpen\}>/)
  assert.match(source, /if \(wasFailed\.current && !failed && open\) titleRef\.current\?\.focus\(\)/)
  assert.match(source, /<PopoverTitle ref=\{titleRef\} tabIndex=\{-1\}/)
  // One StatusPopup for the failure and the answer, so the popup stays open.
  assert.equal(source.match(/<StatusPopup\b/g)?.length, 1)
})

test("the status icon takes the place of the health line, beside the title of the page", () => {
  assert.equal(existsSync(`${ROOT}/features/overview/health-line.tsx`), false)
  const page = sourceOf("features/overview/page.tsx")
  assert.doesNotMatch(page, /HealthLine/)
  assert.match(page, /<h1[^>]*>\{t\("nav\.overview"\)\}<\/h1>\s*<HealthStatus panel=\{health\} retry=\{retry\} \/>/)
})

// Decision 241: each problem has a second line, in the muted color under it, that says what it
// means and what to do. The words of the server, where they come, sit between the two, with a
// line at their left. A popup with many problems scrolls inside, so none is cut off.
test("each problem of the popup has its line of help under it, after the words of the server", () => {
  const source = sourceOf(STATUS)
  const help = source.indexOf("{t(problemHelp(problem).key, problemHelp(problem).values)}")
  const detail = source.indexOf('border-l-2 pl-2">{problem.detail}')
  assert.ok(help > 0, "the popup shows no line of help")
  assert.ok(detail > 0 && detail < help, "the words of the server do not come before the line of help")
  assert.match(
    source,
    /className="max-h-\(--available-height\) w-80 max-w-\(--available-width\) gap-3 overflow-y-auto p-3"/,
  )
})
