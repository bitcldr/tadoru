// The console draws two weights: 600 for a heading and 400 for the rest
// (03-design-system.md, "Type"). The maintainer chose on 2026-11-04 that the
// code of the console never gives text the weight 500, and that the parts of
// components/ui keep the weight that shadcn ships. These tests read the
// source, because the tests run no browser.
import assert from "node:assert/strict"
import { readdirSync, readFileSync } from "node:fs"
import { relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

// The weight 500 as a class of Tailwind, by its name or by its number, as an
// arbitrary property, as the variable of the theme, as CSS, and as a style of
// React.
const MEDIUM = [
  /\bfont-(medium|\[500\])(?![\w-])/,
  /\[font-weight:\s*500\]/,
  /\bfont-weight-medium\b/,
  /\bfont-weight:\s*500\b/,
  /\bfontWeight:\s*["']?500\b/,
]

const mediumIn = (line: string) => MEDIUM.some((pattern) => pattern.test(line))

// The files of components/ui are the CLI's, and some of them give 500.
// app/fonts.css names the range of weights of the font files, 200 to 800.
const SKIPPED = ["components/ui/", "app/fonts.css"]

// Until the panels of the overview land, each of these files keeps one line
// with the weight 500. This list is temporary: an entry goes when its file
// takes 400 or 600, and the test fails until it goes.
const WAITING: Readonly<Record<string, number>> = {
  "features/overview/queries-chart.tsx": 1,
  "features/overview/donut.tsx": 1,
}

function checkedFiles(): string[] {
  const code = sourceFiles()
    .map((path) => relative(ROOT, path))
    .filter((file) => /\.tsx?$/.test(file))
  const styles = readdirSync(`${ROOT}/app`, { recursive: true, encoding: "utf8" })
    .filter((name) => name.endsWith(".css"))
    .map((name) => `app/${name}`)
  return [...code, ...styles].filter((file) => !SKIPPED.some((skipped) => file.startsWith(skipped)))
}

const linesOf = (file: string) => readFileSync(`${ROOT}/${file}`, "utf8").split("\n")

test("no source file and no style sheet gives text the weight 500", () => {
  const files = checkedFiles()
  assert.ok(
    files.some((file) => file.endsWith(".css")),
    "the test found no style sheet",
  )
  for (const file of files) {
    if (file in WAITING) continue
    linesOf(file).forEach((line, index) => {
      assert.ok(!mediumIn(line), `${file}:${index + 1} gives the weight 500`)
    })
  }
})

test("each file of the overview that waits keeps exactly its lines with the weight 500", () => {
  for (const [file, count] of Object.entries(WAITING)) {
    const found = linesOf(file).filter(mediumIn).length
    assert.equal(found, count, `${file} has ${found} lines with the weight 500; update WAITING`)
  }
})

test("the check finds each way to write the weight 500", () => {
  for (const line of [
    'className="text-sm font-medium"',
    'className="max-md:font-medium"',
    'className="font-[500]"',
    'className="[font-weight:500]"',
    "font-weight: 500;",
    "font-weight: var(--font-weight-medium);",
    "style={{ fontWeight: 500 }}",
    'style={{ fontWeight: "500" }}',
  ]) {
    assert.ok(mediumIn(line), line)
  }
  for (const line of ['className="font-normal font-semibold"', "font-weight: 600;", "font-weight: 200 800;"]) {
    assert.ok(!mediumIn(line), line)
  }
})

// A part of components/ui keeps the weight of shadcn, so the console sets no
// weight on it. A title of a dialog, a sheet, a drawer or a popover is a
// heading, so it sets 600 (tests/components/labels.test.ts).
const WEIGHT = /\bfont-(thin|extralight|light|normal|medium|semibold|bold|extrabold|black|\[\d+\])(?![\w-])/
const TITLES = new Set(["AlertDialogTitle", "DialogTitle", "DrawerTitle", "SheetTitle", "PopoverTitle"])
const UI_IMPORT = /import\s*(?:type\s*)?\{([^}]*)\}\s*from\s*"@\/components\/ui\/[^"]+"/g

// The names that a file imports from components/ui.
function uiParts(source: string): string[] {
  return [...source.matchAll(UI_IMPORT)].flatMap((match) =>
    (match[1] ?? "")
      .split(",")
      .map(
        (name) =>
          name
            .trim()
            .split(/\s+as\s+/)
            .pop() ?? "",
      )
      .filter((name) => /^[A-Z]/.test(name)),
  )
}

test("the console sets no weight on a part of components/ui, except a title", () => {
  const files = checkedFiles().filter((file) => file.endsWith(".tsx"))
  for (const file of files) {
    const source = readFileSync(`${ROOT}/${file}`, "utf8")
    for (const part of uiParts(source)) {
      if (TITLES.has(part)) continue
      // The opening tag, with its props. A prop in braces can hold ">".
      const tag = new RegExp(`<${part}\\b((?:[^>{]|\\{[^}]*\\})*)>`, "g")
      for (const match of source.matchAll(tag)) {
        assert.doesNotMatch(match[1] ?? "", WEIGHT, `${file}: <${part}> sets a weight`)
      }
    }
  }
})

test("the check of the parts finds a weight in a multi-line tag", () => {
  const source = 'import { Label } from "@/components/ui/label"\n<Label\n  htmlFor={id}\n  className="font-normal"\n>'
  assert.deepEqual(uiParts(source), ["Label"])
  assert.match(/<Label\b((?:[^>{]|\{[^}]*\})*)>/.exec(source)?.[1] ?? "", WEIGHT)
})

// A problem title is a heading only while its detail shows under it. With
// no detail, it is one line of body text (03-design-system.md, "Type").
test("a problem title has the weight 600 only while its detail shows", () => {
  const states = readFileSync(`${ROOT}/components/feedback/states.tsx`, "utf8")
  const failure =
    /<p className=\{detail \? "text-crimson font-semibold" : "text-crimson"\}>\{title\}<\/p>\s*\{detail \?/g
  assert.equal(states.match(failure)?.length, 2, "Failure and ProblemLines do not tie the weight to the detail")
  assert.doesNotMatch(states, /className="text-crimson font-semibold">/)
  const review = readFileSync(`${ROOT}/features/zones/records-review.tsx`, "utf8")
  assert.match(review, /const shown = detail && detail\.toLowerCase\(\) !== title\.toLowerCase\(\) \? detail : null/)
  assert.match(
    review,
    /<p className=\{shown \? "text-crimson font-semibold" : "text-crimson"\}>\{title\}<\/p>\s*\{shown \? <p className="text-muted-foreground break-words">\{shown\}<\/p> : null\}/,
  )
})
