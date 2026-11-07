// The look of the search box (decision 323): the frame, the field of the
// input, the result with the highlight, the icon of each kind and the footer.
// The tests run no browser, so the classes come from the source. The design
// is in docs/01-foundation/09-search.md, under "The box".
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { ROOT } from "../helpers.ts"

const SOURCE = readFileSync(`${ROOT}/components/shell/search-box.tsx`, "utf8")

// The class list of the first element in the source that matches the start.
function classesAfter(start: RegExp): string[] {
  const at = SOURCE.search(start)
  assert.ok(at >= 0, `no ${start} in the box`)
  const found = SOURCE.slice(at).match(/className="([^"]*)"/)?.[1]
  assert.ok(found !== undefined, `no className after ${start}`)
  return found.split(" ")
}

function assertClasses(start: RegExp, wanted: string[]) {
  const classes = classesAfter(start)
  for (const name of wanted) assert.ok(classes.includes(name), `${start} has no ${name}: ${classes.join(" ")}`)
}

test("the panel sits in a thick gray frame with a large soft shadow", () => {
  // The frame is darker than the panel in the light theme, a step darker than border so it
  // stands apart from the dim page, and lighter than the panel in the dark theme.
  assertClasses(/<DialogContent/, [
    "bg-[color-mix(in_oklch,var(--border),var(--foreground)_8%)]",
    "dark:bg-muted",
    "p-1.5",
    "rounded-2xl",
    "shadow-2xl",
  ])
  assertClasses(/<DialogTitle/, ["sr-only"])
  assertClasses(/<div\s+onMouseDown=\{keepFocusOnSelf\}/, ["bg-popover", "overflow-hidden", "rounded-xl", "ring-1"])
})

// The rules of a style sheet that sit outside each block of @layer, with no comment.
function outsideLayers(css: string): string {
  const plain = css.replace(/\/\*[\s\S]*?\*\//g, "")
  let depth = 0
  let layer = -1
  let out = ""
  for (let i = 0; i < plain.length; i++) {
    const char = plain[i]
    if (char === "{") {
      if (layer < 0 && /@layer[^;{}]*$/.test(plain.slice(0, i))) layer = depth
      depth++
    }
    if (layer < 0) out += char
    if (char === "}") {
      depth--
      if (depth === layer) layer = -1
    }
  }
  return out
}

test("the dim behind the box has no blur (decision 264)", () => {
  assert.doesNotMatch(SOURCE, /backdrop-blur/)
  // The overlay of the primitive blurs, so a rule outside the layers turns the blur off.
  const css = readFileSync(`${ROOT}/app/globals.css`, "utf8")
  const rule = outsideLayers(css).match(/\[data-slot="dialog-overlay"\]\s*\{([^}]*)\}/)?.[1]
  assert.ok(rule !== undefined, "no rule of the dialog overlay outside the layers")
  assert.match(rule, /backdrop-filter:\s*none/)
  // The test reads the layers: the theme of the base layer is not outside them.
  assert.doesNotMatch(outsideLayers("@layer base { a { color: red } } b { color: blue }"), /color: red/)
})

test("a press on the frame, the margins, the footer or a line keeps the focus in the input", () => {
  // The frame and the panel keep the focus only for a press on themselves, so the input
  // and the close button inside them act as they do.
  assert.match(
    SOURCE,
    /function keepFocusOnSelf\(event: MouseEvent\) \{\s*if \(event\.target === event\.currentTarget\) event\.preventDefault\(\)/,
  )
  assert.match(SOURCE, /function keepFocus\(event: MouseEvent\) \{\s*event\.preventDefault\(\)/)
  assert.match(SOURCE, /onMouseDown=\{keepFocusOnSelf\}\s+className="[^"]*rounded-2xl/)
  assert.match(SOURCE, /<div\s+onMouseDown=\{keepFocusOnSelf\}\s+className="bg-popover/)
  assert.match(SOURCE, /<ComboboxEmpty onMouseDown=\{keepFocus\}/)
  assert.match(SOURCE, /<ComboboxList[^>]*onMouseDown=\{keepFocus\}/)
  assert.match(SOURCE, /role="status"\s+onMouseDown=\{keepFocus\}/)
  assert.match(SOURCE, /aria-hidden="true"\s+onMouseDown=\{keepFocus\}\s+className="bg-muted\/50/)
})

test("the input has a field of its own, with no ring", () => {
  assertClasses(/<ComboboxInput/, [
    "bg-muted/60",
    "h-10",
    "rounded-lg",
    "m-2",
    "has-[[data-slot=input-group-control]:focus-visible]:ring-0",
    "has-[[data-slot=input-group-control]:focus-visible]:border-input",
  ])
})

test("the result with the highlight has a thin border on its gray, and each result has room", () => {
  assertClasses(/<ComboboxItem/, [
    "rounded-lg",
    "border",
    "border-transparent",
    "data-highlighted:border-border",
    "px-3",
    "py-2.5",
  ])
  // The gray of the highlight is the accent of the primitive.
  const primitive = readFileSync(`${ROOT}/components/ui/combobox.tsx`, "utf8")
  assert.match(primitive, /data-highlighted:bg-accent/)
})

test("each result starts with the icon of its kind", () => {
  const icons = SOURCE.match(/const KIND_ICONS = \{([^}]*)\}/)?.[1] ?? ""
  assert.match(icons, /page: RiArrowRightLine,/)
  assert.match(icons, /tab: RiArrowRightLine,/)
  assert.match(icons, /setting: RiSettings3Line,/)
  assert.match(icons, /zone: PAGE_ICONS\["\/zones\/"\],/)
  assert.match(SOURCE, /const Icon = KIND_ICONS\[place\.kind\]/)
})

test("the footer says what Enter does for the result with the highlight, and that Escape closes", () => {
  assertClasses(/aria-hidden="true"\s+onMouseDown=\{keepFocus\}\s+className="bg-muted\/50/, [
    "bg-muted/50",
    "border-t",
    "h-9",
    "text-xs",
  ])
  assert.match(
    SOURCE,
    /<RiCornerDownLeftLine className="size-3" \/>\s*<\/kbd>\s*<span>\{t\(enterKey\(active\.kind\)\)\}<\/span>/,
  )
  assert.match(SOURCE, /<kbd className=\{cn\(KEY_CAP, "ml-auto"\)\}>\{t\("searchBox\.escape"\)\}<\/kbd>/)
  assert.match(SOURCE, /<span>\{t\("searchBox\.escapeHint"\)\}<\/span>/)
  // The footer does not repeat the name of the close button.
  assert.equal(SOURCE.split('t("searchBox.close")').length - 1, 1)
  // The footer goes with the results, and its words with the highlight.
  assert.match(SOURCE, /\{groups\.length === 0 \? null : \(/)
  assert.match(SOURCE, /\{active === null \? null : \(/)
  assert.match(SOURCE, /onItemHighlighted=\{\(place: Place \| undefined\) => setActive\(place \?\? null\)\}/)
})
