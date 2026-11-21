// The dim behind the search box has no blur (decision 264). The overlay of the
// dialog primitive blurs, and a rule of app/globals.css outside the layers turns
// the blur off. The test reads the style sheet, which happy-dom does not apply.
// The rendered tests of the box are in tests/components/shell/search-box.test.tsx.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { ROOT } from "../helpers.ts"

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
  // The overlay of the primitive blurs, so a rule outside the layers turns the blur off.
  const css = readFileSync(`${ROOT}/app/globals.css`, "utf8")
  const rule = outsideLayers(css).match(/\[data-slot="dialog-overlay"\]\s*\{([^}]*)\}/)?.[1]
  assert.ok(rule !== undefined, "no rule of the dialog overlay outside the layers")
  assert.match(rule, /backdrop-filter:\s*none/)
  // The test reads the layers: the theme of the base layer is not outside them.
  assert.doesNotMatch(outsideLayers("@layer base { a { color: red } } b { color: blue }"), /color: red/)
})
