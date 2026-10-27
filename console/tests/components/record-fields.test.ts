// A phone keyboard must not change base64 or a network as the user types:
// a capital letter changes the bytes of base64, and a correction breaks an
// address. So these text boxes turn capitals and corrections off.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { ROOT } from "../helpers.ts"

const FIELDS = join(ROOT, "components", "zones", "fields")

// The text box that follows the mark in the file, from its tag to its end.
function textBox(file: string, mark: string): string {
  const source = readFileSync(join(FIELDS, file), "utf8")
  const start = source.indexOf(mark)
  assert.ok(start >= 0, mark)
  const tag = source.slice(start).search(/<(Input|Textarea)\b/)
  const box = source.slice(start + tag)
  return box.slice(0, box.indexOf("/>"))
}

test("the text box of hex and base64 and the network of APL turn capitals and corrections off", () => {
  const boxes: [string, string][] = [
    ["parts.tsx", "function HexInput"],
    ["apl.tsx", 't("zones.fields.network"'],
  ]
  for (const [file, mark] of boxes) {
    const box = textBox(file, mark)
    assert.match(box, /autoCapitalize="off"/, mark)
    assert.match(box, /autoCorrect="off"/, mark)
  }
})
