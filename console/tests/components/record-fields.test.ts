// A phone keyboard must not change base64 or a network as the user types:
// a capital letter changes the bytes of base64, and a correction breaks an
// address. So these text boxes turn capitals and corrections off.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { ROOT } from "../helpers.ts"

const SOURCE = readFileSync(join(ROOT, "components", "zones", "record-fields.tsx"), "utf8")

// The text box that follows the mark, from its tag to its end.
function textBox(mark: string): string {
  const start = SOURCE.indexOf(mark)
  assert.ok(start >= 0, mark)
  const tag = SOURCE.slice(start).search(/<(Input|Textarea)\b/)
  const box = SOURCE.slice(start + tag)
  return box.slice(0, box.indexOf("/>"))
}

test("the text box of hex and base64 and the network of APL turn capitals and corrections off", () => {
  for (const mark of ["function HexInput", 't("zones.fields.network"']) {
    const box = textBox(mark)
    assert.match(box, /autoCapitalize="off"/, mark)
    assert.match(box, /autoCorrect="off"/, mark)
  }
})
