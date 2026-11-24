// A phone keyboard must not change base64 or a network as the user types: a capital letter changes
// the bytes of base64, and a correction breaks an address. So the text box of hex and base64 of
// features/zones/fields/parts.tsx and the network of APL of apl.tsx turn capitals, corrections and
// the spelling check off. Rendered; each assert compares a text.
import assert from "node:assert/strict"

import { render, screen } from "@testing-library/react"
import { test } from "vitest"

import { AplFields } from "@/features/zones/records/fields/apl"
import { HexInput } from "@/features/zones/records/fields/parts"

// The attributes of a text box that a phone keyboard reads.
const keyboardOf = (box: HTMLElement) =>
  ["autocapitalize", "autocorrect", "spellcheck"].map((name) => `${name}=${box.getAttribute(name)}`)
const OFF = ["autocapitalize=off", "autocorrect=off", "spellcheck=false"]

test("the text box of hex and base64 turns capitals, corrections and the spelling check off", () => {
  render(
    <HexInput field="form.key" label="Public key" help="Base64." value="" onChange={() => undefined} error={null} />,
  )
  assert.deepEqual(keyboardOf(screen.getByRole("textbox", { name: "Public key" })), OFF)
})

test("the network of each row of APL turns capitals, corrections and the spelling check off", () => {
  render(
    <AplFields
      form={{
        type: "APL",
        networks: [
          { network: "192.0.2.0/24", leaveOut: false },
          { network: "2001:db8::/32", leaveOut: true },
        ],
      }}
      errors={{}}
      onChange={() => undefined}
    />,
  )
  for (const name of ["Network 1", "Network 2"]) {
    assert.deepEqual(keyboardOf(screen.getByRole("textbox", { name })), OFF, name)
  }
})
