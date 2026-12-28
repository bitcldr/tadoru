import assert from "node:assert/strict"

import { render } from "@testing-library/react"
import { test } from "vitest"

import { QrCode } from "@/components/feedback/qr-code"

test("a QR code draws each dark module once, with a light edge of four around it", () => {
  const rows = [
    [true, true, false],
    [false, true, true],
    [true, false, true],
  ]
  const { container } = render(<QrCode rows={rows} label="The code" />)
  const html = container.innerHTML
  assert.equal(html.includes('viewBox="0 0 11 11"'), true)
  assert.equal(html.includes("style="), false)
  assert.equal(container.querySelector("path")?.getAttribute("d"), "M4 4h2v1h-2zM5 5h2v1h-2zM4 6h1v1h-1zM6 6h1v1h-1z")
  assert.equal(container.querySelector("svg")?.getAttribute("aria-label"), "The code")
})
