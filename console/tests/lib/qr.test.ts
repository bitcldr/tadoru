import assert from "node:assert/strict"
import { test } from "node:test"

import { qrRows } from "../../lib/qr.ts"

// The tables of the QR standard for the level "M", versions 1 to 10: check bytes in a block, and blocks.
const CHECK_BYTES = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26]
const BLOCKS = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5]
const ALIGN = [[], [18], [22], [26], [30], [34], [22, 38], [24, 42], [26, 46], [28, 50]]

const MASKS: ((x: number, y: number) => boolean)[] = [
  (x, y) => (x + y) % 2 === 0,
  (_, y) => y % 2 === 0,
  (x) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
  (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
  (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
]

// Reads the text of a code as a phone does, but with no repair of errors. It is written from the standard and shares
// nothing with the package that makes the code.
function readQr(rows: boolean[][]): string {
  const size = rows.length
  const version = (size - 17) / 4
  const at = (x: number, y: number) => rows[y]?.[x] === true

  // The format bits next to the top left corner: two for the level, three for the mask.
  const format = [0, 1, 2, 3, 4].map((x) => at(x, 8) !== ([true, false, true, false, true][x] ?? false))
  assert.deepEqual(format.slice(0, 2), [false, false], "the level is M")
  const mask = MASKS[format.slice(2).reduce((sum, bit) => sum * 2 + Number(bit), 0)]
  assert.ok(mask)

  const centres = version > 1 ? [6, ...(ALIGN[version - 1] ?? [])] : []
  const inAlignment = (x: number, y: number) =>
    centres.some((cx) =>
      centres.some((cy) => {
        const corner = (cx === 6 && cy === 6) || (cx === 6 && cy === size - 7) || (cx === size - 7 && cy === 6)
        return !corner && Math.abs(x - cx) <= 2 && Math.abs(y - cy) <= 2
      }),
    )
  const fixed = (x: number, y: number) =>
    x === 6 ||
    y === 6 ||
    (x < 9 && y < 9) ||
    (x >= size - 8 && y < 9) ||
    (x < 9 && y >= size - 8) ||
    (version >= 7 && ((x >= size - 11 && y < 6) || (x < 6 && y >= size - 11))) ||
    inAlignment(x, y)

  // Two columns at a time from the right, up and then down.
  const bits: boolean[] = []
  let up = true
  for (let right = size - 1; right > 0; right -= 2) {
    if (right === 6) right = 5
    for (let step = 0; step < size; step++) {
      const y = up ? size - 1 - step : step
      for (const x of [right, right - 1]) if (!fixed(x, y)) bits.push(at(x, y) !== mask(x, y))
    }
    up = !up
  }
  const number = (from: boolean[]) => from.reduce((sum, bit) => sum * 2 + Number(bit), 0)
  const bytes = Array.from({ length: Math.floor(bits.length / 8) }, (_, i) => number(bits.slice(i * 8, i * 8 + 8)))

  // The blocks lie byte by byte between each other, and the last ones can be one byte longer.
  const blocks = BLOCKS[version - 1] ?? 0
  const data = bytes.length - blocks * (CHECK_BYTES[version - 1] ?? 0)
  const short = Math.floor(data / blocks)
  const long = data % blocks
  const parts: number[][] = Array.from({ length: blocks }, () => [])
  for (let i = 0; i < data; i++) {
    const block = i < short * blocks ? i % blocks : blocks - long + (i - short * blocks)
    parts[block]?.push(bytes[i] ?? 0)
  }
  const stream = parts.flat().flatMap((byte) => [7, 6, 5, 4, 3, 2, 1, 0].map((bit) => ((byte >> bit) & 1) === 1))
  assert.equal(number(stream.slice(0, 4)), 4, "the text is in bytes")
  const lengthBits = version < 10 ? 8 : 16
  const length = number(stream.slice(4, 4 + lengthBits))
  const text = Array.from({ length }, (_, i) =>
    number(stream.slice(4 + lengthBits + i * 8, 4 + lengthBits + i * 8 + 8)),
  )
  return new TextDecoder().decode(new Uint8Array(text))
}

const link = (name: string) => `otpauth://totp/Tadoru:${name}?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Tadoru`

test("the code holds the whole link, for a short and for a long user name", () => {
  for (const name of ["a", "alice", "a.long-name.of-a-person", "x".repeat(64), "%C3%A9".repeat(10)]) {
    assert.equal(readQr(qrRows(link(name))), link(name))
  }
})

test("the code has no light edge of its own", () => {
  const rows = qrRows(link("alice"))
  assert.deepEqual(rows[0]?.slice(0, 8), [true, true, true, true, true, true, true, false])
  assert.equal(
    rows.every((row) => row.length === rows.length),
    true,
  )
})
