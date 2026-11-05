import assert from "node:assert/strict"
import { test } from "node:test"

import { toAsciiName } from "../../lib/dns-name.ts"

const INVALID = { ok: false }

test("toAsciiName gives the A-label of a Unicode name", () => {
  assert.deepEqual(toAsciiName("bücher.example"), { ok: true, name: "xn--bcher-kva.example" })
})

test("toAsciiName keeps an ASCII name, in lower case and with no spaces around it", () => {
  assert.deepEqual(toAsciiName("example.com"), { ok: true, name: "example.com" })
  assert.deepEqual(toAsciiName("  Example.COM "), { ok: true, name: "example.com" })
  assert.deepEqual(toAsciiName("xn--bcher-kva.example"), { ok: true, name: "xn--bcher-kva.example" })
})

test("toAsciiName refuses an empty name", () => {
  assert.deepEqual(toAsciiName(""), INVALID)
  assert.deepEqual(toAsciiName("   "), INVALID)
})

test("toAsciiName keeps a label that starts with an underscore", () => {
  assert.deepEqual(toAsciiName("_dns.resolver.arpa"), { ok: true, name: "_dns.resolver.arpa" })
})

test("toAsciiName keeps a trailing dot", () => {
  assert.deepEqual(toAsciiName("example.com."), { ok: true, name: "example.com." })
  assert.deepEqual(toAsciiName("bücher.example."), { ok: true, name: "xn--bcher-kva.example." })
})

test("toAsciiName keeps the root as the root", () => {
  assert.deepEqual(toAsciiName("."), { ok: true, name: "." })
  assert.deepEqual(toAsciiName(" . "), { ok: true, name: "." })
})

// The URL API reads a host with a last label of digits only as an IPv4
// address: it refuses "example.123", and turns "0x7f.1" into "127.0.0.1".
// The helper refuses such a name, so it never reads a name that the user did
// not type.
test("toAsciiName refuses a last label that the URL API reads as a number", () => {
  assert.deepEqual(toAsciiName("example.123"), INVALID)
  assert.deepEqual(toAsciiName("example.123."), INVALID)
  assert.deepEqual(toAsciiName("0x7f.1"), INVALID)
  assert.deepEqual(toAsciiName("example.0x1f"), INVALID)
  assert.deepEqual(toAsciiName("192.0.2.1"), INVALID)
})

test("toAsciiName keeps a label of digits only that is not the last", () => {
  assert.deepEqual(toAsciiName("1.example.com"), { ok: true, name: "1.example.com" })
})

test("toAsciiName refuses a name that the URL API would cut or change", () => {
  for (const text of ["example.com/path", "a b.com", "user@example.com", "example.com:53", "ex%41.com", "[::1]"]) {
    assert.deepEqual(toAsciiName(text), INVALID, text)
  }
})

test("toAsciiName refuses an empty label and a label that is too long", () => {
  assert.deepEqual(toAsciiName("a..b"), INVALID)
  assert.deepEqual(toAsciiName(".example.com"), INVALID)
  assert.deepEqual(toAsciiName("example.com.."), INVALID)
  assert.deepEqual(toAsciiName(`${"a".repeat(64)}.com`), INVALID)
  assert.deepEqual(toAsciiName(`${"a".repeat(63)}.com`), { ok: true, name: `${"a".repeat(63)}.com` })
  const long = Array.from({ length: 5 }, () => "a".repeat(63)).join(".")
  assert.deepEqual(toAsciiName(long), INVALID)
})

test("toAsciiName keeps a name of 253 octets and refuses one of 254", () => {
  // Three labels of 63 and one of 61, with the dots: 3 * 64 + 61 = 253.
  const longest = [...Array.from({ length: 3 }, () => "a".repeat(63)), "a".repeat(61)].join(".")
  assert.equal(longest.length, 253)
  assert.deepEqual(toAsciiName(longest), { ok: true, name: longest })
  assert.deepEqual(toAsciiName(`${longest}.`), { ok: true, name: `${longest}.` })
  assert.deepEqual(toAsciiName(`a${longest}`), INVALID)
})
