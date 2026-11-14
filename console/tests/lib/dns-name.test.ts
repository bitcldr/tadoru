import assert from "node:assert/strict"
import { test } from "node:test"

import { nameLabels, toAsciiName } from "../../lib/dns-name.ts"

const INVALID = { ok: false }

// The labels of a name, as nameLabels gives them.
const labels = (...names: string[]) => ({ ok: true, labels: names })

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

// The server writes a name in the text form of RFC 1035 section 5.1: a dot
// inside a label as `\.`, a backslash as `\\`, and a byte outside printable
// ASCII as `\DDD`. So a split on every dot reads such a name wrong, and
// nameLabels reads its labels instead (the maintainer, 2026-11-13).
test("nameLabels gives the labels of a name, with or without the trailing dot", () => {
  assert.deepEqual(nameLabels("www.example.com."), labels("www", "example", "com"))
  assert.deepEqual(nameLabels("example.com"), labels("example", "com"))
  assert.deepEqual(nameLabels("com."), labels("com"))
})

test("nameLabels gives no label for the root", () => {
  assert.deepEqual(nameLabels("."), labels())
})

test("nameLabels keeps a dot, a backslash and a byte escape inside the label that holds it", () => {
  assert.deepEqual(nameLabels("a\\.b.com."), labels("a\\.b", "com"))
  assert.deepEqual(nameLabels("a\\\\b.com."), labels("a\\\\b", "com"))
  assert.deepEqual(nameLabels("a\\032b.example."), labels("a\\032b", "example"))
  assert.deepEqual(nameLabels("\\..com."), labels("\\.", "com"))
  assert.deepEqual(nameLabels("\\046\\092."), labels("\\046\\092"))
})

// An escape of a character that is not a digit is that character, so `\q` is
// the letter `q`. The server never writes one, and the label keeps the text
// as it came, so the name of a crumb reads back as the same name.
test("nameLabels keeps an escape of any other character as it came", () => {
  assert.deepEqual(nameLabels("a\\qb.example."), labels("a\\qb", "example"))
})

test("nameLabels refuses an empty name and an empty label, the root aside", () => {
  for (const text of ["", "a..com.", ".com.", "example.com..", ".."]) {
    assert.deepEqual(nameLabels(text), INVALID, text)
  }
})

test("nameLabels refuses a backslash with nothing after it", () => {
  assert.deepEqual(nameLabels("ab\\"), INVALID)
  assert.deepEqual(nameLabels("a\\.b.com.\\"), INVALID)
})

test("nameLabels refuses a byte escape that is not three digits or is over 255", () => {
  for (const text of ["a\\1.com.", "a\\12.com.", "a\\1x2.com.", "a\\256.com.", "a\\12"]) {
    assert.deepEqual(nameLabels(text), INVALID, text)
  }
  assert.deepEqual(nameLabels("a\\255.com."), labels("a\\255", "com"))
})

// A label holds 63 octets of the wire form. An escape is one octet, however
// many characters it takes in the text.
test("nameLabels counts a label in the octets of the wire form, not the characters of the text", () => {
  const dots = "\\.".repeat(63)
  assert.deepEqual(nameLabels(`${dots}.`), labels(dots))
  assert.deepEqual(nameLabels(`${"\\.".repeat(64)}.`), INVALID)
  // A byte escape takes four characters and one octet, so 63 of them are a
  // label of 252 characters that holds.
  const bytes = "\\032".repeat(63)
  assert.equal(bytes.length, 252)
  assert.deepEqual(nameLabels(`${bytes}.`), labels(bytes))
  assert.deepEqual(nameLabels(`${"\\032".repeat(64)}.`), INVALID)
  assert.deepEqual(nameLabels(`${"a".repeat(63)}.com.`), labels("a".repeat(63), "com"))
  assert.deepEqual(nameLabels(`${"a".repeat(64)}.com.`), INVALID)
})

// A name holds 255 octets of the wire form: one for the length of each
// label, its octets, and one for the root. So 127 labels of one octet each
// make the longest name of one-octet labels.
test("nameLabels counts a name in the octets of the wire form", () => {
  const escaped = (count: number) => `${Array.from({ length: count }, () => "\\.").join(".")}.`
  assert.ok(nameLabels(escaped(127)).ok)
  assert.deepEqual(nameLabels(escaped(128)), INVALID)
  // Three labels of 63 and one of 61 make the longest name: 1 + 4 octets of
  // length + 250 octets of labels. A fourth label of 63 is two octets too
  // many.
  const longest = [...Array.from({ length: 3 }, () => "a".repeat(63)), "a".repeat(61)].join(".")
  assert.equal(longest.length, 253)
  assert.ok(nameLabels(`${longest}.`).ok)
  assert.deepEqual(nameLabels(`${Array.from({ length: 4 }, () => "a".repeat(63)).join(".")}.`), INVALID)
})
