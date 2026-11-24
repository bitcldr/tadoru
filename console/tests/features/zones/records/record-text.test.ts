import assert from "node:assert/strict"
import { test } from "node:test"

import { dataWords, quoted, splitString, stringBytes } from "../../../../features/zones/records/record-text.ts"

test("dataWords splits data into words and keeps the raw text of each", () => {
  const words = dataWords('10  mail.home.arpa. "v=spf1 -all" first\\.last.home.arpa.')
  assert.deepEqual(
    words?.map((word) => [word.raw, word.quoted, word.text]),
    [
      ["10", false, "10"],
      ["mail.home.arpa.", false, "mail.home.arpa."],
      ['"v=spf1 -all"', true, "v=spf1 -all"],
      ["first\\.last.home.arpa.", false, "first.last.home.arpa."],
    ],
  )
  assert.deepEqual(dataWords("   "), [])
})

test("dataWords reads the escapes of a quoted string", () => {
  assert.deepEqual(
    dataWords('"say \\"hi\\"" "a\\\\b" "a\\009b" "caf\\195\\169" ""')?.map((word) => word.text),
    ['say "hi"', "a\\b", "a\tb", "café", ""],
  )
})

test("dataWords gives null for a quote that does not close, a backslash at the end and a byte past 255", () => {
  assert.equal(dataWords('"open'), null)
  assert.equal(dataWords("word\\"), null)
  assert.equal(dataWords('"\\256"'), null)
})

test("dataWords splits only where the server does", () => {
  assert.deepEqual(
    dataWords("a\u00a0b c\td\ne")?.map((word) => word.text),
    ["a\u00a0b", "c", "d", "e"],
  )
  assert.deepEqual(dataWords("a\u3000b\u2028c\u000bd")?.length, 1)
})

test("dataWords gives null where the server refuses or reads the words in another way", () => {
  assert.equal(dataWords('"a""b"'), null)
  assert.equal(dataWords('"a"b'), null)
  assert.equal(dataWords('a"b"'), null)
  assert.equal(dataWords('"\\12a"'), null)
  assert.equal(dataWords("\\1"), null)
  assert.deepEqual(dataWords('"a" "b"')?.length, 2)
})

test("a word whose bytes are not UTF-8 has no text", () => {
  const words = dataWords('"\\255\\254" ok')
  assert.equal(words?.[0]?.text, null)
  assert.equal(words?.[1]?.text, "ok")
})

test("quoted writes a string as the server does", () => {
  assert.equal(quoted("v=spf1"), '"v=spf1"')
  assert.equal(quoted("v=spf1 -all"), '"v=spf1 -all"')
  assert.equal(quoted('say "hi"'), '"say \\"hi\\""')
  assert.equal(quoted("a\\b"), '"a\\\\b"')
  assert.equal(quoted("a\tb"), '"a\\009b"')
  assert.equal(quoted("café"), '"caf\\195\\169"')
  assert.equal(quoted(""), '""')
  assert.equal(quoted("~\u007f"), '"~\\127"')
})

test("dataWords reads back each string that quoted writes", () => {
  const strings = ["v=spf1", "v=spf1 -all", 'say "hi"', "a\\b", "a\tb", "café", "", "a😀b"]
  assert.deepEqual(
    dataWords(strings.map(quoted).join(" "))?.map((word) => word.text),
    strings,
  )
})

test("stringBytes counts the UTF-8 bytes of a string", () => {
  assert.equal(stringBytes(""), 0)
  assert.equal(stringBytes("v=spf1 -all"), 11)
  assert.equal(stringBytes("é"), 2)
  assert.equal(stringBytes("€"), 3)
  assert.equal(stringBytes("😀"), 4)
})

test("splitString gives strings of 255 bytes at most and cuts no character in two", () => {
  assert.deepEqual(splitString("short"), ["short"])
  assert.deepEqual(splitString(""), [""])
  const ascii = "a".repeat(600)
  assert.deepEqual(
    splitString(ascii).map((part) => part.length),
    [255, 255, 90],
  )
  // 254 bytes of ASCII and then a character of two bytes: the character
  // goes whole to the second string.
  const mixed = `${"a".repeat(254)}é${"b".repeat(10)}`
  assert.deepEqual(splitString(mixed), ["a".repeat(254), `é${"b".repeat(10)}`])
  const emoji = "😀".repeat(100)
  const parts = splitString(emoji)
  assert.deepEqual(parts.map(stringBytes), [252, 148])
  assert.equal(parts.join(""), emoji)
})

test("dataWords with the reading of SVCB pairs a key and its quoted value", () => {
  assert.deepEqual(
    dataWords('1 . key9="a b\\"c" key10=\\\\="d" e\\"f', true)?.map((word) => [
      word.raw,
      word.quoted,
      word.paired,
      word.text,
    ]),
    [
      ["1", false, false, "1"],
      [".", false, false, "."],
      ['key9="a b\\"c"', false, true, 'key9=a b"c'],
      ['key10=\\\\="d"', false, true, "key10=\\=d"],
      ['e\\"f', false, false, 'e"f'],
    ],
  )
  // An escaped "=", a quote that does not close, and a word right after.
  assert.equal(dataWords('key9\\="a"', true), null)
  assert.equal(dataWords('key9="a', true), null)
  assert.equal(dataWords('key9="a"b', true), null)
  assert.equal(dataWords('a"b"', true), null)
})
