import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { fileSize, fileText, fileTooLarge, fileValues } from "../../lib/file-text.ts"
import { english, wordsTable } from "../helpers.ts"

const MAX = 4 * 1024 * 1024

test("fileTooLarge stops at the bound and one byte over it", () => {
  assert.equal(fileTooLarge(MAX, MAX), false)
  assert.equal(fileTooLarge(MAX + 1, MAX), true)
})

test("fileText reads UTF-8, drops a byte order mark and refuses other bytes", async () => {
  const text = 'home.arpa. 3600 IN SOA ns. host. 1 2 3 4 5\nnom 1 IN TXT "é"\n'
  assert.deepEqual(await fileText(new File([text], "a.zone"), MAX), { ok: true, text })
  const marked = new File([new Uint8Array([0xef, 0xbb, 0xbf]), "a"], "a.zone")
  assert.deepEqual(await fileText(marked, MAX), { ok: true, text: "a" })
  const utf16 = new File([new Uint8Array([0xff, 0xfe, 0x61, 0x00, 0xe9, 0xd8])], "a.zone")
  assert.deepEqual(await fileText(utf16, MAX), { ok: false, error: "notText" })
})

test("fileText gives unread where the browser cannot read the file", async () => {
  const moved = { size: 10, arrayBuffer: () => Promise.reject(new Error("NotReadableError")) }
  assert.deepEqual(await fileText(moved, MAX), { ok: false, error: "unread" })
})

test("fileText refuses in order: no file, too large, then the read", async () => {
  assert.deepEqual(await fileText(null, MAX), { ok: false, error: "needed" })
  const big = { size: MAX + 1, arrayBuffer: () => Promise.reject(new Error("never read")) }
  assert.deepEqual(await fileText(big, MAX), { ok: false, error: "tooLarge" })
  const atBound = new File([new Uint8Array(MAX).fill(0x61)], "a.txt")
  assert.equal((await fileText(atBound, MAX)).ok, true)
})

test("fileSize gives B under 1 KiB, KiB under 1 MiB and MiB over it", () => {
  assert.equal(fileSize(12 * 1024, "en"), "12 KiB")
  assert.equal(fileSize(1536, "en"), "1.5 KiB")
  assert.equal(fileSize(0, "en"), "0 B")
  assert.equal(fileSize(6, "en"), "6 B")
  assert.equal(fileSize(1023, "en"), "1,023 B")
  assert.equal(fileSize(1024 * 1024 - 1, "en"), "1 MiB")
  assert.equal(fileSize(Math.round(20.3 * 1024 * 1024), "en"), "20.3 MiB")
})

test("fileSize rounds up for the line of a file over the bound", () => {
  const limit = 16 * 1024 * 1024
  assert.equal(fileSize(limit + 1, "en"), "16 MiB")
  assert.equal(fileSize(limit + 1, "en", "up"), "16.1 MiB")
  assert.equal(fileSize(limit, "en", "up"), "16 MiB")
})

test("fileValues rounds up only the size of a file over the bound", () => {
  assert.deepEqual(fileValues({ name: "ours.txt", size: MAX + 1 }, "en", MAX), { file: "ours.txt", size: "4.1 MiB" })
  assert.deepEqual(fileValues({ name: "ours.txt", size: MAX }, "en", MAX), { file: "ours.txt", size: "4 MiB" })
  assert.deepEqual(fileValues({ name: "ours.txt", size: 8397 }, "en", MAX), { file: "ours.txt", size: "8.2 KiB" })
})

// The words of FileField are in the table of 04-feedback.md, and the field
// names each of them.
test("the file field uses the words of the table", () => {
  const rows = wordsTable("docs/01-foundation/04-feedback.md").filter(([key]) => key.startsWith("forms.file."))
  assert.equal(rows.length, 2)
  const source = readFileSync(new URL("../../components/forms/file-field.tsx", import.meta.url), "utf8")
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
    assert.ok(source.includes(`"${key}"`), key)
  }
})
