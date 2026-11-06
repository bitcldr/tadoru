import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import {
  dropPending,
  EMPTY_ADD,
  importBody,
  importQuery,
  sentFor,
  startPending,
  withFile,
  withId,
  withName,
} from "../../../features/zones/add.ts"
import {
  fileSize,
  fileTooLarge,
  IMPORT_LIMIT,
  importText,
  importProblem,
  nameFromFile,
  zoneText,
} from "../../../features/zones/import.ts"

test("fileTooLarge stops at 16 MiB and one byte over it", () => {
  assert.equal(IMPORT_LIMIT, 16_777_216)
  assert.equal(fileTooLarge(IMPORT_LIMIT), false)
  assert.equal(fileTooLarge(IMPORT_LIMIT + 1), true)
})

test("zoneText reads UTF-8, drops a byte order mark and refuses other bytes", async () => {
  const text = 'home.arpa. 3600 IN SOA ns. host. 1 2 3 4 5\nnom 1 IN TXT "é"\n'
  assert.deepEqual(await zoneText(new File([text], "a.zone")), { ok: true, text })
  const marked = new File([new Uint8Array([0xef, 0xbb, 0xbf]), "a"], "a.zone")
  assert.deepEqual(await zoneText(marked), { ok: true, text: "a" })
  const utf16 = new File([new Uint8Array([0xff, 0xfe, 0x61, 0x00, 0xe9, 0xd8])], "a.zone")
  assert.deepEqual(await zoneText(utf16), { ok: false, error: "notText" })
})

test("zoneText gives unread where the browser cannot read the file", async () => {
  const moved = { arrayBuffer: () => Promise.reject(new Error("NotReadableError")) }
  assert.deepEqual(await zoneText(moved), { ok: false, error: "unread" })
})

test("nameFromFile takes the name of a .zone file", () => {
  assert.equal(nameFromFile("home.arpa.zone"), "home.arpa")
  assert.equal(nameFromFile("db.home"), null)
  assert.equal(nameFromFile(".zone"), null)
})

test("fileSize gives KiB under 1 MiB and MiB over it", () => {
  assert.equal(fileSize(12 * 1024, "en"), "12 KiB")
  assert.equal(fileSize(1536, "en"), "1.5 KiB")
  assert.equal(fileSize(0, "en"), "0 B")
  assert.equal(fileSize(6, "en"), "6 B")
  assert.equal(fileSize(1023, "en"), "1,023 B")
  assert.equal(fileSize(1024 * 1024 - 1, "en"), "1 MiB")
  assert.equal(fileSize(Math.round(20.3 * 1024 * 1024), "en"), "20.3 MiB")
})

test("importProblem puts the file name before the detail of an invalid import", () => {
  const invalid: Problem = { type: "/problems/invalid-import", title: "Invalid", status: 422, detail: "line 7: bad" }
  assert.equal(importProblem(invalid, "home.arpa.zone").detail, "home.arpa.zone: line 7: bad")
  const slow: Problem = { type: "/problems/body-too-slow", title: "Slow", status: 408, detail: "Too slow." }
  assert.equal(importProblem(slow, "home.arpa.zone"), slow)
})

test("a zone file fills Name and Id until the user types a name", () => {
  const filled = withFile(EMPTY_ADD, new File([""], "home.arpa.zone"))
  assert.equal(filled.name, "home.arpa")
  assert.equal(filled.id, "home-arpa")
  const other = withFile(filled, new File([""], "lan.zone"))
  assert.equal(other.name, "lan")
  const typed = withFile(withName(EMPTY_ADD, "mine.example"), new File([""], "home.arpa.zone"))
  assert.equal(typed.name, "mine.example")
  assert.equal(withFile(EMPTY_ADD, new File([""], "db.home")).name, "")
})

test("the key of an import follows the text of the file", () => {
  const draft = withName(EMPTY_ADD, "home.arpa")
  const first = sentFor(new Map(), "add", "", importBody(draft, "a"))
  const pending = startPending(new Map(), "add", "", first)
  assert.equal(sentFor(pending, "add", "", importBody(draft, "a")).key, first.key)
  assert.notEqual(sentFor(pending, "add", "", importBody(draft, "b")).key, first.key)
})

test("an import carries the serial scheme that the user chose, and a new scheme gives a new key", () => {
  const draft = withName(EMPTY_ADD, "home.arpa")
  assert.deepEqual(importBody(draft, "a"), { name: "home.arpa", id: "home-arpa", text: "a" })
  const dated = importBody({ ...draft, serial: "date" }, "a")
  assert.deepEqual(dated, { name: "home.arpa", id: "home-arpa", text: "a", serial: "date" })
  const first = sentFor(new Map(), "add", "", importBody(draft, "a"))
  const pending = startPending(new Map(), "add", "", first)
  assert.notEqual(sentFor(pending, "add", "", dated).key, first.key)
  assert.deepEqual(importQuery(dated), { name: "home.arpa", serial: "date" })
  assert.deepEqual(importQuery(importBody(draft, "a")), { name: "home.arpa" })
})

test("fileSize rounds up for the line of a file over the limit", () => {
  assert.equal(fileSize(IMPORT_LIMIT + 1, "en"), "16 MiB")
  assert.equal(fileSize(IMPORT_LIMIT + 1, "en", "up"), "16.1 MiB")
  assert.equal(fileSize(IMPORT_LIMIT, "en", "up"), "16 MiB")
})

test("importText refuses in order: no file, too large, then the read", async () => {
  assert.deepEqual(await importText(null), { ok: false, error: "needed" })
  const big = { size: IMPORT_LIMIT + 1, arrayBuffer: () => Promise.reject(new Error("never read")) }
  assert.deepEqual(await importText(big), { ok: false, error: "tooLarge" })
  assert.deepEqual(await importText(new File(["a\r\nb\r\n"], "a.zone")), { ok: true, text: "a\r\nb\r\n" })
})

test("a file keeps the id that the user typed, and fills a name that was cleared", () => {
  const typedId = withFile(withId(EMPTY_ADD, "mine"), new File([""], "home.arpa.zone"))
  assert.equal(typedId.name, "home.arpa")
  assert.equal(typedId.id, "mine")
  const cleared = withName(withName(EMPTY_ADD, "mine.example"), "")
  assert.equal(withFile(cleared, new File([""], "home.arpa.zone")).name, "home.arpa")
})

test("dropPending removes the slot of the add", () => {
  const sent = sentFor(new Map(), "add", "", importBody(EMPTY_ADD, "a"))
  const pending = startPending(new Map(), "add", "", sent)
  assert.equal(dropPending(pending, "add", "").size, 0)
  assert.equal(pending.size, 1)
})
