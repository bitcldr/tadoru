import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../../lib/api/problem.ts"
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
} from "../../../../features/zones/add.ts"
import {
  fileProblem,
  IMPORT_LIMIT,
  importText,
  importProblem,
  nameFromFile,
} from "../../../../features/zones/import/import.ts"
import { fileTooLarge } from "../../../../lib/file-text.ts"
import { errorKey } from "../../../../lib/phrase.ts"

test("fileTooLarge stops at 16 MiB and one byte over it", () => {
  assert.equal(IMPORT_LIMIT, 16_777_216)
  assert.equal(fileTooLarge(IMPORT_LIMIT, IMPORT_LIMIT), false)
  assert.equal(fileTooLarge(IMPORT_LIMIT + 1, IMPORT_LIMIT), true)
})

test("nameFromFile takes the name of a .zone file", () => {
  assert.equal(nameFromFile("home.arpa.zone"), "home.arpa")
  assert.equal(nameFromFile("db.home"), null)
  assert.equal(nameFromFile(".zone"), null)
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

test("fileProblem gives the words of a refusal, with the size rounded up over 16 MiB", () => {
  const big = { name: "home.arpa.zone", size: IMPORT_LIMIT + 1 }
  assert.deepEqual(fileProblem("tooLarge", big, "en"), {
    key: "zones.file.tooLarge",
    values: { file: "home.arpa.zone", size: "16.1 MiB" },
  })
  const small = { name: "home.arpa.zone", size: 1536 }
  assert.deepEqual(fileProblem("notText", small, "en"), {
    key: "zones.file.notText",
    values: { file: "home.arpa.zone", size: "1.5 KiB" },
  })
  assert.deepEqual(fileProblem("needed", null, "en"), { key: "zones.file.needed", values: {} })
})

// Each render of a dialog gives a new Phrase, and the file field keys its
// move of the focus on errorKey. So two equal results must give one key.
test("two equal fileProblem results give the same errorKey", () => {
  const file = { name: "home.arpa.zone", size: IMPORT_LIMIT + 1 }
  const first = fileProblem("tooLarge", file, "en")
  const second = fileProblem("tooLarge", file, "en")
  assert.notEqual(first, second)
  assert.equal(errorKey(first), errorKey(second))
  assert.notEqual(errorKey(first), errorKey(fileProblem("needed", null, "en")))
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
