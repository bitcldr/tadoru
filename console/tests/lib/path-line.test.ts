import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import i18next from "i18next"

import { markValues, splitMarks, typeInfoKey } from "../../lib/path-line.ts"

test("typeInfoKey gives the key of a description, or null", () => {
  assert.equal(typeInfoKey(28), "queries.path.typeInfo.AAAA")
  assert.equal(typeInfoKey(1), "queries.path.typeInfo.A")
  // A known type with no description, and a type the console does not know.
  assert.equal(typeInfoKey(41), null)
  assert.equal(typeInfoKey(65280), null)
})

test("markValues marks each name and address, and keeps numbers and words", () => {
  const values = { device: "laptop", address: "192.168.1.20", count: 2, code: "NOERROR", elapsed: "14 ms" }
  const marked = markValues({ key: "queries.path.device.named", values })
  assert.equal(marked.count, 2)
  assert.equal(marked.code, "NOERROR")
  assert.equal(marked.elapsed, "14 ms")
  assert.notEqual(marked.device, "laptop")
  assert.notEqual(marked.address, "192.168.1.20")
})

// A step of the path names its server and its zone in the mono face, and its transport in the
// plain face, as the name of a record type is.
test("markValues marks the server and the zone of a step, and keeps its transport and its type", () => {
  const values = { server: "192.0.2.1:53", protocol: "UDP", zone: "com.", answer: "truncated", purpose: "prefetch" }
  const marked = markValues({ key: "queries.path.step.server.other", values: { ...values, type: "AAAA" } })
  assert.equal(marked.protocol, "UDP")
  assert.equal(marked.type, "AAAA")
  for (const name of ["server", "zone", "answer", "purpose"] as const) {
    assert.notEqual(marked[name], values[name], name)
  }
})

// The search of the lists names a device of clients.toml as `client`, and a decision of a later
// server as `decision`.
test("markValues marks the name of a device and the decision word of the search", () => {
  assert.notEqual(markValues({ key: "search.decision.other", values: { decision: "rewritten" } }).decision, "rewritten")
  const values = { client: "kids-tablet", address: "192.168.1.20" }
  const marked = markValues({ key: "search.picked.address", values })
  assert.notEqual(marked.client, "kids-tablet")
  assert.deepEqual(splitMarks(`${String(marked.client)}, picked by the address ${String(marked.address)}`, values), [
    { text: "kids-tablet", mono: true },
    { text: ", picked by the address ", mono: false },
    { text: "192.168.1.20", mono: true },
  ])
})

test("splitMarks gives the plain text and each marked value in the mono face", () => {
  const values = { device: "laptop", address: "192.168.1.20" }
  const marked = markValues({ key: "queries.path.device.named", values })
  // The text as i18next gives it for "{{device}} ({{address}})".
  const text = `${String(marked.device)} (${String(marked.address)})`
  assert.deepEqual(splitMarks(text, values), [
    { text: "laptop", mono: true },
    { text: " (", mono: false },
    { text: "192.168.1.20", mono: true },
    { text: ")", mono: false },
  ])
})

test("markValues keeps the name of an extended error as a word", () => {
  const values = { code: 4, name: "Forged Answer" }
  assert.deepEqual(markValues({ key: "queries.path.extendedError", values }), values)
  // The name that a rule matched is a domain name.
  assert.notEqual(markValues({ key: "queries.path.blockName", values: { name: "ads.example" } }).name, "ads.example")
})

test("splitMarks keeps a text with no mark as one plain part", () => {
  assert.deepEqual(splitMarks("Answered from the cache", {}), [{ text: "Answered from the cache", mono: false }])
})

test("splitMarks keeps a value that holds the characters of a text", () => {
  const values = { chain: "a.example → b.example", rule: "<b>" }
  const marked = markValues({ key: "queries.path.chain", values })
  const text = `Alias chain ${String(marked.chain)}, rule ${String(marked.rule)}`
  assert.deepEqual(splitMarks(text, values), [
    { text: "Alias chain ", mono: false },
    { text: "a.example → b.example", mono: true },
    { text: ", rule ", mono: false },
    { text: "<b>", mono: true },
  ])
})

// The text of i18next itself, with the settings of i18n/index.ts, so a mark
// survives the real interpolation.
async function english(): Promise<typeof i18next.t> {
  const messages: unknown = JSON.parse(
    readFileSync(new URL("../../i18n/locales/en/common.json", import.meta.url), "utf8"),
  )
  const instance = i18next.createInstance()
  await instance.init({
    lng: "en",
    resources: { en: { common: messages as Record<string, string> } },
    defaultNS: "common",
    interpolation: { escapeValue: false },
  })
  return instance.t
}

test("splitMarks finds the marks in a text of i18next", async () => {
  const t = await english()
  const line = { key: "queries.path.device.named", values: { device: "laptop", address: "192.168.1.20" } }
  const parts = splitMarks(t(line.key, markValues(line)), line.values)
  assert.deepEqual(
    parts.filter((part) => part.mono).map((part) => part.text),
    ["laptop", "192.168.1.20"],
  )
  assert.ok(parts.every((part) => !part.text.includes("\u0000")))
})

// A mark with a name that is not in the values can come only from a broken
// text. It stays out, and never shows as "undefined".
test("splitMarks leaves out a mark with no value", () => {
  assert.deepEqual(splitMarks("a\u0000missing\u0000b", {}), [
    { text: "a", mono: false },
    { text: "b", mono: false },
  ])
})
