import assert from "node:assert/strict"
import { test } from "node:test"

import { summaryOf, summaryText } from "../../../features/rules/summary.ts"

// A translation that shows the key and its values, so a test reads what the
// component gets.
function t(key: string, values: Record<string, unknown> = {}): string {
  const shown = Object.entries(values).map(([name, value]) => `${name}=${String(value)}`)
  return shown.length === 0 ? key : `${key}(${shown.join("; ")})`
}

test("a block with no types and no groups names every type and every group, with the answer of the group", () => {
  assert.deepEqual(summaryOf({ pattern: "x" }), {
    key: "rules.summary.block",
    types: [],
    groups: [],
    answer: null,
  })
  assert.equal(
    summaryText({ pattern: "x", action: null }, t, "en"),
    "rules.summary.block(types=rules.summary.everyType; groups=rules.summary.everyGroup)",
  )
})

test("an allow names no answer, even where the entry holds a mode", () => {
  assert.deepEqual(summaryOf({ pattern: "x", action: "allow", mode: "zero" }), {
    key: "rules.summary.allow",
    types: [],
    groups: [],
    answer: null,
  })
})

test("an inverted rule has its own line", () => {
  assert.equal(summaryOf({ pattern: "x", invert: true }).key, "rules.summary.blockInverted")
  assert.equal(summaryOf({ pattern: "x", action: "allow", invert: true }).key, "rules.summary.allowInverted")
})

test("a rule with types, groups and a mode joins them in the form of the language", () => {
  const entry = { pattern: "x", qtype: ["A", "AAAA"], groups: ["kids", "guests"], mode: "nxdomain" }
  assert.equal(summaryOf(entry).key, "rules.summary.blockAs")
  assert.equal(
    summaryText(entry, t, "en"),
    "rules.summary.blockAs(types=A and AAAA; groups=kids and guests; answer=rules.summary.mode.nxdomain)",
  )
})

test("a rule with an address names the addresses that it holds", () => {
  const entry = { pattern: "x", mode: "address", block_v4: "0.0.0.0", block_v6: null }
  assert.deepEqual(summaryOf(entry).answer, { mode: "address", addresses: ["0.0.0.0"] })
  const both = { ...entry, block_v6: "::" }
  assert.equal(
    summaryText(both, t, "en"),
    "rules.summary.blockAs(types=rules.summary.everyType; groups=rules.summary.everyGroup; " +
      "answer=rules.summary.mode.address(addresses=0.0.0.0 and ::))",
  )
})

test("an inverted rule with a mode has its own line", () => {
  const entry = { pattern: "x", invert: true, mode: "zero", groups: ["kids"] }
  assert.equal(
    summaryText(entry, t, "en"),
    "rules.summary.blockInvertedAs(types=rules.summary.everyType; groups=kids; answer=rules.summary.mode.zero)",
  )
})

test("the words of an allow rule have no answer", () => {
  const entry = { pattern: "x", action: "allow", qtype: ["A"], mode: "zero", block_v4: "0.0.0.0" }
  assert.equal(summaryText(entry, t, "en"), "rules.summary.allow(types=A; groups=rules.summary.everyGroup)")
})

test("the mode address with no address has its own words", () => {
  const entry = { pattern: "x", mode: "address", block_v4: null }
  assert.deepEqual(summaryOf(entry).answer, { mode: "address", addresses: [] })
  assert.equal(
    summaryText(entry, t, "en"),
    "rules.summary.blockAs(types=rules.summary.everyType; groups=rules.summary.everyGroup; " +
      "answer=rules.summary.mode.addressNone)",
  )
})
