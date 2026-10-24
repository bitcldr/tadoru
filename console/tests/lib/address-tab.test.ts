import assert from "node:assert/strict"
import { test } from "node:test"

import { openTab, tabAddress } from "../../lib/address-tab.ts"

test("the address of a tab is ?tab= with its id", () => {
  assert.equal(tabAddress("tokens"), "?tab=tokens")
  assert.equal(tabAddress("cacheAndDnssec"), "?tab=cacheAndDnssec")
})

test("openTab replaces the address, and pushes no entry", () => {
  const calls: unknown[][] = []
  openTab("tokens", { replaceState: (...args: unknown[]) => void calls.push(args) })
  assert.deepEqual(calls, [[null, "", "?tab=tokens"]])
})
