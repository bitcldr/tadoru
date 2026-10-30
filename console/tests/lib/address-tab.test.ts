import assert from "node:assert/strict"
import { test } from "node:test"

import { tabAddress } from "../../lib/address-tab.ts"

test("the address of a tab is ?tab= with its id", () => {
  assert.equal(tabAddress("tokens"), "?tab=tokens")
  assert.equal(tabAddress("cacheAndDnssec"), "?tab=cacheAndDnssec")
})
