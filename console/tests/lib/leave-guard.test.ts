import assert from "node:assert/strict"
import { test } from "node:test"

import { asksBeforeMove, asksBeforeUnload, type Place, samePlace } from "../../lib/leave-guard.ts"

const at = (pathname: string, search: Record<string, string> = {}): Place => ({ pathname, search })

test("a move to another path asks while the page holds changes", () => {
  assert.ok(asksBeforeMove(1, at("/settings/dns/"), at("/settings/node/")))
  assert.ok(asksBeforeMove(3, at("/zones/zone/", { id: "a" }), at("/zones/")))
})

test("a move with no changes does not ask", () => {
  assert.ok(!asksBeforeMove(0, at("/settings/dns/"), at("/settings/node/")))
  assert.ok(!asksBeforeMove(0, at("/zones/zone/", { id: "a" }), at("/zones/zone/", { id: "b" })))
})

test("a move that changes only a view key, such as a tab or a filter, does not ask", () => {
  assert.ok(!asksBeforeMove(2, at("/settings/dns/"), at("/settings/dns/", { tab: "safety" })))
  assert.ok(!asksBeforeMove(2, at("/settings/dns/", { tab: "safety" }), at("/settings/dns/", { tab: "privacy" })))
  assert.ok(!asksBeforeMove(2, at("/queries/", { range: "1h" }), at("/queries/", { range: "24h", device: "x" })))
})

test("a move to another object on the same path asks", () => {
  assert.ok(asksBeforeMove(1, at("/zones/zone/", { id: "a" }), at("/zones/zone/", { id: "b" })))
  assert.ok(asksBeforeMove(1, at("/zones/zone/", { id: "a", tab: "records" }), at("/zones/zone/", { tab: "records" })))
})

test("two places are the same only with the same view", () => {
  assert.ok(samePlace(at("/settings/dns/", { tab: "safety" }), at("/settings/dns/", { tab: "safety" })))
  assert.ok(!samePlace(at("/settings/dns/", { tab: "safety" }), at("/settings/dns/")))
  assert.ok(!samePlace(at("/settings/dns/"), at("/settings/node/")))
})

test("a reload or a close asks only while the page holds changes", () => {
  assert.ok(asksBeforeUnload(1))
  assert.ok(!asksBeforeUnload(0))
})
