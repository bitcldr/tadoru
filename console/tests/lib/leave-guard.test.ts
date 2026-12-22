import assert from "node:assert/strict"
import { test } from "node:test"

import { asksBeforeMove, asksBeforeUnload, type Place, samePlace } from "../../lib/leave-guard.ts"

const at = (pathname: string, search: Record<string, string> = {}): Place => ({ pathname, search })

test("a move to another path asks while the page holds changes", () => {
  assert.ok(asksBeforeMove(1, at("/settings/dns/"), at("/settings/node/")))
  assert.ok(asksBeforeMove(3, at("/zones/a/"), at("/zones/")))
})

test("a move with no changes does not ask", () => {
  assert.ok(!asksBeforeMove(0, at("/settings/dns/"), at("/settings/node/")))
  assert.ok(!asksBeforeMove(0, at("/zones/a/"), at("/zones/b/")))
})

test("a move that changes only a view key, such as a tab or a filter, does not ask", () => {
  assert.ok(!asksBeforeMove(2, at("/settings/dns/"), at("/settings/dns/", { tab: "safety" })))
  assert.ok(!asksBeforeMove(2, at("/settings/dns/", { tab: "safety" }), at("/settings/dns/", { tab: "privacy" })))
  assert.ok(!asksBeforeMove(2, at("/queries/", { range: "1h" }), at("/queries/", { range: "24h", device: "x" })))
})

// The devices page keeps its search, its page and its rows a page in the
// address.
test("a move that changes only the search, the group, the page or the size of a table does not ask", () => {
  const devices = "/devices/"
  assert.ok(!asksBeforeMove(2, at(devices), at(devices, { q: "kids" })))
  assert.ok(!asksBeforeMove(2, at(devices, { q: "kids", page: "2" }), at(devices, { q: "kid" })))
  assert.ok(!asksBeforeMove(2, at(devices), at(devices, { tab: "groups", page: "3", size: "100" })))
  assert.ok(!asksBeforeMove(2, at(devices, { tab: "groups" }), at(devices, { group: "kids", size: "100" })))
  assert.ok(asksBeforeMove(2, at(devices, { q: "kids" }), at("/rules/", { q: "kids" })))
})

// The search box opens a setting with ?setting=, and the form takes it out again.
test("a move that adds or takes out ?setting= does not ask", () => {
  const dns = "/settings/dns/"
  assert.ok(!asksBeforeMove(2, at(dns), at(dns, { tab: "zones", setting: "zones.ns_ttl" })))
  assert.ok(!asksBeforeMove(2, at(dns, { tab: "zones", setting: "zones.ns_ttl" }), at(dns, { tab: "zones" })))
  assert.ok(asksBeforeMove(2, at(dns), at("/settings/node/", { setting: "listen" })))
})

test("a move that takes out ?panel= of the page of a zone does not ask, and a move to another zone with it asks", () => {
  assert.ok(!asksBeforeMove(2, at("/zones/a/", { panel: "transfers" }), at("/zones/a/")))
  assert.ok(!asksBeforeMove(2, at("/zones/a/"), at("/zones/a/", { panel: "transfers" })))
  assert.ok(asksBeforeMove(2, at("/zones/a/"), at("/zones/b/", { panel: "transfers" })))
})

test("a move that changes only the tab or the search of the records of a zone does not ask", () => {
  assert.ok(!asksBeforeMove(2, at("/zones/a/"), at("/zones/a/", { tab: "settings" })))
  assert.ok(!asksBeforeMove(2, at("/zones/a/", { q: "nas" }), at("/zones/a/", { q: "nas", type: "AAAA" })))
})

test("a move to another zone asks, because the zone is in the path", () => {
  assert.ok(asksBeforeMove(1, at("/zones/a/"), at("/zones/b/")))
  assert.ok(asksBeforeMove(1, at("/zones/a/", { tab: "records" }), at("/zones/b/", { tab: "records" })))
})

test("a move that changes a key that is not a view key asks", () => {
  assert.ok(asksBeforeMove(1, at("/zones/zone/", { id: "a" }), at("/zones/zone/", { id: "b" })))
  assert.ok(asksBeforeMove(1, at("/settings/dns/", { other: "a" }), at("/settings/dns/")))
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
