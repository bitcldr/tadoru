import assert from "node:assert/strict"
import { test } from "node:test"

import {
  addBody,
  EMPTY_ADD,
  keepPending,
  lines,
  sentFor,
  startPending,
  withId,
  withName,
  type ZonePending,
} from "../../../lib/zones/add.ts"

test("the id follows the name until the user edits it", () => {
  const typed = withName(EMPTY_ADD, "Home.arpa.")
  assert.equal(typed.id, "home-arpa")
  const edited = withId(typed, "house")
  assert.equal(withName(edited, "other.arpa").id, "house")
  assert.equal(withName(edited, "other.arpa").name, "other.arpa")
})

test("lines trims each line and drops the empty ones", () => {
  assert.deepEqual(lines(" 192.168.1.2 \n\n  fd00::2\n  "), ["192.168.1.2", "fd00::2"])
})

test("the body leaves out an empty name server and an empty list", () => {
  const draft = withName(EMPTY_ADD, " home.arpa ")
  assert.deepEqual(addBody(draft), { name: "home.arpa", id: "home-arpa" })
})

test("the body carries the trimmed addresses where the dialog asks for them", () => {
  const draft = { ...withName(EMPTY_ADD, "home.arpa"), nameServer: " ns.home.arpa ", addresses: " 192.168.1.2\n\n" }
  assert.deepEqual(addBody(draft), {
    name: "home.arpa",
    id: "home-arpa",
    name_server: "ns.home.arpa",
    addresses: ["192.168.1.2"],
  })
})

test("the body drops addresses when the name server is outside the zone", () => {
  const draft = { ...withName(EMPTY_ADD, "home.arpa"), nameServer: "ns.example.com", addresses: "192.168.1.2" }
  assert.deepEqual(addBody(draft), { name: "home.arpa", id: "home-arpa", name_server: "ns.example.com" })
})

test("the same body of the same zone and action keeps its key, and a new body gets a new one", () => {
  let pending: ZonePending = new Map()
  const first = sentFor(pending, "remove", "home-arpa", "tag1")
  pending = keepPending(pending, "remove", "home-arpa", first, { kind: "unknown", problem: PROBLEM })
  assert.equal(sentFor(pending, "remove", "home-arpa", "tag1").key, first.key)
  assert.notEqual(sentFor(pending, "remove", "home-arpa", "tag2").key, first.key)
  assert.notEqual(sentFor(pending, "remove", "other", "tag1").key, first.key)
  assert.notEqual(sentFor(pending, "add", "home-arpa", "tag1").key, first.key)
})

test("a known outcome drops the pending key", () => {
  let pending: ZonePending = new Map()
  const first = sentFor(pending, "add", "", { name: "a" })
  pending = keepPending(pending, "add", "", first, { kind: "unknown", problem: PROBLEM })
  pending = keepPending(pending, "add", "", first, { kind: "saved", answer: {} })
  assert.notEqual(sentFor(pending, "add", "", { name: "a" }).key, first.key)
})

test("a second send while the first is in flight keeps the key", () => {
  const first = sentFor(new Map(), "add", "", { name: "a" })
  const flying = startPending(new Map(), "add", "", first)
  assert.equal(sentFor(flying, "add", "", { name: "a" }).key, first.key)
})

const PROBLEM = { type: "about:blank", title: "x", status: 0 }
