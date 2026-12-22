import assert from "node:assert/strict"
import { test } from "node:test"

import type { ZoneRow } from "../../../lib/api/zones.ts"
import { zoneFileName } from "../../../features/zones/download.ts"
import { zoneHeader } from "../../../features/zones/header.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import { zoneGone, zoneHref } from "../../../features/zones/view.ts"
import { english } from "../../helpers.ts"

const NOW = Date.UTC(2026, 9, 21, 12, 0, 0)

// A stand-in for i18next: the English text of the key, with the values and
// the plural form of English.
function t(key: string, values: Record<string, unknown> = {}): string {
  const one = values.count === 1 ? english(`${key}_one`) : undefined
  const text = one ?? english(key)
  assert.equal(typeof text, "string", key)
  return String(text).replace(/\{\{(\w+)\}\}/g, (_, name: string) => String(values[name]))
}

function zone(parts: Record<string, unknown>): ZoneRow {
  return { id: "home-arpa", name: "home.arpa.", kind: "primary", enabled: true, state: "dynamic", ...parts } as ZoneRow
}

test("a primary zone gives the kind, the state, the serial and the records", () => {
  const header = zoneHeader(zone({ serial: 2026102103, records: 14 }), NOW, "en", t)
  assert.deepEqual(header, {
    name: "home.arpa",
    line: "Primary. Takes updates. Serial 2026102103.",
    records: "14 records.",
    reason: null,
  })
})

test("one record uses the singular, and records that are off show their count", () => {
  assert.equal(zoneHeader(zone({ serial: 1, records: 1 }), NOW, "en", t).records, "1 record.")
  assert.equal(zoneHeader(zone({ serial: 1, records: 9, records_off: 1 }), NOW, "en", t).records, "9 records, 1 off.")
})

test("a zone with no count has no records line, and a zone with no serial shows a dash", () => {
  const header = zoneHeader(zone({ serving: "stopped" }), NOW, "en", t)
  assert.equal(header.records, null)
  assert.equal(header.line, "Primary. Stopped. Serial –.")
})

test("a stub zone has its own header, with its source and no records", () => {
  const stub = { servers: [], source: "learned" }
  assert.deepEqual(zoneHeader(zone({ kind: "stub", stub }), NOW, "en", t), {
    name: "home.arpa",
    line: "Stub, learned from its primaries.",
    records: null,
    reason: null,
  })
  assert.equal(
    zoneHeader(zone({ kind: "stub", stub: { ...stub, source: "static" } }), NOW, "en", t).line,
    "Stub, from its files.",
  )
  assert.equal(zoneHeader(zone({ kind: "stub" }), NOW, "en", t).line, "Stub.")
})

test("the file of the download is the name without its final dot, with .zone", () => {
  assert.equal(zoneFileName("home.arpa."), "home.arpa.zone")
  assert.equal(zoneFileName("home.arpa"), "home.arpa.zone")
  assert.equal(zoneFileName("."), "root.zone")
  assert.equal(zoneFileName("a/b\\c:d."), "a_b_c_d.zone")
})

test("the page of a zone takes its id from the path", () => {
  assert.deepEqual(zoneHref("home-arpa"), { to: "/zones/$id/", params: { id: "home-arpa" } })
})

test("zoneGone is true for a 404 and a 400 only", () => {
  const problem = (status: number) => ({ type: "about:blank", status }) as Problem
  assert.equal(zoneGone(problem(404)), true)
  assert.equal(zoneGone(problem(400)), true)
  assert.equal(zoneGone(problem(500)), false)
  assert.equal(zoneGone(problem(409)), false)
})

test("the reason of the server shows for an off stub and for a stopped primary", () => {
  const off = zone({
    kind: "stub",
    serving: "off",
    reason: "turned off in zone.toml",
    stub: { servers: [], source: "static" },
  })
  assert.equal(zoneHeader(off, NOW, "en", t).reason, "turned off in zone.toml")
  assert.equal(
    zoneHeader(zone({ serving: "stopped", reason: "journal failed" }), NOW, "en", t).reason,
    "journal failed",
  )
})

test("a catalog zone names the count of its members, and a state that is not usual", () => {
  const members = (count: number) => ({
    members: Array.from({ length: count }, (_, at) => ({
      zone: `m${at}`,
      name: `m${at}.example.`,
      label: "x",
      groups: [],
      coo: null,
      salt: 0,
    })),
  })
  const catalog = (parts: Record<string, unknown>) =>
    zone({ kind: "catalog", state: "static", serial: 7, records: 9, ...parts })
  assert.deepEqual(zoneHeader(catalog({ catalog: members(3) }), NOW, "en", t), {
    name: "home.arpa",
    line: "Catalog. 3 members. Serial 7.",
    records: "9 records.",
    reason: null,
  })
  assert.equal(zoneHeader(catalog({ catalog: members(1) }), NOW, "en", t).line, "Catalog. 1 member. Serial 7.")
  const off = zoneHeader(
    catalog({ catalog: members(0), serving: "off", reason: "zone.toml turns it off" }),
    NOW,
    "en",
    t,
  )
  assert.equal(off.line, "Catalog. Off. 0 members. Serial 7.")
  assert.equal(off.reason, "zone.toml turns it off")
})

// The local root is the root zone, so its name is a dot, never an empty h1. Its line says whether
// the walk of the resolver reads its copy, with the serial and the record count of that copy.
test("a local root gives the dot, its kind, whether its copy is in use, its serial and its records", () => {
  const root = (parts: Record<string, unknown>) =>
    zone({ id: "root", name: ".", kind: "local_root", state: "static", ...parts })
  assert.deepEqual(
    zoneHeader(root({ serial: 2026121801, records: 22541, local_root: { in_use: true } }), NOW, "en", t),
    {
      name: ".",
      line: "Local root. In use. Serial 2026121801.",
      records: "22541 records.",
      reason: null,
    },
  )
  const pending = zoneHeader(root({ local_root: { in_use: false, reason: "pending" } }), NOW, "en", t)
  assert.equal(pending.line, "Local root. Waiting for the refresh task. Serial –.")
  assert.equal(pending.records, null)
  const off = zoneHeader(
    root({
      enabled: false,
      serving: "off",
      reason: "zone.toml turns it off",
      local_root: { in_use: false, reason: "off" },
    }),
    NOW,
    "en",
    t,
  )
  assert.equal(off.line, "Local root. Off. Serial –.")
  assert.equal(off.reason, "zone.toml turns it off")
})
