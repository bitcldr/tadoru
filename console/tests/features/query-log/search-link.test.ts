import assert from "node:assert/strict"
import { test } from "node:test"

import { nameTargetOf, searchTargetOf } from "../../../features/query-log/search-link.ts"
import type { DevicePolicy } from "../../../lib/api/devices.ts"
import type { Query } from "../../../lib/api/queries.ts"

function row(parts: Partial<Query> = {}): Query {
  return {
    at: 1_760_000_000_000,
    id: 1,
    kind: "query",
    name: "ads.example.com",
    qtype: 28,
    rcode: 0,
    answers: 1,
    elapsed_us: 1000,
    source: "forwarded",
    policy: "applied",
    client: "192.168.1.20",
    client_name: "kids-tablet",
    ...parts,
  }
}

const device = (name: string, picks: { addresses?: string[]; subnets?: string[]; arrived_on?: string[] }) => ({
  name,
  group: "default",
  addresses: picks.addresses ?? [],
  subnets: picks.subnets ?? [],
  arrived_on: picks.arrived_on ?? [],
})

const DEVICES = {
  clients: [
    device("default", {}),
    device("kids-tablet", { addresses: ["192.168.1.20"] }),
    device("guests", { subnets: ["192.168.20.0/24", "2001:db8:20::/64"] }),
    device("iot", { arrived_on: ["10.0.5.53"] }),
  ],
  groups: [],
  file: {},
} as unknown as DevicePolicy

test("a device that its own address picks is searched by the address", () => {
  assert.deepEqual(searchTargetOf(row(), DEVICES), { name: "ads.example.com", device: "192.168.1.20", type: "AAAA" })
  assert.deepEqual(searchTargetOf(row({ client: "2001:db8:20::9", client_name: "guests" }), DEVICES), {
    name: "ads.example.com",
    device: "2001:db8:20::9",
    type: "AAAA",
  })
})

// A search has no listener, so a device that only its listening address
// picks is searched by its name.
test("a device that its own address does not pick is searched by its name", () => {
  assert.deepEqual(searchTargetOf(row({ client: "192.168.7.4", client_name: "iot" }), DEVICES), {
    name: "ads.example.com",
    client: "iot",
    type: "AAAA",
  })
  assert.deepEqual(searchTargetOf(row({ client: "192.168.21.4", client_name: "guests" }), DEVICES), {
    name: "ads.example.com",
    client: "guests",
    type: "AAAA",
  })
})

test("a row of every other device, of a device that is gone, or with no devices read, is searched by the address", () => {
  const byAddress = { name: "ads.example.com", device: "192.168.7.4", type: "AAAA" }
  assert.deepEqual(searchTargetOf(row({ client: "192.168.7.4", client_name: "default" }), DEVICES), byAddress)
  assert.deepEqual(searchTargetOf(row({ client: "192.168.7.4", client_name: "gone" }), DEVICES), byAddress)
  assert.deepEqual(searchTargetOf(row({ client: "192.168.7.4", client_name: "iot" }), null), byAddress)
  assert.deepEqual(searchTargetOf(row({ client: "192.168.7.4", client_name: null }), DEVICES), byAddress)
})

test("a row whose name or address privacy hides gives no search", () => {
  assert.equal(searchTargetOf(row({ name: null }), DEVICES), null)
  assert.equal(searchTargetOf(row({ client: null }), DEVICES), null)
})

test("nameTargetOf gives the address of a device with no name, to a role that can write", () => {
  const unnamed = row({ client: "192.168.1.77", client_name: "default" })
  assert.equal(nameTargetOf(unnamed, DEVICES, "admin"), "192.168.1.77")
  assert.equal(nameTargetOf(unnamed, DEVICES, "operator"), "192.168.1.77")
  assert.equal(nameTargetOf(unnamed, DEVICES, "viewer"), null)
  assert.equal(nameTargetOf(unnamed, DEVICES, null), null)
  assert.equal(nameTargetOf(unnamed, null, "admin"), null)
  assert.equal(nameTargetOf(row({ client: null }), DEVICES, "admin"), null)
})

test("nameTargetOf gives none where a device has the address", () => {
  assert.equal(nameTargetOf(row(), DEVICES, "admin"), null)
  assert.equal(nameTargetOf(row({ client: "192.168.20.9", client_name: "default" }), DEVICES, "admin"), null)
  // The listening address named the row. An address of its own wins over it, so the device can take one.
  assert.equal(nameTargetOf(row({ client: "10.0.9.9", client_name: "iot" }), DEVICES, "admin"), "10.0.9.9")
})
