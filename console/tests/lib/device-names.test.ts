import assert from "node:assert/strict"
import { test } from "node:test"

import { nameAt } from "../../lib/device-names.ts"

const device = (name: string, picks: { addresses?: string[]; subnets?: string[]; arrived_on?: string[] }) => ({
  name,
  group: "default",
  addresses: picks.addresses ?? [],
  subnets: picks.subnets ?? [],
  arrived_on: picks.arrived_on ?? [],
})

// A wide subnet comes before the narrow one and another after it, so a lookup
// that takes the first or the last subnet that holds the address fails.
const DEVICES = [
  device("default", {}),
  device("guests", { subnets: ["192.168.20.0/24", "2001:db8:20::/64"] }),
  device("printer", { subnets: ["192.168.20.32/27", "192.0.2.9"] }),
  device("laptop", { addresses: ["192.168.20.40", "2001:DB8::0001"] }),
  device("iot", { arrived_on: ["10.0.5.53"] }),
  device("lan", { subnets: ["192.168.0.0/16"] }),
]

test("nameAt takes an address entry first, then the narrowest subnet that holds the address", () => {
  // The address entry wins over both subnets that hold it.
  assert.equal(nameAt("192.168.20.40", DEVICES), "laptop")
  // /27 wins over /24, whatever the order of the file.
  assert.equal(nameAt("192.168.20.33", DEVICES), "printer")
  assert.equal(nameAt("192.168.20.7", DEVICES), "guests")
  assert.equal(nameAt("192.168.1.5", DEVICES), "lan")
  assert.equal(nameAt("2001:db8:20::9", DEVICES), "guests")
})

test("nameAt matches another form of an IPv6 address, and a prefix of one address", () => {
  assert.equal(nameAt("2001:db8::1", DEVICES), "laptop")
  assert.equal(nameAt("192.0.2.9", DEVICES), "printer")
  assert.equal(nameAt("192.0.2.10", DEVICES), null)
})

test("nameAt gives no name to an address that only a listening address or nothing picks", () => {
  assert.equal(nameAt("10.0.5.53", DEVICES), null)
  assert.equal(nameAt("10.9.9.9", DEVICES), null)
})
