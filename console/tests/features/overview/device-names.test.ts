import assert from "node:assert/strict"
import { test } from "node:test"

import type { DevicePolicy } from "../../../lib/api/devices.ts"
import { deviceNames } from "../../../features/overview/device-names.ts"

type Device = { name: string; addresses?: string[]; subnets?: string[]; arrived_on?: string[] }

// The answer of GET /api/clients with these devices after `default`, as the server sorts them.
function policy(...devices: Device[]): DevicePolicy {
  const rows = [{ name: "default" }, ...devices].map((device) => ({
    group: "default",
    addresses: [],
    subnets: [],
    arrived_on: [],
    ...device,
  }))
  return { clients: rows, groups: [], file: {} } as unknown as DevicePolicy
}

test("an address that an entry of addresses names gives that device", () => {
  const name = deviceNames(policy({ name: "kids-tablet", addresses: ["192.168.1.42"] }))
  assert.equal(name("192.168.1.42"), "kids-tablet")
})

test("an address that no entry picks gives no name", () => {
  const name = deviceNames(policy({ name: "kids-tablet", addresses: ["192.168.1.42"] }))
  assert.equal(name("192.168.1.43"), null)
})

test("an address inside a subnet gives the device of the subnet", () => {
  const name = deviceNames(policy({ name: "guest-network", subnets: ["192.168.20.0/24", "2001:db8:20::/64"] }))
  assert.equal(name("192.168.20.7"), "guest-network")
  assert.equal(name("2001:db8:20::1:2"), "guest-network")
  assert.equal(name("192.168.21.7"), null)
  assert.equal(name("2001:db8:21::1"), null)
})

test("an exact address wins over a subnet that holds it", () => {
  const name = deviceNames(
    policy({ name: "guest-network", subnets: ["192.168.20.0/24"] }, { name: "tv", addresses: ["192.168.20.9"] }),
  )
  assert.equal(name("192.168.20.9"), "tv")
  assert.equal(name("192.168.20.10"), "guest-network")
})

test("the longest prefix wins, in whichever order the devices come", () => {
  const wide = { name: "house", subnets: ["10.0.0.0/16"] }
  const narrow = { name: "lab", subnets: ["10.0.1.0/24"] }
  for (const name of [deviceNames(policy(wide, narrow)), deviceNames(policy(narrow, wide))]) {
    assert.equal(name("10.0.1.5"), "lab")
    assert.equal(name("10.0.2.5"), "house")
  }
})

test("the longest prefix wins among the subnets of one device and of others", () => {
  const name = deviceNames(
    policy({ name: "house", subnets: ["10.0.0.0/8", "10.20.30.0/28"] }, { name: "lab", subnets: ["10.20.0.0/16"] }),
  )
  assert.equal(name("10.20.30.3"), "house")
  assert.equal(name("10.20.31.3"), "lab")
  assert.equal(name("10.9.9.9"), "house")
})

test("a subnet of one address, which the server gives as the address alone, picks that address", () => {
  const name = deviceNames(
    policy({ name: "lab", subnets: ["10.0.0.0/24"] }, { name: "printer", subnets: ["10.0.0.9"] }),
  )
  assert.equal(name("10.0.0.9"), "printer")
  assert.equal(name("10.0.0.8"), "lab")
})

test("an IPv6 address matches in any of its written forms", () => {
  const name = deviceNames(
    policy({ name: "phone", addresses: ["2001:db8::1"] }, { name: "laptop", subnets: ["2001:db8:0:5::/64"] }),
  )
  assert.equal(name("2001:0db8:0000:0000:0000:0000:0000:0001"), "phone")
  assert.equal(name("2001:DB8::1"), "phone")
  assert.equal(name("2001:0db8:0:5:0:0:0:7"), "laptop")
  assert.equal(name("2001:db8:0:6::7"), null)
})

test("a prefix that ends inside a group of an IPv6 address matches by its bits", () => {
  const name = deviceNames(policy({ name: "net", subnets: ["2001:db8:a0::/44"] }))
  assert.equal(name("2001:db8:af::1"), "net")
  assert.equal(name("2001:db8:b0::1"), null)
})

test("a prefix that ends inside a byte of an IPv4 address matches by its bits", () => {
  const name = deviceNames(policy({ name: "small", subnets: ["192.168.20.32/27"] }))
  assert.equal(name("192.168.20.63"), "small")
  assert.equal(name("192.168.20.64"), null)
  assert.equal(name("192.168.20.31"), null)
})

test("an address of one family never matches an entry of the other", () => {
  const name = deviceNames(
    policy(
      { name: "six", subnets: ["::/96"] },
      { name: "four", addresses: ["0.0.0.1"] },
      { name: "v4", subnets: ["0.0.0.0/8"] },
    ),
  )
  assert.equal(name("::1"), "six")
  assert.equal(name("0.0.0.1"), "four")
  assert.equal(name("0.0.0.2"), "v4")
})

test("a device that only arrived_on picks gives no name to an address", () => {
  const name = deviceNames(policy({ name: "iot", arrived_on: ["10.0.5.53"] }))
  assert.equal(name("10.0.5.53"), null)
})

test("a key that is not one address gives no name", () => {
  const name = deviceNames(policy({ name: "lab", subnets: ["10.0.0.0/8"] }))
  assert.equal(name("192.0.2.1"), null)
  assert.equal(name("other"), null)
  assert.equal(name(""), null)
  assert.equal(name("10.0.0.1/8"), null)
})

test("an entry that is not an address is left out, and the others still match", () => {
  const name = deviceNames(
    policy({ name: "lab", addresses: ["not-an-address"], subnets: ["10.0.0.0/33", "10.0.0.0/x", "10.1.0.0/16"] }),
  )
  assert.equal(name("10.0.0.1"), null)
  assert.equal(name("10.1.2.3"), "lab")
})
