import assert from "node:assert/strict"
import { test } from "node:test"

import {
  appliedText,
  deviceOf,
  nameAt,
  type OfferedDevice,
  offeredDevices,
  offerLines,
  offerMatches,
  offerText,
  takesText,
} from "../../../features/query-log/address.ts"
import type { DevicePolicy } from "../../../lib/api/devices.ts"

test("deviceOf trims the text, and an empty field gives any device", () => {
  assert.equal(deviceOf(" 10.0.0.7 "), "10.0.0.7")
  assert.equal(deviceOf("   "), null)
  assert.equal(deviceOf(""), null)
  assert.equal(deviceOf("laptop"), "laptop")
})

// A close of the list puts back the text of the empty value ("input-clear"),
// and Escape gives its own reason. The field keeps the typed text then.
test("the device field takes a typed key and a pick, and keeps its text on a close", () => {
  assert.equal(takesText("input-change"), true)
  assert.equal(takesText("item-press"), true)
  for (const reason of ["input-clear", "none", "escape-key", "focus-out", "list-navigation"]) {
    assert.equal(takesText(reason), false, reason)
  }
})

const device = (name: string, picks: { addresses?: string[]; subnets?: string[]; arrived_on?: string[] }) => ({
  name,
  group: "default",
  addresses: picks.addresses ?? [],
  subnets: picks.subnets ?? [],
  arrived_on: picks.arrived_on ?? [],
})

// A wide subnet comes before the narrow one and another after it, so a lookup
// that takes the first or the last subnet that holds the address fails.
const DEVICES = {
  clients: [
    device("default", {}),
    device("guests", { subnets: ["192.168.20.0/24", "2001:db8:20::/64"] }),
    device("printer", { subnets: ["192.168.20.32/27", "192.0.2.9"] }),
    device("laptop", { addresses: ["192.168.20.40", "2001:DB8::0001"] }),
    device("iot", { arrived_on: ["10.0.5.53"] }),
    device("lan", { subnets: ["192.168.0.0/16"] }),
  ],
  groups: [],
  file: {},
} as unknown as DevicePolicy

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

test("offeredDevices names each address, and a failed read of the devices names none", () => {
  assert.deepEqual(offeredDevices(["192.168.20.40", "10.9.9.9"], DEVICES), [
    { address: "192.168.20.40", name: "laptop" },
    { address: "10.9.9.9", name: null },
  ])
  assert.deepEqual(offeredDevices(["192.168.20.40"], null), [{ address: "192.168.20.40", name: null }])
})

const LAPTOP: OfferedDevice = { address: "192.168.20.40", name: "laptop" }
const BARE: OfferedDevice = { address: "fd00::1", name: null }

test("a named device shows its name, with the address as its description", () => {
  assert.deepEqual(offerLines(LAPTOP), { label: "laptop", description: "192.168.20.40" })
})

test("a device with no name shows its address alone", () => {
  assert.deepEqual(offerLines(BARE), { label: "fd00::1", description: null })
})

test("the typed text matches the name in any case, or the address", () => {
  assert.equal(offerMatches(LAPTOP, "LapT"), true)
  assert.equal(offerMatches(LAPTOP, "168.20"), true)
  assert.equal(offerMatches(LAPTOP, " top "), true)
  assert.equal(offerMatches(LAPTOP, "phone"), false)
  assert.equal(offerMatches(BARE, "FD00"), true)
  assert.equal(offerMatches(BARE, "laptop"), false)
  assert.equal(offerMatches(BARE, ""), true)
})

test("a pick puts the address in the field and applies it, not the name", () => {
  assert.equal(offerText(LAPTOP), "192.168.20.40")
  assert.equal(deviceOf(offerText(LAPTOP)), "192.168.20.40")
  assert.equal(offerText(BARE), "fd00::1")
})

const OFFERED: OfferedDevice[] = [
  LAPTOP,
  BARE,
  { address: "192.168.1.31", name: "phone" },
  { address: "2001:db8::31", name: "phone" },
]

test("Apply with the name of one offered device applies its address", () => {
  assert.equal(appliedText("laptop", OFFERED), "192.168.20.40")
})

test("a name in another case and with spaces around it still applies the address", () => {
  assert.equal(appliedText("  LapTop ", OFFERED), "192.168.20.40")
})

test("a name that two offered devices share goes through as typed", () => {
  assert.equal(appliedText("phone", OFFERED), "phone")
})

test("an address and a name of no device go through as typed", () => {
  assert.equal(appliedText("fd00::1", OFFERED), "fd00::1")
  assert.equal(appliedText(" 10.9.9.9 ", OFFERED), " 10.9.9.9 ")
  assert.equal(appliedText("lap", OFFERED), "lap")
  assert.equal(appliedText("tablet", OFFERED), "tablet")
  assert.equal(appliedText("", OFFERED), "")
})
