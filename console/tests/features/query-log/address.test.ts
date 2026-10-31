import assert from "node:assert/strict"
import { test } from "node:test"

import { isAddress } from "../../../features/query-log/address.ts"

test("isAddress takes IPv4 addresses", () => {
  for (const text of ["192.168.1.20", "0.0.0.0", "255.255.255.255", "10.0.0.1"]) {
    assert.equal(isAddress(text), true, text)
  }
})

test("isAddress takes IPv6 addresses", () => {
  for (const text of [
    "::1",
    "::",
    "fe80::1",
    "2001:db8::8a2e:370:7334",
    "::ffff:192.0.2.1",
    "::192.0.2.1",
    "1:2:3:4:5:6:1.2.3.4",
  ]) {
    assert.equal(isAddress(text), true, text)
  }
})

test("isAddress refuses text that is not one address", () => {
  const cases = [
    "",
    "laptop",
    "256.1.1.1",
    "1.2.3",
    "1.2.3.4.5",
    "01.2.3.4",
    " 1.2.3.4",
    "1.2.3.4/24",
    "1:2:3:4:5:6:7:8:9",
    "2001:db8::1::2",
    "fe80::1%eth0",
    "[::1]",
    "::1]:80/x",
    "gggg::1",
    "1.2.3.4::",
    "1.2.3.4::1",
    "::1.2.3.4:1",
    "1:2:3:4:5:6:7:1.2.3.4",
  ]
  for (const text of cases) {
    assert.equal(isAddress(text), false, text)
  }
})
