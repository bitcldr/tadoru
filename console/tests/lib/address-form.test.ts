import assert from "node:assert/strict"
import { test } from "node:test"

import { addressForm, inSubnet, isAddress } from "../../lib/address-form.ts"

test("an IPv6 address takes eight groups in lower case, with no leading zeros", () => {
  assert.equal(addressForm("2001:db8::7"), "2001:db8:0:0:0:0:0:7")
  assert.equal(addressForm("2001:0DB8:0:0::7"), "2001:db8:0:0:0:0:0:7")
  assert.equal(addressForm("::"), "0:0:0:0:0:0:0:0")
  assert.equal(addressForm("::1"), "0:0:0:0:0:0:0:1")
  assert.equal(addressForm("fe80::"), "fe80:0:0:0:0:0:0:0")
  assert.equal(addressForm("1:2:3:4:5:6:7:8"), "1:2:3:4:5:6:7:8")
})

test("an IPv4 address inside an IPv6 address takes two groups", () => {
  assert.equal(addressForm("::ffff:192.0.2.1"), "0:0:0:0:0:ffff:c000:201")
  assert.equal(addressForm("::FFFF:c000:0201"), "0:0:0:0:0:ffff:c000:201")
})

test("an IPv4 address stays as it is, and a text that is no address only takes lower case", () => {
  assert.equal(addressForm("192.168.1.20"), "192.168.1.20")
  assert.equal(addressForm("192.168.001.020"), "192.168.001.020")
  assert.equal(addressForm("1::2::3"), "1::2::3")
  assert.equal(addressForm("NOT:AN:ADDRESS"), "not:an:address")
  assert.equal(addressForm("1:2:3:4:5:6:7:8:9"), "1:2:3:4:5:6:7:8:9")
})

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

test("inSubnet takes an address inside the prefix of its family", () => {
  assert.equal(inSubnet("192.168.20.7", "192.168.20.0/24"), true)
  assert.equal(inSubnet("192.168.21.7", "192.168.20.0/24"), false)
  assert.equal(inSubnet("10.1.2.3", "0.0.0.0/0"), true)
  assert.equal(inSubnet("10.0.5.53", "10.0.5.53/32"), true)
  assert.equal(inSubnet("2001:db8:20::9", "2001:db8:20::/64"), true)
  assert.equal(inSubnet("2001:db8:21::9", "2001:db8:20::/64"), false)
  assert.equal(inSubnet("2001:0DB8:0020::1", "2001:db8:20::/48"), true)
})

test("inSubnet refuses another family, a broken prefix and a text that is no address", () => {
  assert.equal(inSubnet("192.168.20.7", "2001:db8::/32"), false)
  assert.equal(inSubnet("2001:db8::1", "192.168.0.0/16"), false)
  for (const subnet of ["192.168.20.0", "192.168.20.0/33", "192.168.20.0/x", "2001:db8::/129"]) {
    assert.equal(inSubnet("192.168.20.7", subnet), false, subnet)
  }
  assert.equal(inSubnet("laptop", "192.168.20.0/24"), false)
})
