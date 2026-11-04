import assert from "node:assert/strict"
import { test } from "node:test"

import { deviceOf, isAddress, takesText } from "../../../features/query-log/address.ts"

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
