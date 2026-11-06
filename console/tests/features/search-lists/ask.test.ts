import assert from "node:assert/strict"
import { test } from "node:test"

import { askOf, searchMove, searchParams } from "../../../features/search-lists/ask.ts"

const DEVICES = ["kids-tablet", "laptop"]

test("searchParams keeps the four keys of the page, and drops every other key", () => {
  assert.deepEqual(
    searchParams({ name: "ads.example.com", client: "laptop", type: "AAAA", range: "24h", tab: "block" }),
    { name: "ads.example.com", client: "laptop", type: "AAAA" },
  )
  assert.deepEqual(searchParams({ name: 7, device: ["10.0.0.1"] }), {})
  assert.deepEqual(searchParams({}), {})
})

// The tab of the rules is a view key of the address too, so a link and Back keep it.
test("searchParams keeps the tab of the rules, and drops a tab that the page does not have", () => {
  assert.deepEqual(searchParams({ name: "a.example", device: "10.0.0.7", tab: "lists" }), {
    name: "a.example",
    device: "10.0.0.7",
    tab: "lists",
  })
  assert.deepEqual(searchParams({ name: "a.example", tab: "rules" }), { name: "a.example", tab: "rules" })
  assert.deepEqual(searchParams({ name: "a.example", tab: "regex" }), { name: "a.example" })
  assert.deepEqual(searchParams({ name: "a.example", tab: ["lists"] }), { name: "a.example" })
})

// "Search" with the fields of the address searches again in place. It drops the tab, so the new
// answer opens on the tab of its own rule (decision 214).
test("searchMove searches the same fields again, and drops the tab of the address", () => {
  const view = { name: "ads.example.com", device: "192.168.1.20", tab: "lists" as const }
  assert.deepEqual(searchMove(view, { name: "ads.example.com", device: "192.168.1.20" }), {
    kind: "again",
    dropTab: true,
  })
  assert.deepEqual(
    searchMove({ name: "ads.example.com", client: "laptop" }, { name: "ads.example.com", client: "laptop" }),
    {
      kind: "again",
      dropTab: false,
    },
  )
})

test("searchMove goes to the address of other fields", () => {
  const view = { name: "ads.example.com", device: "192.168.1.20", tab: "rules" as const }
  assert.deepEqual(searchMove(view, { name: "ads.example.com", device: "192.168.1.21" }), { kind: "go" })
  assert.deepEqual(searchMove(view, { name: "ads.example.com", device: "192.168.1.20", type: "AAAA" }), {
    kind: "go",
  })
  assert.deepEqual(searchMove({}, { name: "a.example", client: "default" }), { kind: "go" })
})

// The console never sends both client and client_name, so an address with both keeps the address.
test("searchParams keeps device over client", () => {
  assert.deepEqual(searchParams({ name: "a.example", device: "10.0.0.7", client: "laptop" }), {
    name: "a.example",
    device: "10.0.0.7",
  })
})

const NAME_MISSING = { key: "search.nameMissing", values: {} }
const NAME_INVALID = { key: "search.nameInvalid", values: {} }
const DEVICE_MISSING = { key: "search.deviceMissing", values: {} }
const DEVICE_INVALID = { key: "search.deviceInvalid", values: {} }

test("askOf refuses an empty name and a broken one", () => {
  for (const name of [undefined, "", "   "]) {
    assert.deepEqual(askOf({ name, device: "10.0.0.7" }, DEVICES), { ok: false, errors: { name: NAME_MISSING } })
  }
  for (const name of ["a..b", "example.com/path", "example.123"]) {
    assert.deepEqual(askOf({ name, device: "10.0.0.7" }, DEVICES), { ok: false, errors: { name: NAME_INVALID } }, name)
  }
})

test("askOf sends a Unicode name as its A-label, with no spaces around it", () => {
  assert.deepEqual(askOf({ name: " bücher.example ", device: "10.0.0.7" }, DEVICES), {
    ok: true,
    ask: { name: "xn--bcher-kva.example", device: "10.0.0.7" },
  })
})

test("askOf refuses an empty device field", () => {
  for (const fields of [{}, { device: "" }, { device: "  " }, { client: "" }]) {
    assert.deepEqual(askOf({ name: "a.example", ...fields }, DEVICES), {
      ok: false,
      errors: { device: DEVICE_MISSING },
    })
  }
})

test("askOf gives the error of each field that it refuses", () => {
  assert.deepEqual(askOf({ name: "", device: "" }, DEVICES), {
    ok: false,
    errors: { name: NAME_MISSING, device: DEVICE_MISSING },
  })
})

test("askOf sends an IPv4 and an IPv6 address as a device", () => {
  assert.deepEqual(askOf({ name: "a.example", device: " 192.168.1.20 " }, DEVICES), {
    ok: true,
    ask: { name: "a.example", device: "192.168.1.20" },
  })
  assert.deepEqual(askOf({ name: "a.example", device: "2001:db8::7" }, DEVICES), {
    ok: true,
    ask: { name: "a.example", device: "2001:db8::7" },
  })
})

// The server reads an IPv4 address written as IPv6 (::ffff:192.0.2.1) as IPv4, and refuses the
// compatible form (::192.0.2.1), because no rule of clients.toml can name it.
test("askOf sends an IPv4 address written as IPv6, and refuses the compatible form", () => {
  for (const device of ["::ffff:192.0.2.1", "::FFFF:c000:201", "0:0:0:0:0:ffff:192.0.2.1"]) {
    assert.deepEqual(askOf({ name: "a.example", device }, DEVICES), { ok: true, ask: { name: "a.example", device } })
  }
  for (const device of ["::192.0.2.1", "::c000:201", "0:0:0:0:0:0:192.0.2.1"]) {
    assert.deepEqual(
      askOf({ name: "a.example", device }, DEVICES),
      {
        ok: false,
        errors: { device: DEVICE_INVALID },
      },
      device,
    )
  }
  // The unspecified address and the loopback are no compatible form.
  for (const device of ["::", "::1", "1:2:3:4:5:6:1.2.3.4"]) {
    assert.deepEqual(askOf({ name: "a.example", device }, DEVICES), { ok: true, ask: { name: "a.example", device } })
  }
})

test("askOf sends a typed name of a device of the list, and default, by name", () => {
  assert.deepEqual(askOf({ name: "a.example", device: "laptop" }, DEVICES), {
    ok: true,
    ask: { name: "a.example", client: "laptop" },
  })
  assert.deepEqual(askOf({ name: "a.example", device: "default" }, null), {
    ok: true,
    ask: { name: "a.example", client: "default" },
  })
})

// A pick, and ?client= of the address, go as they are. The server answers no-client for a device
// that clients.toml no longer holds, and the page names it.
test("askOf sends a picked device by name, also one that the list does not hold", () => {
  assert.deepEqual(askOf({ name: "a.example", client: "gone" }, DEVICES), {
    ok: true,
    ask: { name: "a.example", client: "gone" },
  })
  assert.deepEqual(askOf({ name: "a.example", client: "laptop" }, null), {
    ok: true,
    ask: { name: "a.example", client: "laptop" },
  })
})

test("askOf refuses a text that is neither an address nor a device of the list", () => {
  for (const device of ["phone", "10.0.0.256", "10.0.0.0/24", "fe80::1%eth0", "Laptop"]) {
    assert.deepEqual(askOf({ name: "a.example", device }, DEVICES), {
      ok: false,
      errors: { device: DEVICE_INVALID },
    })
  }
  // While the list reads, or after it failed, the field takes an address only.
  assert.deepEqual(askOf({ name: "a.example", device: "laptop" }, null), {
    ok: false,
    errors: { device: DEVICE_INVALID },
  })
})

test("askOf sends the type as the user typed it, and no type for an empty field", () => {
  assert.deepEqual(askOf({ name: "a.example", device: "10.0.0.7", type: " https " }, DEVICES), {
    ok: true,
    ask: { name: "a.example", device: "10.0.0.7", type: "https" },
  })
  assert.deepEqual(askOf({ name: "a.example", device: "10.0.0.7", type: "  " }, DEVICES), {
    ok: true,
    ask: { name: "a.example", device: "10.0.0.7" },
  })
})
