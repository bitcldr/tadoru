import assert from "node:assert/strict"
import { test } from "node:test"

import type { DevicePolicy } from "../../../lib/api/devices.ts"
import { deviceRows, groupRows, isUnnamed } from "../../../features/devices/view.ts"
import { laterWord } from "../../helpers.ts"

type Group = DevicePolicy["groups"][number]

function group(parts: Partial<Group> = {}): Group {
  return {
    name: "default",
    sources: "all",
    resolved_sources: ["hagezi-pro", "oisd"],
    blocking: true,
    blocks: 0,
    allows: 0,
    ...parts,
  }
}

const POLICY: DevicePolicy = {
  clients: [
    { name: "default", group: "default", addresses: [], subnets: [], arrived_on: [] },
    { name: "kids-tablet", group: "kids", addresses: ["192.168.1.20"], subnets: [], arrived_on: [] },
    { name: "laptop", group: "default", addresses: [], subnets: ["192.168.20.0/24"], arrived_on: [] },
  ],
  file: {
    client: [
      { name: "kids-tablet", group: "kids", addresses: ["192.168.1.20"], subnets: null, arrived_on: null },
      { name: "laptop", group: null, addresses: null, subnets: ["192.168.20.0/24"], arrived_on: null },
    ],
    group: [
      {
        name: "kids",
        sources: ["hagezi-pro"],
        blocking: null,
        allow: ["school.example"],
        block: ["games.example", "video.example"],
      },
    ],
  },
  groups: [group(), group({ name: "kids", sources: "named", resolved_sources: ["hagezi-pro"], blocks: 2, allows: 1 })],
}

function onlyGroup(parts: Partial<Group>) {
  const rows = groupRows({
    clients: [{ name: "default", group: "default", addresses: [], subnets: [], arrived_on: [] }],
    file: {},
    groups: [group(parts)],
  })
  const row = rows[0]
  assert.ok(row)
  return row
}

test("deviceRows keeps the order of the server and puts default last as every other device", () => {
  assert.deepEqual(deviceRows(POLICY), [
    { kind: "named", name: "kids-tablet", group: "kids" },
    { kind: "named", name: "laptop", group: "default" },
    { kind: "every-other", group: "default" },
  ])
})

test("deviceRows gives no row for every other device when the server sends no default", () => {
  assert.deepEqual(
    deviceRows({
      clients: [{ name: "laptop", group: "kids", addresses: ["192.168.1.30"], subnets: [], arrived_on: [] }],
      file: {
        client: [{ name: "laptop", group: "kids", addresses: ["192.168.1.30"], subnets: null, arrived_on: null }],
      },
      groups: [],
    }),
    [{ kind: "named", name: "laptop", group: "kids" }],
  )
})

test("groupRows gives one row for each group in the order of the server, with its count of devices", () => {
  const rows = groupRows(POLICY)
  assert.deepEqual(
    rows.map((row) => [row.name, row.devices]),
    [
      ["default", 2],
      ["kids", 1],
    ],
  )
})

test("groupRows counts 0 devices for a group that no device joined", () => {
  assert.equal(onlyGroup({ name: "guests" }).devices, 0)
})

test("groupRows gives blocking on, and off in ochre", () => {
  assert.deepEqual(onlyGroup({ blocking: true }).blocking, { key: "devices.blockingOn", values: {}, color: null })
  assert.deepEqual(onlyGroup({ blocking: false }).blocking, {
    key: "devices.blockingOff",
    values: {},
    color: "ochre",
  })
})

test("groupRows gives all lists with the ids that they resolve to", () => {
  assert.deepEqual(onlyGroup({}).lists, {
    label: { key: "devices.allLists", values: {} },
    ids: ["hagezi-pro", "oisd"],
  })
})

test("groupRows gives the ids of named lists, and no lists for an empty list", () => {
  assert.deepEqual(onlyGroup({ sources: "named", resolved_sources: ["oisd"] }).lists, { label: null, ids: ["oisd"] })
  assert.deepEqual(onlyGroup({ sources: "named", resolved_sources: [] }).lists, {
    label: { key: "devices.noLists", values: {} },
    ids: [],
  })
})

test("groupRows gives the ids for a word of sources that it does not know", () => {
  assert.deepEqual(onlyGroup({ sources: laterWord("some"), resolved_sources: ["oisd"] }).lists, {
    label: null,
    ids: ["oisd"],
  })
})

test("groupRows gives the own rules of a group, or none", () => {
  assert.deepEqual(onlyGroup({ blocks: 2, allows: 1 }).rules, {
    key: "devices.ownRules",
    values: { blocks: 2, allows: 1 },
  })
  assert.deepEqual(onlyGroup({ blocks: 0, allows: 3 }).rules, {
    key: "devices.ownRules",
    values: { blocks: 0, allows: 3 },
  })
  assert.deepEqual(onlyGroup({ blocks: 0, allows: 0 }).rules, { key: "devices.noRules", values: {} })
})

test("groupRows gives default as the answer of a group with no mode", () => {
  const empty = { mode: { key: "devices.mode.default", values: {} }, addresses: [] }
  assert.deepEqual(onlyGroup({}).answer, empty)
  assert.deepEqual(onlyGroup({ mode: laterWord(null) }).answer, empty)
})

test("groupRows gives the answer of each mode", () => {
  for (const mode of ["zero", "nodata", "nxdomain"] as const) {
    assert.deepEqual(onlyGroup({ mode, block_v4: "0.0.0.0" }).answer, {
      mode: { key: `devices.mode.${mode}`, values: {} },
      addresses: [],
    })
  }
})

test("groupRows gives the addresses of the address mode", () => {
  assert.deepEqual(onlyGroup({ mode: "address", block_v4: "192.0.2.1", block_v6: "2001:db8::1" }).answer, {
    mode: { key: "devices.mode.address", values: {} },
    addresses: ["192.0.2.1", "2001:db8::1"],
  })
  assert.deepEqual(onlyGroup({ mode: "address", block_v4: "192.0.2.1", block_v6: null }).answer, {
    mode: { key: "devices.mode.address", values: {} },
    addresses: ["192.0.2.1"],
  })
})

test("groupRows gives the word of the server for a mode that it does not know", () => {
  assert.deepEqual(onlyGroup({ mode: laterWord("refuse") }).answer, {
    mode: { key: "devices.mode.other", values: { mode: "refuse" } },
    addresses: [],
  })
})

test("groupRows names no extra part when the group sets none", () => {
  assert.deepEqual(onlyGroup({}).also, [])
  assert.deepEqual(onlyGroup({ cname_blocking: null, canary: null, private_relay: laterWord(null) }).also, [])
})

test("groupRows names each extra part that the group sets, on and off", () => {
  assert.deepEqual(onlyGroup({ cname_blocking: true, canary: true, private_relay: "block" }).also, [
    { key: "devices.part.cnameOn", values: {} },
    { key: "devices.part.canaryOn", values: {} },
    { key: "devices.part.relayBlock", values: {} },
  ])
  assert.deepEqual(onlyGroup({ cname_blocking: false, canary: false, private_relay: "allow" }).also, [
    { key: "devices.part.cnameOff", values: {} },
    { key: "devices.part.canaryOff", values: {} },
    { key: "devices.part.relayAllow", values: {} },
  ])
})

test("groupRows gives the word of the server for a Private Relay value that it does not know", () => {
  assert.deepEqual(onlyGroup({ private_relay: laterWord("ask") }).also, [
    { key: "devices.part.relayOther", values: { value: "ask" } },
  ])
})

test("isUnnamed is true when the policy names only default", () => {
  assert.equal(
    isUnnamed({
      clients: [{ name: "default", group: "default", addresses: [], subnets: [], arrived_on: [] }],
      file: {},
      groups: [group()],
    }),
    true,
  )
  assert.equal(isUnnamed({ clients: [], file: {}, groups: [group()] }), true)
})

test("isUnnamed is false when the policy names a device", () => {
  assert.equal(isUnnamed(POLICY), false)
})
