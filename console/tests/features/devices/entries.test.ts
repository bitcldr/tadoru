import assert from "node:assert/strict"
import { test } from "node:test"

import {
  type ClientsMember,
  DEVICE_MEMBERS,
  deviceEdited,
  deviceInputs,
  deviceOf,
  GROUP_MEMBERS,
  groupEdited,
  groupInputs,
  groupOf,
  linesOf,
  type MemberKind,
  NAME_MAX,
  NAME_RULE,
  NAMES_MOST,
  SELECTORS_MOST,
  sourceChoices,
  toggleSource,
  withMode,
} from "../../../features/devices/entries.ts"
import { DEFAULT_DEVICE } from "../../../lib/query-rows.ts"
import { readFixture } from "../../helpers.ts"

type Property = {
  type?: string | string[]
  enum?: unknown[]
  default?: unknown
  maxLength?: number
  maxItems?: number
  pattern?: string
  oneOf?: unknown[]
}
type Schema = { properties: Record<string, Property>; required?: string[] }

const schemas = readFixture().components?.schemas ?? {}

const TYPE_OF_KIND: Record<MemberKind, string> = {
  text: "string",
  choice: "string",
  switch: "boolean",
  list: "array",
  // `sources` is the word "all" or a list of ids, a oneOf with no type.
  sources: "",
}

function typeOf(property: Property): string {
  const types = Array.isArray(property.type) ? property.type : [property.type]
  return types.find((name) => name !== undefined && name !== "null") ?? ""
}

function holdsToSchema(members: readonly ClientsMember[], schema: Schema) {
  assert.deepEqual(members.map((member) => member.key).sort(), Object.keys(schema.properties).sort())
  const required = members.filter((member) => member.required).map((member) => member.key)
  assert.deepEqual(required.sort(), [...(schema.required ?? [])].sort())
  for (const member of members) {
    const property = schema.properties[member.key] ?? {}
    assert.equal(TYPE_OF_KIND[member.kind], typeOf(property), member.key)
    if (member.kind === "sources") assert.ok(Array.isArray(property.oneOf), member.key)
    const words = (property.enum ?? []).filter((word) => typeof word === "string")
    assert.deepEqual(member.choices ?? [], words, member.key)
    assert.equal(member.fallback, property.default, member.key)
    assert.equal(member.max, property.maxLength, member.key)
    assert.equal(member.most, property.maxItems, member.key)
  }
}

test("the members of a device follow the schema ClientsClient", () => {
  holdsToSchema(DEVICE_MEMBERS, schemas.ClientsClient as Schema)
})

test("the members of a group follow the schema ClientsGroup", () => {
  holdsToSchema(GROUP_MEMBERS, schemas.ClientsGroup as Schema)
})

test("the rule of a name, its length and the limits of the lists are those of the schemas", () => {
  const client = (schemas.ClientsClient as Schema).properties
  const group = (schemas.ClientsGroup as Schema).properties
  assert.equal(NAME_RULE.source, client.name?.pattern)
  assert.equal(NAME_RULE.source, group.name?.pattern)
  assert.equal(NAME_MAX, client.name?.maxLength)
  assert.equal(NAME_MAX, group.name?.maxLength)
  assert.equal(SELECTORS_MOST, client.addresses?.maxItems)
  assert.equal(NAMES_MOST, group.block?.maxItems)
})

test("the lines of a text field lose their spaces at the ends and their empty lines", () => {
  assert.deepEqual(linesOf(" 192.168.1.20 \r\n\n  \n192.168.1.21\n"), ["192.168.1.20", "192.168.1.21"])
  assert.deepEqual(linesOf(""), [])
  assert.deepEqual(linesOf(" \n \n"), [])
  assert.deepEqual(linesOf("a\na"), ["a", "a"], "a value named twice stays, and the server names it")
})

// A device as the read gives it: each member present, null where the file
// leaves it out.
const DEVICE = { name: "kids-tablet", group: "kids", addresses: ["192.168.1.20"], subnets: null, arrived_on: null }

test("a device of the read that the user did not change equals the read", () => {
  const inputs = deviceInputs(DEVICE)
  assert.deepEqual(inputs, {
    name: "kids-tablet",
    group: "kids",
    addresses: "192.168.1.20",
    subnets: "",
    arrived_on: "",
  })
  assert.deepEqual(deviceOf(inputs, ["laptop"], DEVICE), { ok: true, entry: DEVICE })
})

test("a device of the read with no group and every list null comes back equal", () => {
  const before = { name: "laptop", group: null, addresses: null, subnets: ["192.168.20.0/24"], arrived_on: null }
  assert.equal(deviceInputs(before).group, "default")
  assert.deepEqual(deviceOf(deviceInputs(before), [], before), { ok: true, entry: before })
})

test("a device of the read that names default, or an empty list, keeps it as the read gave it", () => {
  const before = { name: "laptop", group: "default", addresses: [], subnets: ["10.0.0.0/8"], arrived_on: null }
  assert.deepEqual(deviceOf(deviceInputs(before), [], before), { ok: true, entry: before })
})

test("a new device leaves out the group default and each empty field", () => {
  const inputs = { ...deviceInputs(), name: "iot", arrived_on: " 10.0.5.53 \n" }
  assert.deepEqual(inputs.group, "default")
  assert.deepEqual(deviceOf(inputs, ["laptop"]), { ok: true, entry: { name: "iot", arrived_on: ["10.0.5.53"] } })
})

test("an edit of a device writes the lists, and takes out the group default and an emptied list", () => {
  const inputs = { ...deviceInputs(DEVICE), group: "default", addresses: "", subnets: "192.168.20.0/24" }
  assert.deepEqual(deviceOf(inputs, [], DEVICE), {
    ok: true,
    entry: { name: "kids-tablet", subnets: ["192.168.20.0/24"], arrived_on: null },
  })
  const moved = deviceOf({ ...deviceInputs(DEVICE), group: "guests" }, [], DEVICE)
  assert.ok(moved.ok)
  assert.equal(moved.entry.group, "guests")
})

test("a member of a device that the console does not know stays", () => {
  const before = { ...DEVICE, later: "kept" }
  const built = deviceOf(deviceInputs(before), [], before)
  assert.ok(built.ok)
  assert.equal(built.entry.later, "kept")
})

function deviceError(inputs: Partial<ReturnType<typeof deviceInputs>>, taken: string[] = ["laptop"]) {
  const built = deviceOf({ ...deviceInputs(), addresses: "192.168.1.30", ...inputs }, taken)
  assert.ok(!built.ok)
  return built.errors
}

test("Done refuses an empty name, the name default, a name of another device and a name off the rule", () => {
  assert.equal(deviceError({ name: "  " }).name?.key, "settings.table.required")
  assert.equal(deviceError({ name: "default" }).name?.key, "devices.form.nameDefault")
  assert.equal(deviceError({ name: "laptop" }).name?.key, "devices.form.nameTaken")
  assert.equal(deviceError({ name: "Kids Tablet" }).name?.key, "devices.form.nameRule")
  assert.equal(deviceError({ name: "a".repeat(41) }).name?.key, "devices.form.nameRule")
  assert.ok(deviceOf({ ...deviceInputs(), name: "a".repeat(40), addresses: "192.168.1.30" }, []).ok)
})

test("Done keeps the name of the device that it edits, which the other devices do not hold", () => {
  assert.ok(deviceOf(deviceInputs(DEVICE), ["laptop"], DEVICE).ok)
})

test("Done refuses a device with no selector, and more than 64 values in the three fields", () => {
  assert.deepEqual(deviceError({ name: "iot", addresses: " \n" }).addresses, {
    key: "devices.form.noSelector",
    values: {},
  })
  const many = (count: number) => Array.from({ length: count }, (_, index) => `10.0.0.${index}`).join("\n")
  assert.deepEqual(
    deviceError({ name: "iot", addresses: many(40), subnets: many(20), arrived_on: many(5) }).addresses,
    {
      key: "devices.form.tooMany",
      values: { most: 64 },
    },
  )
  assert.ok(deviceOf({ ...deviceInputs(), name: "iot", addresses: many(40), subnets: many(24) }, []).ok)
})

test("Done gives each error of a device at once", () => {
  const errors = deviceError({ name: "", addresses: "" })
  assert.deepEqual(Object.keys(errors).sort(), ["addresses", "name"])
})

test("deviceEdited sees a change, and no change for what the user took back", () => {
  const opened = deviceInputs(DEVICE)
  assert.equal(deviceEdited(opened, opened), false)
  assert.equal(deviceEdited(opened, { ...opened }), false)
  assert.equal(deviceEdited(opened, { ...opened, subnets: "10.0.0.0/8" }), true)
  assert.equal(deviceEdited(opened, { ...opened, group: "default" }), true)
  assert.equal(deviceEdited(opened, { ...opened, name: "kids-phone" }), true)
})

// A group as the read gives it.
const GROUP = {
  name: "kids",
  sources: ["hagezi-pro", "oisd"],
  blocking: null,
  block: ["games.example.net", "video.example.net"],
  allow: ["school.example.org"],
  mode: "address",
  block_v4: "0.0.0.0",
  block_v6: null,
  cname_blocking: true,
  canary: null,
  private_relay: "block",
}

test("a group of the read that the user did not change equals the read", () => {
  const inputs = groupInputs(GROUP)
  assert.deepEqual(inputs, {
    name: "kids",
    blocking: true,
    sources: "named",
    named: ["hagezi-pro", "oisd"],
    block: "games.example.net\nvideo.example.net",
    allow: "school.example.org",
    mode: "address",
    block_v4: "0.0.0.0",
    block_v6: "",
    cname_blocking: "yes",
    canary: "",
    private_relay: "block",
  })
  assert.deepEqual(groupOf(inputs, ["default"], GROUP), { ok: true, entry: GROUP })
})

test("a group of the read with every list on all and every part null comes back equal", () => {
  const before = {
    name: "guests",
    sources: "all",
    blocking: false,
    block: null,
    allow: [],
    mode: null,
    block_v4: null,
    block_v6: null,
    cname_blocking: false,
    canary: null,
    private_relay: null,
  }
  const inputs = groupInputs(before)
  assert.equal(inputs.sources, "all")
  assert.equal(inputs.blocking, false)
  assert.equal(inputs.cname_blocking, "no")
  assert.deepEqual(groupOf(inputs, [], before), { ok: true, entry: before })
})

test("a new group leaves out blocking on and each empty part, and writes its sources", () => {
  const inputs = { ...groupInputs(), name: "guests" }
  assert.deepEqual(inputs.sources, "all")
  assert.equal(inputs.blocking, true)
  assert.deepEqual(groupOf(inputs, ["default", "kids"]), { ok: true, entry: { name: "guests", sources: "all" } })
  const none = groupOf({ ...inputs, sources: "named", named: [], blocking: false }, [])
  assert.deepEqual(none, { ok: true, entry: { name: "guests", sources: [], blocking: false } })
})

test("a new group writes its names, its answer and the parts of More of the answer", () => {
  const inputs = {
    ...groupInputs(),
    name: "iot",
    block: " ads.example.com \n\n",
    mode: "nxdomain",
    canary: "yes",
    private_relay: "allow",
  }
  assert.deepEqual(groupOf(inputs, []), {
    ok: true,
    entry: {
      name: "iot",
      sources: "all",
      block: ["ads.example.com"],
      mode: "nxdomain",
      canary: true,
      private_relay: "allow",
    },
  })
})

test("an edit of a group keeps its name, whatever the inputs say", () => {
  const built = groupOf({ ...groupInputs(GROUP), name: "other" }, [], GROUP)
  assert.ok(built.ok)
  assert.equal(built.entry.name, "kids")
})

test("an edit turns blocking back on, and the part As blocking.toml says takes a part out", () => {
  const before = { ...GROUP, blocking: false }
  const built = groupOf({ ...groupInputs(before), blocking: true, cname_blocking: "", private_relay: "" }, [], before)
  assert.ok(built.ok)
  assert.equal(built.entry.blocking, true)
  assert.equal(built.entry.cname_blocking, undefined)
  assert.equal(built.entry.private_relay, undefined)
  assert.equal(built.entry.canary, null)
})

test("a member of a group that the console does not know stays", () => {
  const before = { ...GROUP, later: "kept" }
  const built = groupOf(groupInputs(before), [], before)
  assert.ok(built.ok)
  assert.equal(built.entry.later, "kept")
})

test("a change away from Address takes out both addresses, and a change back keeps what the user typed", () => {
  const typed = { ...groupInputs(GROUP), block_v6: "::" }
  const away = withMode(typed, "nxdomain")
  assert.equal(away.block_v4, "0.0.0.0")
  assert.equal(away.block_v6, "::")
  const built = groupOf(away, [], GROUP)
  assert.ok(built.ok)
  assert.equal(built.entry.mode, "nxdomain")
  assert.equal(built.entry.block_v4, undefined)
  assert.equal(built.entry.block_v6, null)
  const back = groupOf(withMode(away, "address"), [], GROUP)
  assert.ok(back.ok)
  assert.equal(back.entry.block_v4, "0.0.0.0")
  assert.equal(back.entry.block_v6, "::")
  const file = groupOf(withMode(typed, ""), [], GROUP)
  assert.ok(file.ok)
  assert.equal(file.entry.mode, undefined)
  assert.equal(file.entry.block_v4, undefined)
})

function groupError(inputs: Partial<ReturnType<typeof groupInputs>>, taken: string[] = ["default", "kids"]) {
  const built = groupOf({ ...groupInputs(), name: "guests", ...inputs }, taken)
  assert.ok(!built.ok)
  return built.errors
}

test("Done refuses an empty name, default for a new group, a name of another group and a name off the rule", () => {
  assert.equal(groupError({ name: " " }).name?.key, "settings.table.required")
  assert.equal(groupError({ name: "default" }, []).name?.key, "devices.form.groupDefault")
  assert.equal(groupError({ name: "kids" }).name?.key, "devices.form.groupTaken")
  assert.equal(groupError({ name: "Kids" }).name?.key, "devices.form.nameRule")
  assert.equal(groupError({ name: "k".repeat(41) }).name?.key, "devices.form.nameRule")
})

test("Done refuses Address with no address", () => {
  assert.deepEqual(groupError({ mode: "address", block_v4: " ", block_v6: "" }).block_v4, {
    key: "devices.form.addressNeeded",
    values: {},
  })
  assert.ok(groupOf({ ...groupInputs(), name: "guests", mode: "address", block_v6: "::" }, []).ok)
})

test("Done refuses more than 1000 names in a field", () => {
  const names = (count: number) => Array.from({ length: count }, (_, index) => `n${index}.example`).join("\n")
  assert.deepEqual(groupError({ block: names(1001) }).block, {
    key: "devices.form.tooManyNames",
    values: { most: 1000 },
  })
  assert.deepEqual(groupError({ allow: names(1001) }).allow, {
    key: "devices.form.tooManyNames",
    values: { most: 1000 },
  })
  assert.ok(groupOf({ ...groupInputs(), name: "guests", block: names(1000), allow: names(1000) }, []).ok)
})

test("a newly checked list goes at the end, and the ids keep the order of the entry", () => {
  assert.deepEqual(toggleSource(["oisd", "hagezi-pro"], "ours", true), ["oisd", "hagezi-pro", "ours"])
  assert.deepEqual(toggleSource(["oisd", "hagezi-pro"], "oisd", false), ["hagezi-pro"])
  assert.deepEqual(toggleSource(["oisd"], "oisd", true), ["oisd"])
})

test("groupEdited sees no change for a list checked off and on, and the entry equals the read", () => {
  const opened = groupInputs(GROUP)
  const back = { ...opened, named: toggleSource(toggleSource(opened.named, "hagezi-pro", false), "hagezi-pro", true) }
  assert.deepEqual(back.named, ["oisd", "hagezi-pro"])
  assert.equal(groupEdited(opened, back), false)
  assert.deepEqual(groupOf(back, [], GROUP), { ok: true, entry: GROUP })
})

test("groupEdited sees a change of each input, and no change for a mode switched and back", () => {
  const opened = groupInputs(GROUP)
  assert.equal(groupEdited(opened, { ...opened }), false)
  assert.equal(groupEdited(opened, withMode(withMode(opened, "zero"), "address")), false)
  assert.equal(groupEdited(opened, { ...opened, named: ["oisd"] }), true)
  assert.equal(groupEdited(opened, { ...opened, sources: "all" }), true)
  assert.equal(groupEdited(opened, { ...opened, blocking: false }), true)
  assert.equal(groupEdited(opened, { ...opened, allow: "" }), true)
  assert.equal(groupEdited(opened, { ...opened, canary: "no" }), true)
})

test("a list that the read holds and the file of blocking.toml lacks stays checked", () => {
  const before = { ...GROUP, sources: ["gone"] }
  assert.deepEqual(groupInputs(before).named, ["gone"])
  assert.deepEqual(groupOf(groupInputs(before), [], before), { ok: true, entry: before })
})

test("a word of sources that a later server writes stays as the read gave it", () => {
  const before = { ...GROUP, sources: "later" }
  const inputs = groupInputs(before)
  assert.equal(inputs.sources, "other")
  assert.deepEqual(groupOf(inputs, [], before), { ok: true, entry: before })
  assert.equal(groupEdited(inputs, { ...inputs }), false)
  const all = groupOf({ ...inputs, sources: "all" }, [], before)
  assert.ok(all.ok)
  assert.equal(all.entry.sources, "all")
})

test("groupEdited sees no change for lists checked under Only these lists and then Every list again", () => {
  const opened = groupInputs({ ...GROUP, sources: "all" })
  const back = { ...opened, sources: "named" as const, named: ["oisd"] }
  assert.equal(groupEdited(opened, back), true)
  assert.equal(groupEdited(opened, { ...back, sources: "all" }), false)
  assert.deepEqual(groupOf({ ...back, sources: "all" }, [], { ...GROUP, sources: "all" }), {
    ok: true,
    entry: { ...GROUP, sources: "all" },
  })
})

test("groupEdited sees no change for addresses typed under Address and then another mode again", () => {
  const before = { ...GROUP, mode: "nxdomain", block_v4: null }
  const opened = groupInputs(before)
  const typed = { ...withMode(opened, "address"), block_v4: "192.0.2.1" }
  assert.equal(groupEdited(opened, typed), true)
  assert.equal(groupEdited(opened, withMode(typed, "nxdomain")), false)
  assert.deepEqual(groupOf(withMode(typed, "nxdomain"), [], before), { ok: true, entry: before })
})

test("the name that no device takes is the default device of the query log", () => {
  assert.equal(DEFAULT_DEVICE, "default")
  assert.equal(deviceError({ name: DEFAULT_DEVICE }).name?.key, "devices.form.nameDefault")
})

test("sourceChoices gives the ids of blocking.toml in their order, then each id that the entry names and the read lacks", () => {
  assert.deepEqual(sourceChoices(["hagezi-pro", "oisd"], ["oisd"]), ["hagezi-pro", "oisd"])
  assert.deepEqual(sourceChoices(["hagezi-pro", "oisd"], ["gone", "oisd"]), ["hagezi-pro", "oisd", "gone"])
  assert.deepEqual(
    sourceChoices(null, ["oisd", "gone"]),
    ["oisd", "gone"],
    "a failed read gives only the ids of the entry",
  )
  assert.deepEqual(sourceChoices([], []), [])
})
