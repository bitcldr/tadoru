// The rules of the drawer "Dynamic updates": what a form of rules sends, what it refuses to send, and
// what a new read does to it. A wrong body here lets a stranger change a zone, so each test names the
// wider rule that a mistake would send.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { UpdateAllowRow, UpdateRow } from "../../../../lib/api/zones.ts"
import {
  canEditUpdates,
  overNewRead,
  type RuleFields,
  type RuleForm,
  updatesBody,
  updatesEdited,
  updatesErrors,
  type UpdatesInputs,
  updatesInputs,
  updatesPlace,
  withFields,
  withNewRule,
  withoutRule,
} from "../../../../features/zones/updates/updates-edit.ts"

const LAPTOPS: UpdateAllowRow = { from: ["2001:DB8::/32"], names: ["*.dhcp.home.arpa"], types: ["A", "dhcid"] }
const SIGNED: UpdateAllowRow = { key: ["Admin.home.arpa"], names: ["home.arpa"], types: ["*"] }
const BOTH: UpdateAllowRow = { from: ["10.0.0.0/8"], key: ["laptop"], names: ["a.home.arpa"], types: ["A"], udp: true }
const LATER = { from: ["10.0.0.0/8"], names: ["b.home.arpa"], types: ["A"], later: ["x"] } as UpdateAllowRow

const read = (allow: UpdateAllowRow[] | null, aging: UpdateRow["aging"] = null): UpdateRow => ({ allow, aging })

// The inputs of a read after a change of the fields of one rule.
function changed(update: UpdateRow, at: number, change: Partial<RuleFields>): UpdatesInputs {
  const inputs = updatesInputs(update)
  return { ...inputs, rules: withFields(inputs.rules, `rule-${at}`, change) }
}

// The one rule that a body sends after a change of the one rule of the read.
function sent(rule: UpdateAllowRow, change: Partial<RuleFields>): UpdateAllowRow | undefined {
  const update = read([rule])
  return updatesBody(update, changed(update, 0, change))["update.allow"]?.[0]
}

const without = (update: UpdateRow, ...ids: string[]): UpdatesInputs => {
  const inputs = updatesInputs(update)
  return { ...inputs, rules: ids.reduce<readonly RuleForm[]>(withoutRule, inputs.rules) }
}

test("a form with no change sends nothing, whatever the rules hold", () => {
  for (const update of [
    read(null),
    read([]),
    read([LAPTOPS, SIGNED, BOTH, LATER], { no_refresh_interval: "36h", refresh_interval: null }),
    read([{ ...SIGNED, types: ["*", "A"], udp: true }]),
  ]) {
    assert.deepEqual(updatesBody(update, updatesInputs(update)), {})
    assert.equal(updatesEdited(update, updatesInputs(update)), false)
  }
})

test("a change of one rule sends each other rule as it came, with its unknown part and its own text", () => {
  const update = read([SIGNED, LAPTOPS, LATER])
  assert.deepEqual(updatesBody(update, changed(update, 0, { names: "home.arpa\nwww.home.arpa" })), {
    "update.allow": [{ ...SIGNED, names: ["home.arpa", "www.home.arpa"] }, LAPTOPS, LATER],
  })
  assert.deepEqual(sent(LAPTOPS, { typeList: "A" }), { ...LAPTOPS, types: ["A"] })
})

test("a key added to a rule with no udp keeps UDP as the switch shows it", () => {
  // The server turns UDP on for a rule with a key and no `udp`.
  assert.deepEqual(sent(LAPTOPS, { sender: "both", keys: "k" }), { ...LAPTOPS, key: ["k"], udp: false })
  assert.deepEqual(sent(LAPTOPS, { sender: "both", keys: "k", udp: true }), { ...LAPTOPS, key: ["k"] })
})

test("a rule that loses its keys takes no UDP, whatever the file said", () => {
  const unsigned = { from: BOTH.from, names: BOTH.names, types: BOTH.types }
  assert.deepEqual(sent(BOTH, { sender: "networks" }), unsigned)
  const lost = changed(read([BOTH]), 0, { sender: "networks" })
  assert.equal(lost.rules[0]?.tookUdp, true)
  assert.equal(changed(read([BOTH]), 0, { names: "b.home.arpa" }).rules[0]?.tookUdp, false)
  // The user can turn it on again, and the body then says so.
  const again = { ...lost, rules: withFields(lost.rules, "rule-0", { udp: true }) }
  assert.deepEqual(updatesBody(read([BOTH]), again)["update.allow"], [{ ...unsigned, udp: true }])
  assert.equal(again.rules[0]?.tookUdp, false)
})

test("a rule that gets its keys again takes UDP as before, so a look at another sender is no change", () => {
  const pick = (inputs: UpdatesInputs, change: Partial<RuleFields>) => ({
    ...inputs,
    rules: withFields(inputs.rules, "rule-0", change),
  })
  for (const rule of [SIGNED, BOTH, { ...SIGNED, udp: false }]) {
    const update = read([rule])
    const back = pick(changed(update, 0, { sender: "networks" }), {
      sender: updatesInputs(update).rules[0]!.fields!.sender,
    })
    assert.deepEqual(updatesBody(update, back), {})
  }
  // A choice of the user in between stays.
  const chosen = pick(pick(changed(read([BOTH]), 0, { sender: "networks" }), { udp: true }), { udp: false })
  assert.equal(pick(chosen, { sender: "both" }).rules[0]?.fields?.udp, false)
})

test("a switch that did not move goes as it came, and one that moved names each value that is not the default", () => {
  assert.deepEqual(sent({ ...SIGNED, udp: true }, { names: "x.home.arpa" })?.udp, true)
  assert.equal(Object.hasOwn(sent(SIGNED, { names: "x.home.arpa" }) ?? {}, "udp"), false)
  assert.equal(sent(SIGNED, { udp: false })?.udp, false)
  assert.equal(sent(LAPTOPS, { udp: true })?.udp, true)
})

test("text under a choice that does not show stays out of the body", () => {
  assert.deepEqual(sent(BOTH, { sender: "keys" }), { key: BOTH.key, names: BOTH.names, types: BOTH.types })
  assert.deepEqual(sent(LAPTOPS, { types: "every" }), { ...LAPTOPS, types: ["*"] })
})

test("a sender or a list with nothing in it is an error of its field, and never a wider rule", () => {
  const keysOf = (rule: UpdateAllowRow, change: Partial<RuleFields>) =>
    Object.keys(updatesErrors(read([rule]), changed(read([rule]), 0, change)))
  assert.deepEqual(keysOf(BOTH, {}), [])
  assert.deepEqual(keysOf(BOTH, { networks: " \n" }), ["rule-0.networks"])
  assert.deepEqual(keysOf(BOTH, { keys: "" }), ["rule-0.keys"])
  assert.deepEqual(keysOf(BOTH, { sender: "keys", networks: "" }), [])
  assert.deepEqual(keysOf(BOTH, { names: "" }), ["rule-0.names"])
  assert.deepEqual(keysOf(BOTH, { typeList: "" }), ["rule-0.typeList"])
  // A * in the list means every type, so the choice has to say it.
  assert.deepEqual(keysOf(BOTH, { typeList: "A\n*" }), ["rule-0.typeList"])
  assert.deepEqual(keysOf(SIGNED, { types: "these" }), ["rule-0.typeList"])
  // The console shows no field of this rule, so it has no error.
  assert.deepEqual(keysOf(LATER, {}), [])
})

test("a new rule starts with no choice of the sender and of the types, and both are errors", () => {
  const update = read([LAPTOPS])
  const rules = withNewRule(updatesInputs(update).rules)
  const inputs = { ...updatesInputs(update), rules }
  assert.deepEqual(Object.keys(updatesErrors(update, inputs)), ["new-0.sender", "new-0.names", "new-0.types"])
  const filled = withFields(rules, "new-0", { sender: "networks", networks: "10.0.0.1", names: "a.home.arpa" })
  assert.deepEqual(Object.keys(updatesErrors(update, { ...inputs, rules: filled })), ["new-0.types"])
  const done = withFields(filled, "new-0", { types: "these", typeList: "A" })
  assert.deepEqual(updatesBody(update, { ...inputs, rules: done })["update.allow"], [
    LAPTOPS,
    { from: ["10.0.0.1"], names: ["a.home.arpa"], types: ["A"] },
  ])
  // A signed new rule has UDP off, as its switch says.
  const signed = withFields(done, "new-0", { sender: "keys", keys: "k" })
  assert.equal(updatesBody(update, { ...inputs, rules: signed })["update.allow"]?.[1]?.udp, false)
  // Each new rule has its own identity, also after one went.
  assert.deepEqual(
    withNewRule(withoutRule(withNewRule(rules), "new-0")).map(({ id }) => id),
    ["rule-0", "new-1", "new-0"],
  )
})

test("the last rule goes with the aging, and an aging change sends no rule", () => {
  const aged = read([LAPTOPS], { no_refresh_interval: "2d", refresh_interval: null })
  assert.deepEqual(updatesBody(aged, without(aged, "rule-0")), { "update.allow": [], "update.aging": null })
  assert.deepEqual(updatesErrors(aged, without(aged, "rule-0")), {})
  assert.deepEqual(updatesBody(read([LAPTOPS]), without(read([LAPTOPS]), "rule-0")), { "update.allow": [] })
  const aging = (change: Partial<UpdatesInputs["aging"]>) => {
    const inputs = updatesInputs(aged)
    return updatesBody(aged, { ...inputs, aging: { ...inputs.aging, ...change } })
  }
  assert.deepEqual(aging({ on: false }), { "update.aging": null })
  assert.deepEqual(aging({ noRefresh: "" }), { "update.aging.no_refresh_interval": null })
  assert.deepEqual(aging({ refresh: " 5d " }), { "update.aging.refresh_interval": "5d" })
})

test("new aging needs a rule and one time at least, and a time left out does not go", () => {
  const update = read([LAPTOPS])
  const withAging = (noRefresh: string, refresh: string): UpdatesInputs => ({
    ...updatesInputs(update),
    aging: { on: true, noRefresh, refresh },
  })
  assert.deepEqual(updatesInputs(update).aging, { on: false, noRefresh: "7d", refresh: "7d" })
  assert.deepEqual(Object.keys(updatesErrors(update, withAging("", " "))), ["aging.noRefresh"])
  // The body is empty, and the form still holds a change, so the user can ask why.
  assert.deepEqual(updatesBody(update, withAging("", "")), {})
  assert.equal(updatesEdited(update, withAging("", "")), true)
  assert.equal(
    overNewRead(update, read([LAPTOPS], { no_refresh_interval: "2d", refresh_interval: null }), withAging("", "")).kind,
    "moved",
  )
  assert.deepEqual(updatesErrors(update, withAging("36h", "")), {})
  assert.deepEqual(updatesBody(update, withAging("36h", "")), { "update.aging.no_refresh_interval": "36h" })
  assert.deepEqual(updatesBody(update, withAging("", "36h")), { "update.aging.refresh_interval": "36h" })
  assert.deepEqual(Object.keys(updatesErrors(update, { ...withAging("7d", "7d"), rules: [] })), ["aging"])
})

test("only a read that the console knows whole can change, and a rule with an unknown part has no fields", () => {
  const strange = (update: unknown) => canEditUpdates(update as UpdateRow | undefined)
  assert.equal(strange(read([LAPTOPS, LATER], { no_refresh_interval: null, refresh_interval: "7d" })), true)
  assert.equal(strange(read(null)), true)
  assert.equal(strange(undefined), false)
  assert.equal(strange({ allow: [LAPTOPS] }), false)
  assert.equal(strange({ ...read(null), later: {} }), false)
  assert.equal(strange({ allow: LAPTOPS, aging: null }), false)
  assert.equal(strange({ allow: ["x"], aging: null }), false)
  assert.equal(strange({ allow: [{ ...LAPTOPS, from: "10.0.0.1" }], aging: null }), false)
  assert.equal(strange({ allow: [{ ...LAPTOPS, types: [1] }], aging: null }), false)
  assert.equal(strange({ allow: [{ ...LAPTOPS, udp: "no" }], aging: null }), false)
  assert.equal(strange({ allow: null, aging: { no_refresh_interval: 7, refresh_interval: null } }), false)
  assert.equal(strange({ allow: null, aging: { no_refresh_interval: null, refresh_interval: null, x: 1 } }), false)
  const fields = (rule: UpdateAllowRow) => updatesInputs(read([rule])).rules[0]?.fields ?? null
  assert.equal(fields(LATER), null)
  // A line of a text field cannot hold this name.
  assert.equal(fields({ ...LAPTOPS, names: ["a.home.arpa "] }), null)
  assert.notEqual(fields(LAPTOPS), null)
})

test("a read with no aging, or with one of another shape, cannot change", () => {
  const times = { no_refresh_interval: null, refresh_interval: null }
  for (const aging of [undefined, "on", 7, {}, { ...times, later: "1h" }, { ...times, refresh_interval: 5 }]) {
    assert.equal(canEditUpdates({ allow: [SIGNED], aging } as UpdateRow), false, JSON.stringify(aging))
  }
  assert.equal(canEditUpdates(null as unknown as UpdateRow), false)
  assert.equal(canEditUpdates(read([SIGNED], times)), true)
})

test("a new read with other rules or another aging stops a form that changed them", () => {
  const opened = read([LAPTOPS, SIGNED], { no_refresh_interval: "2d", refresh_interval: null })
  const other = { ...opened, allow: [LAPTOPS] }
  const older = { ...opened, aging: { no_refresh_interval: "3d", refresh_interval: null } }
  const edited = changed(opened, 0, { names: "x.home.arpa" })
  const aged = { ...updatesInputs(opened), aging: { on: false, noRefresh: "", refresh: "" } }
  assert.equal(overNewRead(opened, other, edited).kind, "moved")
  assert.equal(overNewRead(opened, older, aged).kind, "moved")
  assert.equal(overNewRead(opened, undefined, edited).kind, "unread")
  assert.equal(overNewRead(opened, undefined, updatesInputs(opened)).kind, "unread")
  // The removal of the last rule also removes the aging, so it changes both.
  assert.equal(overNewRead(opened, older, without(opened, "rule-0", "rule-1")).kind, "moved")
  // Also where the zone had no aging, so the body names none.
  const plain = read([LAPTOPS])
  assert.equal(overNewRead(plain, read([LAPTOPS], older.aging), without(plain, "rule-0")).kind, "moved")
  // null and an empty list are both no rule.
  assert.equal(overNewRead(read(null), read([]), { ...updatesInputs(read(null)), rules: edited.rules }).kind, "fresh")
})

test("a part that the user did not change takes the new read, and the other part keeps the change", () => {
  const opened = read([LAPTOPS], { no_refresh_interval: "2d", refresh_interval: null })
  const older = { ...opened, aging: { no_refresh_interval: "3d", refresh_interval: null } }
  const edited = changed(opened, 0, { names: "x.home.arpa" })
  assert.deepEqual(overNewRead(opened, older, edited), {
    kind: "fresh",
    inputs: { rules: edited.rules, aging: updatesInputs(older).aging },
  })
  const other = { ...opened, allow: [SIGNED] }
  assert.deepEqual(overNewRead(opened, other, updatesInputs(opened)), { kind: "fresh", inputs: updatesInputs(other) })
})

test("a refusal shows at the rule of the list that was sent, and at a field that the form shows", () => {
  const update = read([SIGNED, LAPTOPS, BOTH, LATER])
  const inputs = without(update, "rule-0")
  // The server counts from 0 in the sent list, where the third rule of the read is the second.
  assert.deepEqual(updatesPlace("update.allow[1].from", inputs), { kind: "rule", id: "rule-2", field: "networks" })
  assert.deepEqual(updatesPlace("update.allow[1].key[0]", inputs), { kind: "rule", id: "rule-2", field: "keys" })
  assert.deepEqual(updatesPlace("update.allow[0].types", inputs), { kind: "rule", id: "rule-1", field: "typeList" })
  assert.deepEqual(updatesPlace("update.allow[0].names", inputs), { kind: "rule", id: "rule-1", field: "names" })
  // The form does not show the keys of rule-1, no field of rule-3, and no member that it does not know.
  for (const [setting, id] of [
    ["update.allow[0].key", "rule-1"],
    ["update.allow[2].from", "rule-3"],
    ["update.allow[1].constructor", "rule-2"],
    ["update.allow[1]", "rule-2"],
  ] as const) {
    assert.deepEqual(updatesPlace(setting, inputs), { kind: "rule", id, field: null }, setting)
  }
  for (const setting of [
    undefined,
    "update.allow",
    "update.allow[3].from",
    "query_from",
    "update.aging.refresh_interval",
  ]) {
    assert.deepEqual(updatesPlace(setting, inputs), { kind: "above" }, setting)
  }
  // Nor the networks of a rule that asks for a key alone.
  assert.deepEqual(updatesPlace("update.allow[0].from", updatesInputs(update)), {
    kind: "rule",
    id: "rule-0",
    field: null,
  })
  const aged = { ...inputs, aging: { on: true, noRefresh: "7d", refresh: "7d" } }
  assert.deepEqual(updatesPlace("update.aging.refresh_interval", aged), { kind: "aging", field: "refresh" })
  assert.deepEqual(updatesPlace("update.aging.no_refresh_interval", aged), { kind: "aging", field: "noRefresh" })
})
