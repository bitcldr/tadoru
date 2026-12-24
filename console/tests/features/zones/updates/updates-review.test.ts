// The review of a change of who can update a zone: it draws the body that goes, each rule with its two
// numbers and its word, and the lines for what the save lets a sender do that it could not do before.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { UpdateAllowRow, UpdateRow } from "../../../../lib/api/zones.ts"
import {
  type RuleFields,
  updatesBody,
  type UpdatesInputs,
  updatesInputs,
  withFields,
  withNewRule,
  withoutRule,
} from "../../../../features/zones/updates/updates-edit.ts"
import { afterBody, updatesReview } from "../../../../features/zones/updates/updates-review.ts"
import { updatesView } from "../../../../features/zones/updates/updates.ts"

const NAME = "home.arpa."
const LAPTOPS: UpdateAllowRow = { from: ["10.0.0.0/8"], names: ["*.dhcp.home.arpa"], types: ["A"] }
const SIGNED: UpdateAllowRow = { key: ["admin"], from: ["10.0.0.1/32"], names: ["www.home.arpa"], types: ["A"] }
const PLAIN: UpdateAllowRow = { from: ["10.0.0.2/32"], names: ["b.home.arpa"], types: ["A"] }

const read = (allow: UpdateAllowRow[] | null, aging: UpdateRow["aging"] = null): UpdateRow => ({ allow, aging })
const review = (update: UpdateRow, inputs: UpdatesInputs) =>
  updatesReview({ name: NAME, update }, inputs, updatesBody(update, inputs))
const short = (key: string) => key.split(".").at(-1)

test("each rule of the read and each new one has its block, its word and its two numbers", () => {
  const update = read([LAPTOPS, SIGNED, PLAIN])
  const inputs = updatesInputs(update)
  const kept = withFields(withoutRule(inputs.rules, "rule-0"), "rule-2", { names: "c.home.arpa" })
  const rules = withFields(withNewRule(kept), "new-0", {
    sender: "networks",
    networks: "10.0.0.3",
    names: "d.home.arpa",
  })
  const { blocks } = review(update, { ...inputs, rules })
  assert.deepEqual(
    blocks.map(({ id, word, was, number, old, new: next }) => [id, word, was, number, old?.names, next?.names]),
    [
      ["removed-0", "removed", 1, null, LAPTOPS.names, undefined],
      ["rule-1", "same", 2, 1, undefined, SIGNED.names],
      ["rule-2", "changed", 3, 2, PLAIN.names, ["c.home.arpa"]],
      ["new-0", "new", null, 3, undefined, ["d.home.arpa"]],
    ],
  )
})

test("the review of a body is the panel of a read of that body, also with text under a hidden choice", () => {
  const update = read([LAPTOPS, SIGNED], { no_refresh_interval: "2d", refresh_interval: null })
  const inputs = updatesInputs(update)
  const rules = withFields(inputs.rules, "rule-1", { sender: "keys", types: "every", udp: false })
  const changed = { rules, aging: { on: true, noRefresh: "", refresh: "5d" } }
  const next = afterBody(update, updatesBody(update, changed))
  assert.deepEqual(next, {
    allow: [LAPTOPS, { key: ["admin"], names: ["www.home.arpa"], types: ["*"], udp: false }],
    aging: { no_refresh_interval: null, refresh_interval: "5d" },
  })
  const panel = updatesView({ kind: "primary", name: NAME, update: next })
  assert.ok(panel?.kind === "read")
  const { blocks, aging } = review(update, changed)
  assert.deepEqual(
    blocks.map((block) => block.new),
    panel.rules,
  )
  assert.deepEqual(aging?.new, panel.aging)
})

test("each warning shows for its own cause alone, and only where the save turns it on", () => {
  const warns = (rule: UpdateAllowRow, change: Partial<RuleFields>) => {
    const update = read([rule])
    const inputs = updatesInputs(update)
    const { blocks } = review(update, { ...inputs, rules: withFields(inputs.rules, "rule-0", change) })
    return blocks[0]?.warns.map(({ key }) => short(key))
  }
  assert.deepEqual(warns(SIGNED, { names: "x.home.arpa" }), [])
  assert.deepEqual(warns(SIGNED, { sender: "keys" }), ["anyAddress"])
  assert.deepEqual(warns(SIGNED, { sender: "networks" }), ["unsigned"])
  assert.deepEqual(warns(LAPTOPS, { udp: true }), ["forged"])
  assert.deepEqual(warns(SIGNED, { types: "every" }), ["everyType"])
  assert.deepEqual(warns(SIGNED, { names: "home.arpa", typeList: "A\nTYPE06" }), ["apex"])
  // The rule was unsigned before, so this change does not turn it on.
  assert.deepEqual(warns(LAPTOPS, { names: "x.home.arpa" }), [])
})

test("a changed rule names each value that the old rule did not have, and nothing that it had", () => {
  const added = (rule: UpdateAllowRow, change: Partial<RuleFields>) => {
    const update = read([rule])
    const inputs = updatesInputs(update)
    const { blocks } = review(update, { ...inputs, rules: withFields(inputs.rules, "rule-0", change) })
    return blocks[0]?.added.map(({ label, value }) => [short(label), value])
  }
  assert.deepEqual(added(PLAIN, { networks: "10.0.0.0/8" }), [["network", "10.0.0.0/8"]])
  assert.deepEqual(added(SIGNED, { keys: "Admin.\nlaptop" }), [["key", "laptop"]])
  assert.deepEqual(added(PLAIN, { names: "B.home.arpa.\n*.home.arpa\na, c.home.arpa" }), [
    ["name", "*.home.arpa"],
    ["name", "a, c.home.arpa"],
  ])
  assert.deepEqual(added(PLAIN, { typeList: "a\nTXT" }), [["type", "TXT"]])
  assert.deepEqual(added(PLAIN, { types: "every" }), [["everyType", null]])
  assert.deepEqual(added(LAPTOPS, { udp: true }), [["udp", null]])
  assert.deepEqual(added({ ...SIGNED, udp: false }, { udp: true }), [["udp", null]])
  // Less of a rule adds nothing, and a new rule has its own word.
  assert.deepEqual(added({ ...PLAIN, types: ["A", "TXT"] }, { typeList: "A" }), [])
  const none = read(null)
  const rules = withFields(withNewRule([]), "new-0", { sender: "networks", networks: "10.0.0.3", names: "d.home.arpa" })
  assert.deepEqual(review(none, { ...updatesInputs(none), rules }).blocks[0]?.added, [])
})

test("a new rule warns of each thing that it lets a sender do", () => {
  const update = read(null)
  const rules = withFields(withNewRule([]), "new-0", {
    sender: "keys",
    keys: "admin",
    names: "home.arpa",
    types: "every",
  })
  const { blocks, notes } = review(update, { ...updatesInputs(update), rules })
  assert.deepEqual(
    blocks[0]?.warns.map(({ key }) => short(key)),
    ["anyAddress", "everyType", "apex"],
  )
  assert.deepEqual(
    notes.map(({ key }) => short(key)),
    ["firstRule"],
  )
})

test("the lines above the rules say what a list does to the file, and an aging change alone has none", () => {
  const aged = read([LAPTOPS], { no_refresh_interval: "2d", refresh_interval: null })
  const inputs = updatesInputs(aged)
  const notes = (update: UpdateRow, next: UpdatesInputs) => review(update, next).notes.map(({ key }) => short(key))
  assert.deepEqual(notes(aged, { ...inputs, rules: withFields(inputs.rules, "rule-0", { typeList: "AAAA" }) }), [
    "comments",
  ])
  assert.deepEqual(notes(aged, { ...inputs, rules: [] }), ["comments", "closedWithAging"])
  assert.deepEqual(notes(read([LAPTOPS]), { ...updatesInputs(read([LAPTOPS])), rules: [] }), ["comments", "closed"])
  const off = { ...inputs, aging: { ...inputs.aging, on: false } }
  assert.deepEqual(notes(aged, off), [])
  assert.deepEqual(review(aged, off).aging?.new, null)
  assert.equal(review(aged, inputs).aging, null)
})
