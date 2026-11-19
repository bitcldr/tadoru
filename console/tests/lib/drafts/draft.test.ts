import assert from "node:assert/strict"
import { test } from "node:test"

import {
  bodyOf,
  changesOf,
  type Draft,
  editDraft,
  fieldOfProblem,
  newDraft,
  restartPhrase,
  revisionOf,
} from "../../../lib/drafts/draft.ts"
import { SECRETS } from "../../../lib/drafts/fields.ts"
import { rulesOf } from "../../../lib/drafts/rules.ts"
import { readFixture, serverTag } from "../../helpers.ts"

const BASE = {
  resolution: "forward",
  forwarders: ["1.1.1.1", "9.9.9.9"],
  max_retries: 2,
  root_hints: null,
  "zones.retry": 900,
  "zones.name_server": null,
  dnssec_validation: true,
}

function draftWith(edits: Record<string, string | boolean>): Draft {
  let draft = newDraft(BASE, serverTag(41))
  for (const [key, input] of Object.entries(edits)) draft = editDraft(draft, key, input)
  return draft
}

test("a new draft has no edits and no pending save", () => {
  const draft = newDraft(BASE, serverTag(41))
  assert.deepEqual(draft.edits, {})
  assert.equal(draft.pending, null)
  assert.equal(draft.etag, serverTag(41))
  assert.equal(draft.base, BASE)
})

test("an edit back to the old value is no change", () => {
  const changed = draftWith({ max_retries: "4" })
  assert.deepEqual(changed.edits, { max_retries: "4" })
  const back = editDraft(changed, "max_retries", " 2 ")
  assert.deepEqual(back.edits, {})
  assert.deepEqual(changesOf(back).changes, [])
  assert.deepEqual(draftWith({ forwarders: "1.1.1.1\n\n9.9.9.9\n" }).edits, {})
  assert.deepEqual(draftWith({ dnssec_validation: true }).edits, {})
})

// A new row of an access list with no address gives the value of the read,
// but the row stays in the form as the user left it.
test("an access list keeps an edit of its rows that gives the value of the read", () => {
  const base = { allow_recursion: ["10.0.0.0/8"] }
  const draft = newDraft(base, serverTag(41))
  const added = editDraft(draft, "allow_recursion", '[{"deny":false,"entry":"10.0.0.0/8"},{"deny":false,"entry":""}]')
  assert.equal(Object.keys(added.edits).length, 1)
  assert.deepEqual(changesOf(added).changes, [])
  const back = editDraft(added, "allow_recursion", '[{"deny":false,"entry":"10.0.0.0/8"}]')
  assert.deepEqual(back.edits, {})
  const deny = editDraft(back, "allow_recursion", '[{"deny":true,"entry":"10.0.0.0/8"}]')
  assert.deepEqual(bodyOf(changesOf(deny).changes), { allow_recursion: ["!10.0.0.0/8"] })
})

test("an empty input on a null value is no change", () => {
  assert.deepEqual(draftWith({ root_hints: "" }).edits, {})
  assert.deepEqual(draftWith({ root_hints: "  \n " }).edits, {})
  assert.deepEqual(draftWith({ "zones.name_server": "" }).edits, {})
  const set = draftWith({ root_hints: "/etc/hints" })
  assert.deepEqual(changesOf(set).changes, [{ key: "root_hints", old: null, new: ["/etc/hints"], restart: false }])
})

test("an edit of a read-only or unknown setting is no change", () => {
  assert.deepEqual(draftWith({ api_listen: "0.0.0.0:1", unknown_key: "1" }).edits, {})
})

test("an edit of a table sends the whole list, and the same list is no change", () => {
  const entries = [{ suffix: "home.lan", to: ["192.168.1.1"] }]
  const draft = newDraft({ forward: entries }, serverTag(7))
  assert.deepEqual(editDraft(draft, "forward", JSON.stringify(entries)).edits, {})
  const added = editDraft(draft, "forward", JSON.stringify([...entries, { suffix: "corp.lan", to: ["10.0.0.1"] }]))
  assert.deepEqual(bodyOf(changesOf(added).changes), {
    forward: [...entries, { suffix: "corp.lan", to: ["10.0.0.1"] }],
  })
})

test("a writer changes the rules of who can transfer a zone, and the last Remove sends an empty list", () => {
  const rules = [{ from: ["192.0.2.53", "2001:db8::53"] }, { from: ["198.51.100.0/28"] }]
  const draft = newDraft({ "zones.transfer.allow": rules }, serverTag(7))
  assert.deepEqual(editDraft(draft, "zones.transfer.allow", JSON.stringify(rules)).edits, {})
  const changed = editDraft(draft, "zones.transfer.allow", JSON.stringify([{ from: ["192.0.2.54"] }]))
  assert.deepEqual(bodyOf(changesOf(changed).changes), { "zones.transfer.allow": [{ from: ["192.0.2.54"] }] })
  const removed = editDraft(draft, "zones.transfer.allow", "[]")
  assert.deepEqual(bodyOf(changesOf(removed).changes), { "zones.transfer.allow": [] })
})

test("an empty edits drops the pending save", () => {
  const draft: Draft = { ...draftWith({ max_retries: "4" }), pending: { key: "abc", body: { max_retries: 4 } } }
  const other = editDraft(draft, "dnssec_validation", false)
  assert.deepEqual(other.pending, { key: "abc", body: { max_retries: 4 } })
  const back = editDraft(editDraft(other, "dnssec_validation", true), "max_retries", "2")
  assert.deepEqual(back.edits, {})
  assert.equal(back.pending, null)
})

test("changesOf keeps the order of the table and marks the restart settings of the rules", () => {
  let draft = draftWith({ "zones.retry": "600" })
  draft = editDraft(draft, "max_retries", "3")
  draft = editDraft(draft, "resolution", "recurse")
  const { changes, errors } = changesOf(draft)
  assert.deepEqual(errors, {})
  assert.deepEqual(
    changes.map((change) => change.key),
    ["resolution", "max_retries", "zones.retry"],
  )
  assert.equal(
    changes.some((change) => change.restart),
    false,
  )

  let node = newDraft({ listen: ["0.0.0.0:53"], udp_workers: 4, metrics_listen: null, log_level: "info" }, serverTag(7))
  node = editDraft(node, "log_level", "debug")
  node = editDraft(node, "metrics_listen", "127.0.0.1:9100")
  node = editDraft(node, "listen", "0.0.0.0:5353")
  node = editDraft(node, "udp_workers", "8")
  assert.deepEqual(changesOf(node, rulesOf(readFixture(), "node")).changes, [
    // listen has x-restart since server 11.06 task 14 (07.01 task 9), and the
    // check of the server says whether this change waits.
    { key: "listen", old: ["0.0.0.0:53"], new: ["0.0.0.0:5353"], restart: true },
    { key: "udp_workers", old: 4, new: 8, restart: true },
    // log_level has no x-restart, so its change has no mark.
    { key: "log_level", old: "info", new: "debug", restart: false },
    { key: "metrics_listen", old: null, new: "127.0.0.1:9100", restart: true },
  ])
  assert.ok(changesOf(node).changes.every((change) => !change.restart))
})

test("changesOf gives a field error for an input that does not parse, and no change", () => {
  const { changes, errors } = changesOf(draftWith({ max_retries: "12a", resolution: "recurse" }))
  assert.deepEqual(
    changes.map((change) => change.key),
    ["resolution"],
  )
  assert.deepEqual(errors, { max_retries: { key: "settings.wholeNumber", values: {} } })
})

test("bodyOf holds only the changed keys, and an empty input on a null value sends no null", () => {
  const draft = draftWith({ "zones.retry": "600", forwarders: "8.8.8.8", root_hints: "", max_retries: "x" })
  const body = bodyOf(changesOf(draft).changes)
  assert.deepEqual(body, { forwarders: ["8.8.8.8"], "zones.retry": 600 })
  assert.equal(
    Object.values(body).some((value) => value === null),
    false,
  )
  assert.equal("zones" in body, false)
})

test("ns_ttl of [zones] goes by its dotted name, and Use the default sends a null that takes the key out", () => {
  let draft = newDraft({ ...BASE, "zones.ns_ttl": null }, serverTag(41))
  assert.deepEqual(editDraft(draft, "zones.ns_ttl", "").edits, {})
  draft = editDraft(draft, "zones.ns_ttl", "86400")
  assert.deepEqual(bodyOf(changesOf(draft).changes), { "zones.ns_ttl": 86400 })

  const set = newDraft({ ...BASE, "zones.ns_ttl": 86400 }, serverTag(42))
  const reset = editDraft(set, "zones.ns_ttl", null)
  assert.deepEqual(changesOf(reset).changes, [{ key: "zones.ns_ttl", old: 86400, new: null, restart: false }])
  assert.deepEqual(bodyOf(changesOf(reset).changes), { "zones.ns_ttl": null })
})

test("restartPhrase counts the restart settings, and gives nothing without one", () => {
  const restart = { key: "udp_workers", old: 4, new: 8, restart: true }
  const other = { key: "max_retries", old: 2, new: 3, restart: false }
  const changes = [restart, other]
  assert.deepEqual(restartPhrase(changes), { key: "settings.restartLine", values: { count: 1 } })
  assert.equal(restartPhrase([other]), null)
  assert.equal(restartPhrase([]), null)
})

test("fieldOfProblem finds the field of a setting name of the server", () => {
  assert.equal(fieldOfProblem("server", { setting: "max_retries" })?.key, "max_retries")
  assert.equal(fieldOfProblem("server", { setting: "forwarders[2]" })?.key, "forwarders")
  assert.equal(fieldOfProblem("server", { setting: "zones.retry" })?.key, "zones.retry")
  assert.equal(fieldOfProblem("server", { setting: "forward[0].to" })?.key, "forward")
  assert.equal(fieldOfProblem("server", { setting: "forward" })?.key, "forward")
  assert.equal(fieldOfProblem("server", { setting: "zones.transfer.allow[1].from" })?.key, "zones.transfer.allow")
  assert.equal(fieldOfProblem("server", { setting: "zones.transfer.allow" })?.key, "zones.transfer.allow")
  assert.equal(fieldOfProblem("server", { setting: "no_such_setting" }), null)
  assert.equal(fieldOfProblem("server", {}), null)
})

test("fieldOfProblem finds only a field of the file of the form", () => {
  // A check across both files refuses a PATCH of node.toml with a setting of
  // server.toml. The node form has no such field, so the line above the form
  // shows the refusal.
  const crossFile = { setting: "forwarders[0]", file: "server.toml" }
  assert.equal(fieldOfProblem("node", crossFile), null)
  assert.equal(fieldOfProblem("node", { setting: "forwarders[0]" }), null)
  assert.equal(fieldOfProblem("server", crossFile)?.key, "forwarders")
  assert.equal(fieldOfProblem("server", { setting: "forwarders", file: "/etc/tadoru/server.toml" })?.key, "forwarders")
  assert.equal(fieldOfProblem("server", { setting: "forwarders", file: "/etc/tadoru/node.toml" }), null)
})

const RECORD = "9f86d081884c7d659a2feaa0c55ad015"

test("a new draft takes the revision of the tag of its read", () => {
  assert.equal(newDraft(BASE, `"41.${RECORD}"`).revision, 41)
  assert.equal(newDraft(BASE, undefined).revision, null)
  assert.equal(newDraft(BASE, '"41"').revision, null)
})

test("revisionOf reads the revision of a tag of contract 2", () => {
  assert.equal(revisionOf(`"41.${RECORD}"`), 41)
  assert.equal(revisionOf(`"0.${RECORD}"`), 0)
  assert.equal(revisionOf(serverTag(9007199254740991)), 9007199254740991)
})

test("revisionOf gives null for a tag that is not of contract 2", () => {
  for (const tag of [
    '"41"',
    "41",
    `41.${RECORD}`,
    `W/"41.${RECORD}"`,
    `"041.${RECORD}"`,
    `"41.${RECORD.toUpperCase()}"`,
    `"41.${RECORD.slice(1)}"`,
    `"41.${RECORD}0"`,
    `"41.${RECORD.slice(1)}g"`,
    `"-1.${RECORD}"`,
    `".${RECORD}"`,
    `"41.${RECORD}", "42.${RECORD}"`,
    '"abc"',
    '""',
    "*",
    "",
    undefined,
  ]) {
    assert.equal(revisionOf(tag), null, String(tag))
  }
})

test("revisionOf follows a change of one character of a tag of the server", () => {
  const HEX = "0123456789abcdef"
  let seed = 7
  const next = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31)
  for (let round = 0; round < 500; round += 1) {
    const revision = 1 + (next() % 100000)
    let record = ""
    for (let digit = 0; digit < 32; digit += 1) record += HEX[next() % 16]
    const tag = `"${revision}.${record}"`
    assert.equal(revisionOf(tag), revision, tag)
    // Another lowercase hexadecimal digit of the record keeps the revision.
    const at = next() % 32
    const other = HEX[(HEX.indexOf(record[at] ?? "0") + 1 + (next() % 15)) % 16] ?? "0"
    const recordChanged = `"${revision}.${record.slice(0, at)}${other}${record.slice(at + 1)}"`
    assert.equal(revisionOf(recordChanged), revision, recordChanged)
    // A digit of the revision that keeps a canonical decimal gives that number.
    const digits = String(revision)
    const place = next() % digits.length
    const digit = String((Number(digits[place]) + 1 + (next() % 9)) % 10)
    const newDigits = `${digits.slice(0, place)}${digit}${digits.slice(place + 1)}`
    const canonical = newDigits === "0" || !newDigits.startsWith("0")
    assert.equal(revisionOf(`"${newDigits}.${record}"`), canonical ? Number(newDigits) : null, newDigits)
    // Any other character in any place gives null: a capital, a sign, a space or a quote.
    const bad = ["G", "A", "-", " ", '"', "x"][next() % 6] ?? "x"
    const where = 1 + (next() % (tag.length - 2))
    const broken = `${tag.slice(0, where)}${bad}${tag.slice(where + 1)}`
    assert.equal(revisionOf(broken), null, broken)
  }
})

test("a null input puts a setting back to its default, and is no change on a null value", () => {
  const draft = newDraft({ max_retries: 4, metrics_listen: null }, serverTag(7))
  const reset = editDraft(draft, "max_retries", null)
  assert.deepEqual(changesOf(reset).changes, [{ key: "max_retries", old: 4, new: null, restart: false }])
  assert.deepEqual(bodyOf(changesOf(reset).changes), { max_retries: null })
  assert.deepEqual(editDraft(draft, "metrics_listen", null).edits, {})
})

// Decision 410: the switch Blocking of blocking.toml sends null for on, its
// default, so the file never holds enabled = true. The change keeps true for
// the review.
test("the switch enabled sends null when it turns on, and false when it turns off", () => {
  const off = newDraft({ enabled: false }, serverTag(41))
  const on = changesOf(editDraft(off, "enabled", true)).changes
  assert.deepEqual(
    on.map((change) => [change.key, change.old, change.new]),
    [["enabled", false, true]],
  )
  assert.deepEqual(bodyOf(on), { enabled: null })

  const saved = newDraft({ enabled: true }, serverTag(41))
  assert.deepEqual(bodyOf(changesOf(editDraft(saved, "enabled", false)).changes), { enabled: false })
  const back = editDraft(editDraft(saved, "enabled", false), "enabled", true)
  assert.deepEqual(back.edits, {})
  assert.deepEqual(bodyOf(changesOf(back).changes), {})
})

test("a switch whose on is not the default still sends true", () => {
  const draft = editDraft(newDraft({ ...BASE, dnssec_validation: false }, serverTag(41)), "dnssec_validation", true)
  assert.deepEqual(bodyOf(changesOf(draft).changes), { dnssec_validation: true })
})

// docs/07-parity/01-new-settings.md, "The secret". A secret is no field of the draft: its value never
// goes into the edits, the review list or the body of a save, even where a read names it.
test("no secret is in the edits, changesOf or bodyOf, beside the field that it follows", () => {
  for (const secret of SECRETS) {
    let draft = newDraft({ [secret.after]: null, [secret.name]: null }, serverTag(41))
    draft = editDraft(draft, secret.after, "/etc/tadoru/server.p12")
    draft = editDraft(draft, secret.name, "a password")
    assert.deepEqual(Object.keys(draft.edits), [secret.after], secret.name)
    const changes = changesOf(draft)
    assert.deepEqual(
      changes.changes.map((change) => change.key),
      [secret.after],
    )
    assert.deepEqual(bodyOf(changes.changes), { [secret.after]: "/etc/tadoru/server.p12" })
  }
})

// 07.01 task 14: two sets with the same words are one value, so the words of
// the read in another order are no change, and a save sends the picked words.
test("a set with the words of the read in another order is no change, and a new pick is one", () => {
  const base = newDraft({ outbound_proxy_for: ["acme", "blocklists"] }, serverTag(41))
  assert.deepEqual(editDraft(base, "outbound_proxy_for", "blocklists\nacme").edits, {})
  const draft = editDraft(base, "outbound_proxy_for", "blocklists\nacme\nforwarders")
  const { changes, errors } = changesOf(draft, rulesOf(readFixture(), "node"))
  assert.deepEqual(errors, {})
  assert.deepEqual(changes, [
    {
      key: "outbound_proxy_for",
      old: ["acme", "blocklists"],
      new: ["blocklists", "acme", "forwarders"],
      restart: false,
    },
  ])
  assert.deepEqual(bodyOf(changes), { outbound_proxy_for: ["blocklists", "acme", "forwarders"] })
  const none = changesOf(editDraft(base, "outbound_proxy_for", "")).changes
  assert.deepEqual(none[0]?.new, [])
})
