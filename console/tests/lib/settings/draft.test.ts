import assert from "node:assert/strict"
import { test } from "node:test"

import {
  bodyOf,
  changesOf,
  type Draft,
  editDraft,
  etagOf,
  fieldOfProblem,
  newDraft,
  restartPhrase,
  revisionOf,
} from "../../../lib/settings/draft.ts"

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
  let draft = newDraft(BASE, '"41"')
  for (const [key, input] of Object.entries(edits)) draft = editDraft(draft, key, input)
  return draft
}

test("a new draft has no edits and no pending save", () => {
  const draft = newDraft(BASE, '"41"')
  assert.deepEqual(draft.edits, {})
  assert.equal(draft.pending, null)
  assert.equal(draft.etag, '"41"')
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

test("an empty input on a null value is no change", () => {
  assert.deepEqual(draftWith({ root_hints: "" }).edits, {})
  assert.deepEqual(draftWith({ root_hints: "  \n " }).edits, {})
  assert.deepEqual(draftWith({ "zones.name_server": "" }).edits, {})
  const set = draftWith({ root_hints: "/etc/hints" })
  assert.deepEqual(changesOf(set).changes, [{ key: "root_hints", old: null, new: ["/etc/hints"], restart: false }])
})

test("an edit of a read-only or unknown setting is no change", () => {
  assert.deepEqual(draftWith({ forward: "x", api_listen: "0.0.0.0:1", unknown_key: "1" }).edits, {})
})

test("an empty edits drops the pending save", () => {
  const draft: Draft = { ...draftWith({ max_retries: "4" }), pending: { key: "abc", body: { max_retries: 4 } } }
  const other = editDraft(draft, "dnssec_validation", false)
  assert.deepEqual(other.pending, { key: "abc", body: { max_retries: 4 } })
  const back = editDraft(editDraft(other, "dnssec_validation", true), "max_retries", "2")
  assert.deepEqual(back.edits, {})
  assert.equal(back.pending, null)
})

test("changesOf keeps the order of the table and marks the restart settings", () => {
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

  let node = newDraft({ listen: ["0.0.0.0:53"], udp_workers: 4, metrics_listen: null }, '"7"')
  node = editDraft(node, "metrics_listen", "127.0.0.1:9100")
  node = editDraft(node, "listen", "0.0.0.0:5353")
  node = editDraft(node, "udp_workers", "8")
  assert.deepEqual(changesOf(node).changes, [
    { key: "listen", old: ["0.0.0.0:53"], new: ["0.0.0.0:5353"], restart: false },
    { key: "udp_workers", old: 4, new: 8, restart: true },
    { key: "metrics_listen", old: null, new: "127.0.0.1:9100", restart: true },
  ])
})

test("changesOf gives a field error for an input that does not parse, and no change", () => {
  const { changes, errors } = changesOf(draftWith({ max_retries: "12a", resolution: "recurse" }))
  assert.deepEqual(
    changes.map((change) => change.key),
    ["resolution"],
  )
  assert.deepEqual(errors, { max_retries: { key: "settings.wholeNumber", values: {} } })
})

test("bodyOf holds only the changed keys, never a null, and zones.retry by its dotted name", () => {
  const draft = draftWith({ "zones.retry": "600", forwarders: "8.8.8.8", root_hints: "", max_retries: "x" })
  const body = bodyOf(changesOf(draft).changes)
  assert.deepEqual(body, { forwarders: ["8.8.8.8"], "zones.retry": 600 })
  assert.equal(
    Object.values(body).some((value) => value === null),
    false,
  )
  assert.equal("zones" in body, false)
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
  assert.equal(fieldOfProblem("server", { setting: "forward[0].to" }), null)
  assert.equal(fieldOfProblem("server", { setting: "forward" }), null)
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

test("etagOf gives the ETag of a revision, which revisionOf reads back", () => {
  assert.equal(etagOf(43), '"43"')
  assert.equal(revisionOf(etagOf(43)), 43)
})

test("revisionOf reads the number of an ETag", () => {
  assert.equal(revisionOf('"41"'), 41)
  assert.equal(revisionOf("41"), 41)
  assert.equal(revisionOf('"abc"'), null)
  assert.equal(revisionOf('W/"41"'), null)
  assert.equal(revisionOf('""'), null)
  assert.equal(revisionOf(undefined), null)
})
