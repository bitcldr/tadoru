import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { Result } from "../../../../lib/api/client.ts"
import { NETWORK_PROBLEM_TYPE, type Problem } from "../../../../lib/api/problem.ts"
import type {
  ConvertChecked,
  Converted,
  ConvertZone,
  SecondaryRow,
  StubRow,
  ZoneRow,
} from "../../../../lib/api/zones.ts"
import type { SentOutcome } from "../../../../lib/drafts/save.ts"
import {
  becomesStub,
  convertBody,
  convertCheck,
  convertCheckLines,
  type ConvertDraft,
  convertEdited,
  convertKey,
  convertKeysAfter,
  convertKeysChecked,
  convertKeysStale,
  convertMissing,
  convertNotes,
  convertReads,
  convertReview,
  convertStart,
  convertStep,
  dropsRecords,
  freeId,
  journalHint,
  kindNow,
  mayHaveLanded,
  NO_KEYS,
  pendingMove,
  placeOf,
  settingPhrase,
  targetOfBody,
  targetsOf,
} from "../../../../features/zones/convert/convert.ts"
import { english } from "../../../helpers.ts"

const TAG = '"7.0123"'
const NEWER = '"8.4567"'

const STUB: StubRow = { source: "learned", servers: [], dnssec: "validate", rebind_protection: true }

function zone(parts: Partial<ZoneRow> = {}): ZoneRow {
  return {
    id: "home-arpa",
    name: "home.arpa.",
    kind: "primary",
    enabled: true,
    signed: false,
    state: "dynamic",
    ...parts,
  }
}

const learned = (stub: Partial<StubRow> = {}) =>
  zone({ id: "corp-example", name: "corp.example.", kind: "stub", state: "static", stub: { ...STUB, ...stub } })
const listed = () => learned({ source: "static", servers: [{ name: "dc1.corp.example.", addresses: ["10.0.0.53"] }] })

const secondary = (primaries = ["10.0.0.53:53"], parts: Partial<ZoneRow> = {}) =>
  zone({
    id: "corp-example",
    name: "corp.example.",
    kind: "secondary",
    state: "static",
    // The form reads the primaries alone.
    secondary: { primaries } as SecondaryRow,
    ...parts,
  })

const problem = (status: number, type: string, more: Partial<Problem> = {}): Problem => ({
  status,
  type: `/problems/${type}`,
  title: type,
  ...more,
})

const draftOf = (parts: Partial<ConvertDraft>): ConvertDraft => ({ ...convertStart(zone(), null), ...parts })

// A random source that gives the same bytes each time, so a new key is known.
const random = (fill: number) => (bytes: Uint8Array<ArrayBuffer>) => bytes.fill(fill)

test("kindNow names a primary, a learned and a static stub and a secondary, and nothing for a kind it does not know", () => {
  assert.equal(kindNow(zone()), "primary")
  assert.equal(kindNow(learned()), "learned")
  assert.equal(kindNow(listed()), "static")
  assert.equal(kindNow(zone({ kind: "stub" })), null)
  assert.equal(kindNow(secondary()), "secondary")
  // The server refuses a change of a member that a secondary catalog zone made.
  assert.equal(kindNow(secondary([], { made_by: "catalog" })), null)
  assert.equal(kindNow(zone({ kind: "secondary_catalog" })), null)
})

// The kinds that a zone can change from are a union of the console. The local root is a kind of
// the server that takes no convert, so it stays out of the union and of its two maps.
test("kindNow gives nothing for the local root, so its page offers no change of kind", () => {
  assert.equal(kindNow(zone({ kind: "local_root", name: "." })), null)
})

test("targetsOf never offers the kind and the source that the zone has now", () => {
  assert.deepEqual(targetsOf("primary"), ["learned", "listed", "secondary"])
  assert.deepEqual(targetsOf("static"), ["primary", "learned", "secondary"])
  assert.deepEqual(targetsOf("learned"), ["primary", "listed", "secondary"])
  assert.deepEqual(targetsOf("secondary"), ["primary", "learned", "listed"])
})

test("convertBody of each of the six changes holds only the keys of the target", () => {
  const primary = zone()
  const servers = [{ name: "dc1.home.arpa", addresses: "10.0.0.53\n" }]
  const full = draftOf({
    primaries: "10.0.0.53\n\n10.0.0.54",
    servers,
    nameServer: "ns.home.arpa",
    addresses: "1.2.3.4",
  })
  assert.deepEqual(convertBody({ ...full, target: "learned" }, primary), {
    kind: "stub",
    primaries: ["10.0.0.53", "10.0.0.54"],
  })
  assert.deepEqual(convertBody({ ...full, target: "listed" }, primary), {
    kind: "stub",
    servers: [{ name: "dc1.home.arpa", addresses: ["10.0.0.53"] }],
  })
  assert.deepEqual(convertBody({ ...full, target: "primary" }, primary), {
    kind: "primary",
    name_server: "ns.home.arpa",
    addresses: ["1.2.3.4"],
  })
  const stub = listed()
  assert.deepEqual(convertBody({ ...full, id: stub.id, target: "primary", nameServer: "" }, stub), {
    kind: "primary",
    addresses: ["1.2.3.4"],
  })
  assert.deepEqual(convertBody({ ...full, id: stub.id, target: "learned" }, stub), {
    kind: "stub",
    primaries: ["10.0.0.53", "10.0.0.54"],
  })
  // A server outside the zone sends no addresses, as Add does.
  const out = [{ name: "ns.elsewhere.example", addresses: "10.0.0.9" }]
  assert.deepEqual(convertBody({ ...full, id: "corp-example", target: "listed", servers: out }, learned()), {
    kind: "stub",
    servers: [{ name: "ns.elsewhere.example" }],
  })
})

test("convertBody sends no name, dnssec or rebind protection, the serial only where chosen, and id only for a move", () => {
  const body = convertBody(draftOf({ target: "primary", serial: "date", id: " home-arpa-2 " }), zone())
  assert.deepEqual(body, { kind: "primary", serial: "date", id: "home-arpa-2" })
  for (const key of ["name", "dnssec", "rebind_protection"]) assert.ok(!(key in body), key)
  const same = convertBody(draftOf({ target: "primary", id: "home-arpa" }), zone())
  assert.ok(!("id" in same))
  assert.ok(!("serial" in same))
  // A name server outside the zone shows no addresses, so they stay out.
  const outside = convertBody(
    draftOf({ target: "primary", nameServer: "ns.isp.example", addresses: "1.2.3.4" }),
    zone(),
  )
  assert.ok(!("addresses" in outside))
})

test("convertStart starts a learned stub with the servers that it learned, and one empty row where it has none", () => {
  const withServers = learned({ servers: [{ name: "dc1.corp.example.", addresses: ["10.0.0.53", "10.0.0.54"] }] })
  const start = convertStart(withServers, null)
  assert.equal(start.target, "primary")
  assert.deepEqual(start.servers, [{ name: "dc1.corp.example", addresses: "10.0.0.53\n10.0.0.54" }])
  assert.deepEqual(convertStart(learned(), null).servers, [{ name: "", addresses: "" }])
  assert.deepEqual(convertStart(zone(), null).servers, [{ name: "", addresses: "" }])
  assert.equal(convertStart(zone(), null).target, "learned")
  assert.equal(convertStart(listed(), null).target, "primary")
})

test("convertStart keeps the id, and offers a free id where the id may hold a journal", () => {
  assert.equal(convertStart(zone(), null).id, "home-arpa")
  assert.equal(convertStart(zone({ journal: false }), ["home-arpa"]).id, "home-arpa")
  assert.equal(convertStart(zone({ journal: true }), ["home-arpa", "home-arpa-2"]).id, "home-arpa-3")
  assert.equal(journalHint(zone({ journal: true })), true)
  assert.equal(journalHint(zone({ journal: false })), false)
  assert.equal(journalHint(zone()), false)
})

test("freeId cuts the base by the length of the suffix, and takes -2 where the list is not read", () => {
  const long = "a".repeat(40)
  assert.equal(freeId(long, []), `${"a".repeat(38)}-2`)
  assert.equal(freeId(long, null).length, 40)
  const nine = Array.from({ length: 8 }, (_, at) => `${"a".repeat(38)}-${at + 2}`)
  assert.equal(freeId(long, nine), `${"a".repeat(37)}-10`)
  assert.equal(freeId("home-arpa", null), "home-arpa-2")
  // A hyphen at the cut goes, so the id never holds two hyphens in a row.
  assert.equal(freeId(`${"a".repeat(37)}-b`, []), `${"a".repeat(37)}-2`)
})

test("convertEdited is false for the form as it opened and for a change taken back", () => {
  const start = convertStart(zone(), null)
  assert.equal(convertEdited(start, start), false)
  assert.equal(convertEdited(start, { ...start, primaries: "10.0.0.53" }), true)
  assert.equal(convertEdited(start, { ...start, primaries: "" }), false)
  assert.equal(convertEdited(start, { ...start, target: "listed" }), true)
})

test("convertMissing names the row of a server inside the zone with no address, for the listed target alone", () => {
  const servers = [
    { name: "ns.elsewhere.example", addresses: "" },
    { name: "dc1.home.arpa", addresses: "" },
  ]
  assert.equal(convertMissing(draftOf({ target: "listed", servers }), "home.arpa."), 1)
  assert.equal(convertMissing(draftOf({ target: "learned", servers }), "home.arpa."), null)
})

test("placeOf puts a refusal under a field that shows, and above for kind, no setting or a hidden field", () => {
  assert.deepEqual(placeOf(problem(422, "invalid-zone", { setting: "primaries" }), "learned"), {
    kind: "field",
    field: "primaries",
  })
  assert.deepEqual(placeOf(problem(422, "invalid-zone", { setting: "servers[1].addresses" }), "listed"), {
    kind: "field",
    field: "servers",
  })
  assert.deepEqual(placeOf(problem(422, "zone-journal", { setting: "id" }), "primary"), { kind: "field", field: "id" })
  assert.deepEqual(placeOf(problem(422, "invalid-zone", { setting: "name_server" }), "primary"), {
    kind: "field",
    field: "nameServer",
  })
  assert.deepEqual(placeOf(problem(422, "invalid-zone", { setting: "primaries" }), "primary"), { kind: "above" })
  assert.deepEqual(placeOf(problem(422, "same-kind", { setting: "kind" }), "primary"), { kind: "above" })
  assert.deepEqual(placeOf(problem(422, "new-zone"), "primary"), { kind: "above" })
})

const checked = (parts: Partial<ConvertChecked> = {}): Result<ConvertChecked> => ({
  ok: true,
  etag: undefined,
  data: {
    revision: 411,
    unchanged: false,
    zone: "home-arpa",
    carried: ["enabled"],
    dropped: ["update"],
    results_owed: false,
    ...parts,
  },
})
const refusedWith = (p: Problem): Result<ConvertChecked> => ({ ok: false, problem: p })

test("convertCheck gives the lists of a check that passes, and the revision of a key that landed", () => {
  assert.deepEqual(convertCheck(checked(), "learned"), {
    kind: "accepted",
    zone: "home-arpa",
    carried: ["enabled"],
    dropped: ["update"],
    already: null,
    command: null,
    provisional: false,
  })
  const landed = convertCheck(checked({ unchanged: true, command: "api:1", revision: 412, zone: "x-2" }), "learned")
  assert.equal(landed.kind === "accepted" && landed.already, 412)
  // unchanged with no command is the same body against the same revision: it did not land by this key.
  const same = convertCheck(checked({ unchanged: true }), "learned")
  assert.equal(same.kind === "accepted" && same.already, null)
  const owed = convertCheck(checked({ results_owed: true }), "learned")
  assert.equal(owed.kind === "accepted" && owed.provisional, true)
  assert.equal(convertCheckLines(owed).length, 2)
})

test("convertCheck of each problem", () => {
  const kind = (p: Problem) => convertCheck(refusedWith(p), "learned").kind
  assert.equal(kind(problem(404, "not-found")), "gone")
  assert.equal(kind(problem(503, "still-checking")), "unsettled")
  assert.equal(kind(problem(0, "network", { type: NETWORK_PROBLEM_TYPE })), "unsettled")
  assert.equal(kind(problem(409, "stale-revision")), "stale")
  assert.equal(kind(problem(409, "zone-exists", { setting: "id" })), "refused")
  assert.equal(kind(problem(409, "unfinished")), "failed")
  assert.equal(kind(problem(422, "zone-journal", { setting: "id" })), "refused")
  assert.equal(kind(problem(500, "internal")), "failed")
  assert.equal(kind(problem(429, "too-many")), "failed")
  const replay = convertCheck(refusedWith(problem(409, "already-refused", { setting: "id" })), "learned")
  assert.deepEqual(replay.kind === "refused" && replay.place, { kind: "above" })
  const refused = convertCheck(
    refusedWith(problem(422, "invalid-zone", { setting: "primaries", results_owed: true })),
    "learned",
  )
  assert.deepEqual(refused.kind === "refused" && refused.place, { kind: "field", field: "primaries" })
  assert.deepEqual(
    convertCheckLines(refused).map((line) => line.tone),
    ["crimson", "ochre"],
  )
})

test("convertCheckLines gives one line for the run, a stale read and a check that did not finish, and none for a failure", () => {
  assert.equal(convertCheckLines({ kind: "checking" })[0]?.tone, "busy")
  assert.equal(
    convertCheckLines(convertCheck(refusedWith(problem(409, "stale-revision")), "primary"))[0]?.tone,
    "ochre",
  )
  assert.equal(convertCheckLines(convertCheck(refusedWith(problem(503, "busy")), "primary"))[0]?.tone, "ochre")
  assert.deepEqual(convertCheckLines(convertCheck(refusedWith(problem(500, "internal")), "primary")), [])
  assert.deepEqual(convertCheckLines(null), [])
})

test("convertReview names the records of each change, the id after it, and one fact for each setting", () => {
  const recordsOf = (z: ZoneRow, body: Parameters<typeof convertReview>[1]) =>
    convertReview(z, body, null).facts.find(
      (fact) => typeof fact.value !== "string" && fact.label.key.endsWith("records"),
    )?.value
  const primary = zone({ records: 14 })
  assert.deepEqual(recordsOf(primary, { kind: "stub", primaries: ["10.0.0.53"] }), {
    key: "zones.convert.records.fromPrimary",
    values: { count: 14 },
  })
  assert.deepEqual(recordsOf(listed(), { kind: "primary" }), {
    key: "zones.convert.records.toPrimaryFromStatic",
    values: {},
  })
  assert.deepEqual(recordsOf(learned(), { kind: "primary" }), { key: "zones.convert.records.toPrimary", values: {} })
  assert.deepEqual(recordsOf(learned(), { kind: "stub", servers: [{ name: "a" }] }), {
    key: "zones.convert.records.toListed",
    values: {},
  })
  assert.deepEqual(recordsOf(listed(), { kind: "stub", primaries: ["1.2.3.4"] }), {
    key: "zones.convert.records.toLearned",
    values: {},
  })
  const accepted = convertCheck(
    checked({ zone: "home-arpa-2", carried: ["enabled"], dropped: ["update", "x_new"] }),
    "learned",
  )
  const review = convertReview(primary, { kind: "stub", primaries: ["10.0.0.53"], id: "home-arpa-2" }, accepted)
  assert.deepEqual(review.line, { key: "zones.convert.line.primary.learned", values: { name: "home.arpa" } })
  assert.deepEqual(review.facts[0], {
    label: { key: "zones.convert.fact.id", values: {} },
    value: "home-arpa-2",
    mono: true,
  })
  const settings = review.facts.filter((fact) => /carried|dropped/.test(fact.label.key)).map((fact) => fact.value)
  assert.deepEqual(settings, [
    { key: "zones.convert.setting.enabled", values: {} },
    { key: "zones.convert.setting.update", values: {} },
    "x_new",
  ])
  const none = convertReview(primary, { kind: "primary" }, convertCheck(checked({ dropped: [] }), "primary"))
  assert.ok(none.facts.some((fact) => typeof fact.value !== "string" && fact.value.key === "zones.convert.fact.none"))
  // Before the answer, the review shows no settings.
  assert.ok(
    !convertReview(primary, { kind: "primary" }, null).facts.some((fact) => /carried|dropped/.test(fact.label.key)),
  )
  assert.deepEqual(settingPhrase("transfer"), { key: "zones.convert.setting.transfer", values: {} })
})

// The settings that a zone.toml can hold, as the manual of the server names them: the keys of the
// table of zone.toml, and those that a convert carries or drops. `name` and `kind` are in neither
// list of the answer, and `carried` is a word of the answer.
test("the review has words for each setting that the server carries or drops, and for no other", () => {
  const manual = (page: string, start: string, end: string) => {
    const text = readFileSync(new URL(`../../../../../docs/server/${page}.md`, import.meta.url), "utf8")
    const from = text.indexOf(start)
    const to = text.indexOf(end, from)
    assert.ok(from !== -1 && to !== -1, `${page}: ${start}`)
    return text.slice(from, to)
  }
  const table = manual("configuration", "## `zones/<zone-id>/zone.toml`", "`default_ttl`, `ns_ttl`, `serial` and")
  const lists = manual(
    "zones",
    "The server writes the new `zone.toml` from the old one",
    "Every other line of the file",
  )
  const keys = new Set(
    [...table.matchAll(/^\| `([a-z_]+)`/gm), ...lists.matchAll(/`([a-z_]+)`/g)].map((match) => String(match[1])),
  )
  for (const word of ["name", "kind", "carried"]) keys.delete(word)
  assert.deepEqual(Object.keys(english("zones.convert.setting") as object).sort(), [...keys].sort())
  for (const key of keys) assert.deepEqual(settingPhrase(key), { key: `zones.convert.setting.${key}`, values: {} })
})

test("dropsRecords and targetOfBody", () => {
  assert.equal(dropsRecords("primary", "learned"), true)
  assert.equal(dropsRecords("primary", "listed"), true)
  assert.equal(dropsRecords("static", "primary"), false)
  assert.equal(dropsRecords("learned", "listed"), false)
  assert.equal(targetOfBody({ kind: "primary" }), "primary")
  assert.equal(targetOfBody({ kind: "stub", primaries: ["a"] }), "learned")
  assert.equal(targetOfBody({ kind: "stub", servers: [] }), "listed")
})

const ANSWER: Converted = { revision: 413, command: "api:1", zone: "home-arpa", carried: [], dropped: [] }
const failedWith = (p: Problem): SentOutcome<Converted> => ({ kind: "failed", problem: p })

test("convertStep of each answer of the save", () => {
  assert.deepEqual(convertStep({ kind: "saved", answer: ANSWER }, "learned"), { kind: "saved", answer: ANSWER })
  assert.deepEqual(convertStep({ kind: "aborted" }, "learned"), { kind: "aborted" })
  assert.deepEqual(convertStep({ kind: "conflict", problem: problem(409, "stale-revision") }, "learned"), {
    kind: "stale",
  })
  const journal = problem(422, "zone-journal", { setting: "id" })
  assert.deepEqual(convertStep({ kind: "refused", problem: journal, replay: false }, "learned"), {
    kind: "form",
    problem: journal,
    place: { kind: "field", field: "id" },
  })
  const replay = problem(409, "already-refused")
  assert.deepEqual(convertStep({ kind: "refused", problem: replay, replay: true }, "learned"), {
    kind: "review",
    problem: replay,
  })
  // A configuration that does not verify stays on the review, with its file and its setting.
  const config = problem(422, "invalid-configuration", { file: "zones/home-arpa", setting: "zones" })
  assert.deepEqual(convertStep({ kind: "refused", problem: config, replay: false }, "learned"), {
    kind: "review",
    problem: config,
  })
  const newZone = problem(422, "new-zone")
  assert.deepEqual(convertStep({ kind: "refused", problem: newZone, replay: false }, "primary"), {
    kind: "form",
    problem: newZone,
    place: { kind: "above" },
  })
  assert.deepEqual(convertStep(failedWith(problem(404, "not-found")), "learned"), { kind: "gone" })
  assert.deepEqual(convertStep(failedWith(problem(409, "zone-frozen")), "learned"), { kind: "frozen" })
  const exists = problem(409, "zone-exists", { setting: "id" })
  assert.deepEqual(convertStep(failedWith(exists), "learned"), {
    kind: "form",
    problem: exists,
    place: { kind: "field", field: "id" },
  })
  const internal = problem(500, "internal")
  assert.deepEqual(convertStep(failedWith(internal), "learned"), { kind: "unknown", problem: internal })
  const ledger = problem(503, "ledger-unread")
  assert.deepEqual(convertStep(failedWith(ledger), "learned"), { kind: "unknown", problem: ledger })
  const moving = problem(503, "configuration-moving")
  assert.deepEqual(convertStep(failedWith(moving), "learned"), { kind: "review", problem: moving })
  const kindProblem = problem(409, "zone-kind")
  assert.deepEqual(convertStep(failedWith(kindProblem), "learned"), { kind: "review", problem: kindProblem })
  const network = problem(0, "network", { type: NETWORK_PROBLEM_TYPE })
  assert.deepEqual(convertStep({ kind: "unknown", problem: network }, "learned"), { kind: "unknown", problem: network })
})

const BODY: ConvertZone = { kind: "stub", primaries: ["10.0.0.53"] }

test("convertKey takes the pending key and its first tag, then the key of the check, else a new key", () => {
  const first = convertKey(NO_KEYS, BODY, TAG, random(1))
  assert.equal(first.tag, TAG)
  // A check keeps its key, and a save of the same body sends it, with the tag of now.
  const afterCheck = convertKeysChecked(NO_KEYS, first)
  assert.deepEqual(convertKey(afterCheck, BODY, NEWER, random(2)), { key: first.key, body: BODY, tag: NEWER })
  // A pending send of the same body keeps its key and its first tag.
  const pending = { ...afterCheck, pending: first }
  assert.deepEqual(convertKey(pending, BODY, NEWER, random(3)), first)
  // Another body takes a new key.
  assert.notEqual(convertKey(pending, { kind: "primary" }, NEWER, random(4)).key, first.key)
})

test("convertKeysAfter keeps the key after no answer and an answer kept nowhere, and drops the key of the check", () => {
  const sent = convertKey(NO_KEYS, BODY, TAG, random(1))
  const keys = { pending: sent, checked: { key: sent.key, body: BODY } }
  // The server kept nothing of these, so the key stays and the next send takes the tag of the latest read.
  for (const status of [0, 408, 429, 503]) {
    assert.deepEqual(
      convertKeysAfter(keys, sent, failedWith(problem(status, "x"))),
      { pending: { ...sent, tag: null }, checked: null },
      String(status),
    )
  }
  // These can come after a convert that landed, so the key and the first tag stay.
  for (const answer of [problem(500, "internal"), problem(503, "ledger-unread")]) {
    assert.deepEqual(convertKeysAfter(keys, sent, failedWith(answer)), { pending: sent, checked: null }, answer.type)
  }
  assert.deepEqual(convertKeysAfter(keys, sent, { kind: "unknown", problem: problem(0, "network") }), {
    pending: sent,
    checked: null,
  })
  // A page that closed keeps both.
  assert.deepEqual(convertKeysAfter(keys, sent, { kind: "aborted" }), { pending: sent, checked: keys.checked })
  for (const outcome of [
    { kind: "saved", answer: ANSWER },
    { kind: "refused", problem: problem(422, "invalid-zone"), replay: false },
    { kind: "conflict", problem: problem(409, "stale-revision") },
    failedWith(problem(409, "zone-exists")),
    failedWith(problem(404, "not-found")),
  ] as const) {
    assert.deepEqual(convertKeysAfter(keys, sent, outcome), NO_KEYS, outcome.kind)
  }
})

test("a refused save and then a save or a check of the same body sends a new key", () => {
  const sent = convertKey(NO_KEYS, BODY, TAG, random(1))
  const checkedKeys = convertKeysChecked(NO_KEYS, sent)
  const after = convertKeysAfter({ ...checkedKeys, pending: sent }, sent, {
    kind: "refused",
    problem: problem(422, "invalid-zone"),
    replay: false,
  })
  assert.notEqual(convertKey(after, BODY, TAG, random(9)).key, sent.key)
})

test("pendingMove names the id of a pending send that moves the zone", () => {
  assert.equal(pendingMove(NO_KEYS), null)
  const move = convertKey(NO_KEYS, { ...BODY, id: "home-arpa-2" }, TAG, random(1))
  assert.equal(pendingMove({ pending: move, checked: null }), "home-arpa-2")
  assert.equal(pendingMove({ pending: convertKey(NO_KEYS, BODY, TAG, random(1)), checked: null }), null)
})

test("convertReads never reads the old id of a move whose outcome is not known", () => {
  const saved: SentOutcome<Converted> = { kind: "saved", answer: { ...ANSWER, zone: "home-arpa-2" } }
  assert.deepEqual(convertReads("home-arpa", "home-arpa-2", saved), { kind: "zone-file", id: "home-arpa-2" })
  assert.deepEqual(convertReads("home-arpa", "home-arpa-2", { kind: "unknown", problem: problem(0, "network") }), {
    kind: "zone-list",
  })
  assert.deepEqual(convertReads("home-arpa", "home-arpa-2", failedWith(problem(500, "internal"))), {
    kind: "zone-list",
  })
  assert.deepEqual(convertReads("home-arpa", null, failedWith(problem(500, "internal"))), {
    kind: "zone-file",
    id: "home-arpa",
  })
  assert.deepEqual(convertReads("home-arpa", "home-arpa-2", failedWith(problem(409, "zone-exists"))), {
    kind: "zone-file",
    id: "home-arpa",
  })
  assert.deepEqual(convertReads("home-arpa", null, failedWith(problem(404, "not-found"))), { kind: "zone-list" })
  assert.equal(convertReads("home-arpa", null, { kind: "aborted" }), null)
})

test("a resend after an answer kept nowhere sends the key with the tag of the latest read", () => {
  const sent = convertKey(NO_KEYS, BODY, TAG, random(1))
  const after = convertKeysAfter({ pending: sent, checked: null }, sent, failedWith(problem(429, "too-many")))
  assert.deepEqual(convertKey(after, BODY, NEWER, random(2)), { key: sent.key, body: BODY, tag: NEWER })
  // After no answer the resend keeps the first tag.
  const unknown = convertKeysAfter({ pending: sent, checked: null }, sent, {
    kind: "unknown",
    problem: problem(0, "x"),
  })
  assert.deepEqual(convertKey(unknown, BODY, NEWER, random(2)), sent)
})

test("mayHaveLanded holds for no answer, a closed page, a 500 and a ledger that did not answer", () => {
  assert.equal(mayHaveLanded({ kind: "unknown", problem: problem(0, "network") }), true)
  assert.equal(mayHaveLanded({ kind: "aborted" }), true)
  assert.equal(mayHaveLanded(failedWith(problem(500, "internal"))), true)
  assert.equal(mayHaveLanded(failedWith(problem(503, "ledger-unread"))), true)
  assert.equal(mayHaveLanded(failedWith(problem(503, "configuration-moving"))), false)
  assert.equal(mayHaveLanded(failedWith(problem(408, "body-too-slow"))), false)
  assert.equal(mayHaveLanded({ kind: "conflict", problem: problem(409, "stale-revision") }), false)
})

test("a stale check of the pending body keeps its key and drops its first tag", () => {
  const sent = convertKey(NO_KEYS, BODY, TAG, random(1))
  const stale = convertKeysStale({ pending: sent, checked: null }, BODY)
  assert.deepEqual(stale.pending, { ...sent, tag: null })
  assert.deepEqual(convertKey(stale, BODY, NEWER, random(2)), { key: sent.key, body: BODY, tag: NEWER })
  // Another body leaves the pending send as it is.
  assert.deepEqual(convertKeysStale({ pending: sent, checked: null }, { kind: "primary" }).pending, sent)
  assert.deepEqual(convertKeysStale(NO_KEYS, BODY), NO_KEYS)
})

test("convertBody to a secondary holds its primaries alone, and from one to a primary the serial alone", () => {
  const full = draftOf({
    primaries: "tls://10.0.0.53\n\ntls://10.0.0.54",
    nameServer: "ns.corp.example",
    addresses: "1.2.3.4",
    serial: "date",
    id: "corp-example",
  })
  for (const from of [zone({ id: "corp-example" }), listed(), learned()]) {
    assert.deepEqual(convertBody({ ...full, target: "secondary" }, from), {
      kind: "secondary",
      primaries: ["tls://10.0.0.53", "tls://10.0.0.54"],
    })
  }
  // The records come from the copy, so the route refuses a name server and addresses.
  assert.deepEqual(convertBody({ ...full, target: "primary" }, secondary()), { kind: "primary", serial: "date" })
  assert.deepEqual(convertBody({ ...full, target: "primary", nameServer: "", serial: "default" }, secondary()), {
    kind: "primary",
  })
  assert.deepEqual(convertBody({ ...full, target: "learned", primaries: "10.0.0.53", id: "x" }, secondary()), {
    kind: "stub",
    primaries: ["10.0.0.53"],
    id: "x",
  })
})

test("convertStart starts Primaries with those of the zone, and with none of a secondary over TLS or QUIC", () => {
  assert.equal(convertStart(learned({ primaries: ["10.0.0.53", "10.0.0.54"] }), null).primaries, "10.0.0.53\n10.0.0.54")
  assert.equal(convertStart(secondary(["10.0.0.53:53"]), null).primaries, "10.0.0.53:53")
  assert.equal(convertStart(secondary(["tls://ns1.corp.example (10.0.0.53)"]), null).primaries, "")
  assert.equal(convertStart(listed(), null).primaries, "")
  assert.equal(convertStart(zone(), null).primaries, "")
  assert.equal(convertStart(secondary(), null).target, "primary")
})

test("placeOf puts a refusal of an entry of the primaries under Primaries of a secondary", () => {
  assert.deepEqual(placeOf(problem(422, "invalid-configuration", { setting: "primaries[1]" }), "secondary"), {
    kind: "field",
    field: "primaries",
  })
  assert.deepEqual(placeOf(problem(409, "zone-unloaded"), "primary"), { kind: "above" })
  assert.deepEqual(placeOf(problem(409, "zone-kind", { setting: "kind" }), "learned"), { kind: "above" })
})

test("convertReview of each pair of a secondary: its line, its keys and what happens to the records", () => {
  const facts = (from: ZoneRow, body: ConvertZone) => {
    const { line, facts } = convertReview(from, body, null)
    const short = (key: string) => key.replace("zones.convert.", "")
    return [
      short(line.key),
      ...facts.map((fact) => [
        fact.label.key.replace("zones.convert.fact.", ""),
        typeof fact.value === "string" ? fact.value : short(fact.value.key),
      ]),
    ]
  }
  const id = ["id", "corp-example"]
  const primaries = { primaries: ["10.0.0.53"] }
  const primary = ["primary", "10.0.0.53"]
  assert.deepEqual(facts(zone({ id: "corp-example", records: 3 }), { kind: "secondary", ...primaries }), [
    "line.primary.secondary",
    id,
    primary,
    ["records", "records.fromPrimary"],
  ])
  assert.deepEqual(facts(listed(), { kind: "secondary", ...primaries }), [
    "line.static.secondary",
    id,
    primary,
    ["records", "records.toSecondary"],
  ])
  assert.deepEqual(facts(learned(), { kind: "secondary", ...primaries }), [
    "line.learned.secondary",
    id,
    primary,
    ["records", "records.toSecondary"],
  ])
  // No fact names a name server, because the server writes no NS record.
  assert.deepEqual(facts(secondary(), { kind: "primary" }), [
    "line.secondary.primary",
    id,
    ["serial", "fact.serialDefault"],
    ["records", "records.toPrimaryFromCopy"],
  ])
  assert.deepEqual(facts(secondary(), { kind: "stub", ...primaries }), [
    "line.secondary.learned",
    id,
    primary,
    ["records", "records.toLearnedFromCopy"],
  ])
  assert.deepEqual(facts(secondary(), { kind: "stub", servers: [{ name: "ns.example.net" }] }), [
    "line.secondary.listed",
    id,
    ["server", "ns.example.net"],
    ["records", "records.toListedFromCopy"],
  ])
})

test("convertNotes says what the new kind does, and what stays under the old id after a move", () => {
  const notes = (...parts: Parameters<typeof convertNotes>) => convertNotes(...parts).map((note) => note.key)
  const secondaryBody: ConvertZone = { kind: "secondary", primaries: ["10.0.0.53"] }
  const stubBody: ConvertZone = { kind: "stub", primaries: ["10.0.0.53"] }
  assert.deepEqual(notes("primary", secondaryBody, "x"), ["zones.convert.firstCopy"])
  assert.deepEqual(notes("learned", { ...secondaryBody, id: "y" }, "x"), [
    "zones.convert.firstCopy",
    "zones.convert.journalStays",
  ])
  assert.deepEqual(notes("secondary", stubBody, "x"), ["zones.stub.defaults"])
  assert.deepEqual(notes("primary", stubBody, "x"), ["zones.stub.defaults"])
  assert.deepEqual(notes("static", stubBody, "x"), ["zones.convert.keepsSettings"])
  assert.deepEqual(notes("secondary", { kind: "primary" }, "x"), [])
  assert.equal(becomesStub("secondary", "listed"), true)
  assert.equal(becomesStub("learned", "listed"), false)
  assert.equal(becomesStub("primary", "secondary"), false)
})

test("a primary that becomes a secondary loses its records, and a secondary loses none of its own", () => {
  assert.equal(dropsRecords("primary", "secondary"), true)
  assert.equal(dropsRecords("secondary", "learned"), false)
  assert.equal(dropsRecords("secondary", "primary"), false)
  assert.equal(targetOfBody({ kind: "secondary", primaries: [] }), "secondary")
})
