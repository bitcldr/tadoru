// Holds the words of the Zones pages to their tables of words: ZONES_WORDS, ZONE_FILES_WORDS and
// RECORD_FIELDS_WORDS, and to the keys of the page of a zone in ZONE_TRANSFERS_WORDS. Each key of
// the table has its text in common.json, and each key that the helpers of features/zones/ can give
// has a text.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { ZoneRow } from "../../../lib/api/zones.ts"
import { DAY_MS } from "../../../lib/hours.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { associationData, type Digest } from "../../../features/zones/records/certificate.ts"
import { formErrors } from "../../../features/zones/records/record-forms.ts"
import { nameHint, recordFieldErrors } from "../../../features/zones/records/records-draft.ts"
import { paramNotes, type SvcKey } from "../../../features/zones/records/svc-params.ts"
import { recordsStep } from "../../../features/zones/records/records-outcome.ts"
import { zoneRows } from "../../../features/zones/view.ts"
import { SERIAL_CHOICES, ZONEMD_CHOICES } from "../../../features/zones/add.ts"
import { CATALOG_ZONES_WORDS } from "../../fixtures/words/catalog-zones.ts"
import { LOCAL_ROOT_WORDS } from "../../fixtures/words/local-root.ts"
import { NEW_SECONDARY_WORDS } from "../../fixtures/words/new-secondary.ts"
import { PRIMARY_CHECK_WORDS } from "../../fixtures/words/primary-check.ts"
import { RECORD_FIELDS_WORDS } from "../../fixtures/words/record-fields.ts"
import { REPLACE_AND_NOTES_WORDS } from "../../fixtures/words/replace-and-notes.ts"
import { SECONDARY_CATALOG_WORDS } from "../../fixtures/words/secondary-catalog.ts"
import { ZONE_FILES_WORDS } from "../../fixtures/words/zone-files.ts"
import { ZONE_KEY_CHOICE_WORDS } from "../../fixtures/words/zone-key-choice.ts"
import { ZONE_KEY_FACTS_WORDS } from "../../fixtures/words/zone-key-facts.ts"
import { ZONE_KEY_START_WORDS } from "../../fixtures/words/zone-key-start.ts"
import { ZONE_KEY_STEPS_WORDS } from "../../fixtures/words/zone-key-steps.ts"
import { ZONE_KINDS_WORDS } from "../../fixtures/words/zone-kinds.ts"
import { ZONE_SIGNING_WORDS } from "../../fixtures/words/zone-signing.ts"
import { ZONE_TRANSFERS_WORDS } from "../../fixtures/words/zone-transfers.ts"
import { ZONE_UPDATES_WORDS } from "../../fixtures/words/zone-updates.ts"
import { ZONES_WORDS } from "../../fixtures/words/zones.ts"
import { english } from "../../helpers.ts"

// The keys of REPLACE_AND_NOTES_WORDS that the zones pages use. A change that uses more keys of the
// table adds them here, so the table can name keys that no page uses yet.
const REPLACE_LANDED = [
  "zones.replaceSet.box",
  "zones.replaceSet.help",
  "zones.replaceSet.already",
  "zones.replaceSet.ttlHelp",
  "zones.replaceSet.listTitle",
  "zones.replaceSet.listHelp",
  "zones.replaceSet.undoLabel",
  "zones.replaceSet.replaced",
  "zones.replaceSet.reviewVerb",
  "zones.replaceSet.leave",
  "zones.replaceSet.noneLeave",
  "zones.replaceSet.morePages",
  "zones.replaceSet.noneLoaded",
  "zones.edit.ttlDiffers",
  "zones.replaceSet.noComment",
  "zones.replaceSet.droppedNote",
  "zones.edit.savedSameSerial",
  "zones.edit.reviewHelpNotes",
  "zones.notes.past",
  "zones.notes.editComment",
  "zones.notes.editTitle",
  "zones.notes.expiryHelp",
  "zones.notes.editBoth",
  "zones.notes.editBothTitle",
  "zones.notes.expiryUnread",
  "zones.notes.expiryIncomplete",
  "zones.notes.comment",
  "zones.notes.commentHelp",
  "zones.notes.expiry",
  "zones.notes.clearExpiry",
  "zones.notes.carryPast",
  "zones.notes.noExpiry",
  "zones.notes.noComment",
  "zones.notes.reviewComment",
  "zones.notes.reviewExpiry",
  "zones.notes.reviewBoth",
  "zones.notes.newComment",
  "zones.notes.newExpiry",
  "zones.notes.dropped",
  "zones.notes.commentLong",
  "zones.notes.commentControl",
  "zones.notes.commentMark",
  "zones.notes.expiryPast",
  "zones.notes.expiryFar",
  "zones.recordExpiry.title",
  "zones.recordExpiry.label",
  "zones.recordExpiry.help",
  "zones.recordExpiry.onLine",
  "zones.recordExpiry.offLine",
  "zones.recordExpiry.titleOf",
  "zones.recordExpiry.saved",
  "zones.recordExpiry.pastOn",
  "zones.recordExpiry.held",
  "zones.sweep.next",
  "zones.sweep.due",
  "zones.sweep.gate",
  "zones.sweep.clock",
  "zones.sweep.outage",
  "zones.sweep.state.frozen",
  "zones.sweep.state.off",
  "zones.sweep.state.stopped",
  "zones.sweep.state.atFiles",
  "zones.sweep.state.unsettled",
  "zones.sweep.state.received",
  "zones.sweep.state.other",
  "zones.sweep.rule",
  "zones.sweep.crossFile",
  "zones.sweep.failed",
  "zones.sweep.retry",
  "zones.sweep.other",
  "zones.sweep.resume",
  "zones.sweep.resumeQuestion",
  "zones.sweep.resumeDescription",
  "zones.sweep.resumed",
]

// The rows of the table of zone replication that the page of a zone uses.
// The other rows are the words of the DNS page and of the revisions.
function replicationRows(): (readonly [string, string])[] {
  return ZONE_TRANSFERS_WORDS.filter(([key]) => key.startsWith("zones."))
}

const NOW = Date.UTC(2026, 9, 21, 12, 0, 0)

test("each key of the table has the text of the table", () => {
  const rows = ZONES_WORDS
  assert.ok(rows.length >= 90, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key of the table of zone files and stubs has the text of the table", () => {
  const rows = ZONE_FILES_WORDS
  assert.ok(rows.length >= 30, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key of the table of record fields has the text of the table", () => {
  const rows = RECORD_FIELDS_WORDS
  assert.ok(rows.length >= 25, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key of the page of a zone in the table of zone replication has the text of the table", () => {
  const rows = replicationRows()
  assert.ok(rows.length >= 34, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key of the table of the kinds of a zone has the text of the table", () => {
  const rows = ZONE_KINDS_WORDS
  assert.ok(rows.length >= 90, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key of the table of a catalog zone has the text of the table", () => {
  const rows = CATALOG_ZONES_WORDS
  assert.ok(rows.length >= 11, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key of the table of the local root has the text of the table", () => {
  const rows = LOCAL_ROOT_WORDS
  assert.ok(rows.length >= 12, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key of the table of a secondary in Add zone and Change kind has the text of the table", () => {
  for (const [key, text] of NEW_SECONDARY_WORDS) assert.equal(english(key), text, key)
})

test("each key of the table of the check of the primaries has the text of the table", () => {
  for (const [key, text] of PRIMARY_CHECK_WORDS) assert.equal(english(key), text, key)
})

test("each key of the table of the secondary catalog has the text of the table", () => {
  for (const [key, text] of SECONDARY_CATALOG_WORDS) assert.equal(english(key), text, key)
})

test("each key of the table of dynamic updates has the text of the table", () => {
  const rows = ZONE_UPDATES_WORDS
  assert.ok(rows.length >= 20, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key of the table of the tab Signing has the text of the table", () => {
  const rows = [
    ...ZONE_SIGNING_WORDS,
    ...ZONE_KEY_STEPS_WORDS,
    ...ZONE_KEY_START_WORDS,
    ...ZONE_KEY_CHOICE_WORDS,
    ...ZONE_KEY_FACTS_WORDS,
  ]
  assert.ok(rows.length >= 70, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("no key is in two tables", () => {
  const seen = new Set<string>()
  const rows = [
    ...ZONES_WORDS,
    ...ZONE_FILES_WORDS,
    ...RECORD_FIELDS_WORDS,
    ...replicationRows(),
    ...ZONE_KINDS_WORDS,
    ...CATALOG_ZONES_WORDS,
    ...LOCAL_ROOT_WORDS,
    ...NEW_SECONDARY_WORDS,
    ...PRIMARY_CHECK_WORDS,
    ...SECONDARY_CATALOG_WORDS,
    ...ZONE_UPDATES_WORDS,
    ...ZONE_SIGNING_WORDS,
    ...ZONE_KEY_STEPS_WORDS,
    ...ZONE_KEY_START_WORDS,
    ...ZONE_KEY_CHOICE_WORDS,
    ...ZONE_KEY_FACTS_WORDS,
  ]
  for (const [key] of rows) {
    assert.ok(!seen.has(key), key)
    seen.add(key)
  }
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = [
    ...ZONES_WORDS,
    ...ZONE_FILES_WORDS,
    ...RECORD_FIELDS_WORDS,
    ...replicationRows(),
    ...ZONE_KINDS_WORDS,
    ...CATALOG_ZONES_WORDS,
    ...LOCAL_ROOT_WORDS,
    ...NEW_SECONDARY_WORDS,
    ...PRIMARY_CHECK_WORDS,
    ...SECONDARY_CATALOG_WORDS,
    ...ZONE_UPDATES_WORDS,
    ...ZONE_SIGNING_WORDS,
    ...ZONE_KEY_STEPS_WORDS,
    ...ZONE_KEY_START_WORDS,
    ...ZONE_KEY_CHOICE_WORDS,
    ...ZONE_KEY_FACTS_WORDS,
  ].map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

test("each choice of the serial scheme has its word and its line, and the choices hold each scheme of the server", () => {
  for (const choice of SERIAL_CHOICES) {
    assert.equal(typeof english(`zones.schemeWord.${choice}`), "string", choice)
    assert.equal(typeof english(`zones.schemeInfo.${choice}`), "string", choice)
  }
  const document = JSON.parse(readFileSync(new URL("../../fixtures/openapi.json", import.meta.url), "utf8")) as {
    components: { schemas: { SerialScheme: { enum: string[] } } }
  }
  assert.deepEqual(
    SERIAL_CHOICES.filter((choice) => choice !== "default"),
    document.components.schemas.SerialScheme.enum,
  )
})

// A state or a serving word that a newer server could send is not in the
// type, so the parts are loose here.
function zone(parts: Record<string, unknown>): ZoneRow {
  return { id: "home-arpa", name: "home.arpa.", kind: "primary", enabled: true, state: "dynamic", ...parts } as ZoneRow
}

// The local root of the list: a copy in use, with no reason, and out of use for
// each reason of the server and for a reason of a newer server.
const LOCAL_ROOT_STATES = [
  { in_use: true },
  { in_use: false },
  ...[
    "off",
    "forwarding",
    "not-validating",
    "unloaded",
    "expired",
    "withdrawn",
    "no-anchor",
    "clock",
    "pending",
    "something-new",
  ].map((reason) => ({ in_use: false, reason })),
]

test("each key that the rows of the list give has a text", () => {
  const frozen = { state: "frozen", frozen_since: (NOW - 2 * DAY_MS) / 1000 }
  const rows = zoneRows(
    [
      zone({ id: "a", kind: "stub" }),
      zone({ id: "b", kind: "mirror" }),
      zone({ id: "c", state: "static" }),
      zone({ id: "d", records: 9, records_off: 1 }),
      zone({ id: "e", state: "something-new" }),
      zone({ id: "f", ...frozen }),
      zone({ id: "g", serving: "off" }),
      zone({ id: "h", serving: "stopped" }),
      zone({ id: "i", serving: "at_files" }),
      zone({ id: "j", serving: "unsettled" }),
      zone({ id: "k", serving: "off", ...frozen }),
      zone({ id: "l", serving: "stopped", ...frozen }),
      zone({ id: "m", serving: "at_files", ...frozen }),
      zone({ id: "n", serving: "unsettled", ...frozen }),
      zone({ id: "o", serving: "something-new" }),
      ...LOCAL_ROOT_STATES.map((local_root, index) =>
        zone({ id: `r${index}`, name: ".", kind: "local_root", local_root }),
      ),
    ],
    NOW,
  )
  const phrases: Phrase[] = rows.flatMap((row) => [
    row.kind,
    row.state.word,
    ...(row.forgottenFreeze ? [row.forgottenFreeze] : []),
    ...(typeof row.records === "object" && row.records !== null ? [row.records] : []),
  ])
  assert.equal(new Set(phrases.map((phrase) => phrase.key)).size, 29)
  for (const phrase of phrases) {
    assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})

test("each key that the checks and the outcomes of a change of records give has a text", () => {
  const checks = [
    recordFieldErrors({ name: "", type: "A", ttl: "x", data: "" }),
    recordFieldErrors({ name: "a b", type: "CNAME", ttl: "", data: "nas" }),
  ]
  const lines = { add: ["applied" as const, "in_effect" as const], remove: [], turn_off: [], turn_on: [], set_ttl: [] }
  const answer = { command: "records:a:b", serial: 2, outcomes: lines }
  const steps = [
    recordsStep({ kind: "saved", answer: { ...answer, result: "applied" } }, "home.arpa", []),
    recordsStep({ kind: "saved", answer: { ...answer, result: "unchanged" } }, "home.arpa", []),
  ]
  const keys = [
    ...checks.flatMap((errors) => Object.values(errors).map((phrase) => phrase?.key ?? "")),
    ...steps.flatMap((step) => (step.kind === "saved" ? [step.phrase.key, step.description?.key ?? ""] : [])),
  ].filter(Boolean)
  keys.push(nameHint("www.home.arpa", "home.arpa.")?.key ?? "")
  keys.push(recordFieldErrors({ name: "www", type: "A", ttl: "300", data: "192.0.2.1" }, true, 600).ttl?.key ?? "")
  assert.equal(new Set(keys).size, 10)
  for (const key of keys) assert.equal(typeof english(key), "string", key)
})

test("the note of a doubled name ends with one dot", () => {
  // The text as i18next fills it: each {{key}} takes its value.
  const filled = (hint: Phrase | null) =>
    hint === null
      ? null
      : String(english(hint.key)).replace(/\{\{(\w+)\}\}/g, (_, key: string) => String(hint.values[key]))
  assert.equal(
    filled(nameHint("www.home.arpa", "home.arpa.")),
    "This name becomes www.home.arpa.home.arpa. End it with a dot to keep it as it is.",
  )
  assert.equal(
    filled(nameHint("home.arpa", "home.arpa")),
    "This name becomes home.arpa.home.arpa. End it with a dot to keep it as it is.",
  )
  // A name with a final dot and the apex stay as they are, so no note shows.
  assert.equal(filled(nameHint("www.home.arpa.", "home.arpa.")), null)
  assert.equal(filled(nameHint("@", "home.arpa.")), null)
})

test("each key that the checks of the record fields give has a text", () => {
  const checks = [
    formErrors({ type: "A", address: "" }),
    formErrors({ type: "A", address: "x" }),
    formErrors({ type: "AAAA", address: "x" }),
    formErrors({ type: "CNAME", target: "a b" }),
    formErrors({ type: "PTR", target: "nas\\" }),
    formErrors({ type: "MX", preference: "x", exchange: "" }),
    formErrors({ type: "TXT", strings: ["x".repeat(256)] }),
    formErrors({
      type: "NAPTR",
      order: "1",
      preference: "1",
      flags: "+",
      service: "",
      regexp: "!a!b!",
      replacement: "x",
    }),
    formErrors({ type: "CAA", critical: false, tag: "other", tagName: "a-b", value: "" }),
    formErrors({ type: "CAA", critical: false, tag: "iodef", tagName: "", value: "x" }),
    formErrors({ type: "URI", priority: "1", weight: "1", uri: "x" }),
    formErrors({ type: "DS", keyTag: "1", algorithm: "", digestType: "2", digest: "x" }),
    formErrors({ type: "SSHFP", algorithm: "4", fingerprintType: "1", fingerprint: "AB" }),
    formErrors({
      type: "APL",
      networks: ["x", "10.0.0.0/33", "10.0.0.1/8"].map((network) => ({ network, leaveOut: false })),
    }),
    formErrors({ type: "DHCID", identity: "x" }),
    formErrors({ type: "DHCID", identity: "Zh==" }),
    formErrors({ type: "TLSA", usage: "3", selector: "1", matching: "1", association: "AB", made: null }),
  ]
  const keys = checks.flatMap((errors) => Object.values(errors).map((phrase) => phrase?.key ?? ""))
  assert.equal(new Set(keys).size, 20)
  for (const key of keys) assert.equal(typeof english(key), "string", key)
})

test("each key that the checks of SVCB and HTTPS give has a text", () => {
  const row = (key: SvcKey, value = "") => ({ key, value })
  const checks = [
    formErrors({ type: "SVCB", priority: "", target: "", params: [row("alpn", "h2"), row("alpn", "h2,,h3")] }),
    formErrors({ type: "SVCB", priority: "1", target: ".", params: [row("no-default-alpn"), row("port", "x")] }),
    ...["foo", "mandatory", "alpn,alpn", "port"].map((value) =>
      formErrors({ type: "HTTPS", priority: "1", target: ".", params: [row("mandatory", value), row("alpn", "h2")] }),
    ),
    formErrors({
      type: "HTTPS",
      priority: "1",
      target: ".",
      params: [row("ipv4hint", "x"), row("ipv6hint", "x"), row("dohpath", "x")],
    }),
    ...["/{x", "/x"].map((value) =>
      formErrors({ type: "HTTPS", priority: "1", target: ".", params: [row("dohpath", value)] }),
    ),
  ]
  const keys = checks.flatMap((errors) => Object.values(errors).map((phrase) => phrase?.key ?? ""))
  assert.equal(new Set(keys).size, 14)
  for (const key of keys) assert.equal(typeof english(key), "string", key)
  const note = paramNotes([{ key: "ech", value: "" }])["params.0.value"]?.key ?? ""
  assert.equal(typeof english(note), "string", note)
})

test("each problem of PEM text has a text", async () => {
  const block = (label: string, body = "MAA=") => `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`
  // An SPKI with an empty algorithm and an empty key: the shape is enough.
  const key = block("PUBLIC KEY", "MAQwAAMA")
  const texts: [string, string, string, Digest | undefined][] = [
    [block("CERTIFICATE"), "1", "1", undefined],
    [block("PRIVATE KEY"), "1", "1", undefined],
    [key, "0", "1", undefined],
    [key, "1", "1", undefined],
  ]
  const keys = []
  for (const [text, selector, matching, digest] of texts) {
    const made = await associationData(text, selector, matching, digest)
    assert.equal(made.kind, "problem", text)
    if (made.kind === "problem") keys.push(made.phrase.key)
  }
  assert.equal(new Set(keys).size, texts.length)
  for (const key of keys) assert.equal(typeof english(key), "string", key)
})

test("each landed key of the table of the replace and the notes has the text of the table", () => {
  const rows = new Map(REPLACE_AND_NOTES_WORDS)
  assert.ok(rows.size >= 30, `the table gave only ${rows.size} rows`)
  for (const key of REPLACE_LANDED) {
    assert.equal(english(key), rows.get(key), key)
  }
})

test("each choice of the ZONEMD check has its word and its line, and the choices hold each rule of the server", () => {
  for (const choice of ZONEMD_CHOICES) {
    assert.equal(typeof english(`zones.newSecondary.zonemdWord.${choice}`), "string", choice)
    assert.equal(typeof english(`zones.newSecondary.zonemdInfo.${choice}`), "string", choice)
  }
  const document = JSON.parse(readFileSync(new URL("../../fixtures/openapi.json", import.meta.url), "utf8")) as {
    components: { schemas: { ZonemdPolicy: { enum: string[] } } }
  }
  assert.deepEqual([...ZONEMD_CHOICES].sort(), ["default", ...document.components.schemas.ZonemdPolicy.enum].sort())
})
