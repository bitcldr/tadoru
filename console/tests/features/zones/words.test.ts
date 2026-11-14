// Holds the words of the Zones pages to the tables "Words on the screen" of
// docs/06-serve/01-zones.md, 02-zone-files-and-stubs.md and 03-record-fields.md, and to the keys of the page
// of a zone in the table of 04-zone-replication.md. Each key of the table has its text in common.json, and each
// key that the helpers of features/zones/ can give has a text.
import assert from "node:assert/strict"
import { readdirSync, readFileSync } from "node:fs"
import { test } from "node:test"

import type { ZoneRow } from "../../../lib/api/zones.ts"
import { DAY_MS } from "../../../lib/hours.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { associationData, type Digest } from "../../../features/zones/certificate.ts"
import { formErrors } from "../../../features/zones/record-forms.ts"
import { nameHint, recordFieldErrors } from "../../../features/zones/records-draft.ts"
import { paramNotes, type SvcKey } from "../../../features/zones/svc-params.ts"
import { recordsStep } from "../../../features/zones/records-outcome.ts"
import { zoneRows } from "../../../features/zones/view.ts"
import { SERIAL_CHOICES } from "../../../features/zones/add.ts"
import { english, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/06-serve/01-zones.md"
const FILES_FEATURE = "docs/06-serve/02-zone-files-and-stubs.md"
const FIELDS_FEATURE = "docs/06-serve/03-record-fields.md"
const REPLICATION_FEATURE = "docs/06-serve/04-zone-replication.md"
const REPLACE_FEATURE = "docs/06-serve/05-replace-and-notes.md"

// The keys of the table of 05-replace-and-notes.md that the landed tasks use.
// Each task adds its keys here, so the table can name keys of later tasks.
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
]

// The rows of the table of zone replication that the page of a zone uses.
// The other rows are the words of the DNS page and of History.
function replicationRows(): [string, string][] {
  return wordsTable(REPLICATION_FEATURE).filter(([key]) => key.startsWith("zones."))
}

const NOW = Date.UTC(2026, 9, 21, 12, 0, 0)

test("each key of the table has the text of the table", () => {
  const rows = wordsTable(FEATURE)
  assert.ok(rows.length >= 90, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

// The keys of "Import records from a file" come with the task that shows the
// import on the page, so the table names them before common.json holds them.
const IMPORT_RECORDS = "zones.importRecords."

test("each key of the table of zone files and stubs has the text of the table", () => {
  const rows = wordsTable(FILES_FEATURE).filter(([key]) => !key.startsWith(IMPORT_RECORDS))
  assert.ok(rows.length >= 30, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key of the table of record fields has the text of the table", () => {
  const rows = wordsTable(FIELDS_FEATURE)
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

test("no key is in two tables", () => {
  const seen = new Set<string>()
  const rows = [...[FEATURE, FILES_FEATURE, FIELDS_FEATURE].flatMap((path) => wordsTable(path)), ...replicationRows()]
  for (const [key] of rows) {
    assert.ok(!seen.has(key), key)
    seen.add(key)
  }
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = [
    ...wordsTable(FEATURE),
    ...wordsTable(FILES_FEATURE),
    ...wordsTable(FIELDS_FEATURE),
    ...replicationRows(),
  ].map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

// The keys that the list page and its table name in their source.
test("the page and the table use the keys of the table", () => {
  const source = [
    "features/zones/page.tsx",
    "features/zones/table.tsx",
    "features/zones/add-dialog.tsx",
    "features/zones/kind-bar.tsx",
    "features/zones/stub-source.tsx",
    "features/zones/stub-servers.tsx",
    "features/zones/records-choice.tsx",
    "features/zones/scheme-choice.tsx",
    "features/zones/row-menu.tsx",
    "features/zones/zone-page.tsx",
    "features/zones/records-table.tsx",
    "features/zones/stub-panel.tsx",
    "features/zones/transfers-panel.tsx",
    "features/zones/transfers-form.tsx",
    "features/zones/use-zone-settings-save.ts",
    "features/zones/ns-ttl-panel.tsx",
    "features/zones/ns-ttl.ts",
    "features/zones/transfers.ts",
    "features/zones/aname-table.tsx",
    "features/zones/zone-menu.tsx",
    "features/zones/thaw-dialog.tsx",
    "features/zones/replace-dialog.tsx",
    "features/zones/record-actions.tsx",
    "features/zones/record-dialog.tsx",
    "features/zones/record-fields.tsx",
    ...readdirSync(new URL("../../../features/zones/fields/", import.meta.url)).map(
      (file) => `features/zones/fields/${file}`,
    ),
    "features/zones/new-records.tsx",
    "features/zones/records-review.tsx",
    "features/zones/view.ts",
    "features/zones/use-records-save.ts",
    "features/zones/review-rows.ts",
    "features/zones/use-remove-zone.ts",
    "features/zones/use-zone-change.ts",
    "features/zones/change.ts",
    "features/zones/record-pages.ts",
    "features/zones/data-fields.ts",
    "features/zones/row-marks.ts",
  ]
    .map((path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"))
    .join("\n")
  const used = [
    "zones.title",
    "zones.intro",
    "zones.readAgain",
    "zones.empty",
    "zones.name",
    "zones.kind",
    "zones.state",
    "zones.records",
    "zones.serial",
    "zones.add",
    "zones.addTitle",
    "zones.id",
    "zones.idHelp",
    "zones.nameServer",
    "zones.nameServerHelp",
    "zones.addresses",
    "zones.addressesHelp",
    "zones.addUnknown",
    "zones.added",
    "zones.remove",
    "zones.removeTitle",
    "zones.removeDescription",
    "zones.removed",
    "zones.thawFirst",
    "zones.updatesOnServer",
    "zones.rowActions",
    "zones.actions",
    "zones.turnOff",
    "zones.turnOn",
    "zones.turnOffTitle",
    "zones.turnOffDescription",
    "zones.turnedOff",
    "zones.turnedOn",
    "zones.freeze",
    "zones.freezeTitle",
    "zones.freezeDescription",
    "zones.frozen",
    "zones.thaw",
    "zones.thawTitle",
    "zones.thawDescription",
    "zones.thawUnknown",
    "zones.serialBump",
    "zones.serialBumpHelp",
    "zones.thawed",
    "zones.notFound",
    "zones.backToZones",
    "zones.download",
    "zones.loadMore",
    "zones.pages.label",
    "zones.pages.place",
    "zones.pages.placeMore",
    "zones.pages.previous",
    "zones.pages.next",
    "zones.pages.changed",
    "zones.pages.goTo",
    "zones.pages.size",
    "zones.soa.primary",
    "zones.soa.responsible",
    "zones.soa.refresh",
    "zones.soa.retry",
    "zones.soa.expire",
    "zones.soa.minimum",
    "zones.off",
    "zones.owner",
    "zones.type",
    "zones.ttl",
    "zones.data",
    "zones.stub.source",
    "zones.stub.primaries",
    "zones.stub.servers",
    "zones.stub.addresses",
    "zones.ttlInfo",
    "zones.stub.noServers",
    "zones.stub.refreshed",
    "zones.stub.notYet",
    "zones.stub.state",
    "zones.stub.timers",
    "zones.aname.title",
    "zones.aname.owner",
    "zones.aname.state",
    "zones.aname.checked",
    "zones.aname.succeeded",
    "zones.stub.learnedHelp",
    "zones.stub.defaults",
    "zones.stub.primariesHelp",
    "zones.stub.learned",
    "zones.stub.listed",
    "zones.stub.listedHelp",
    "zones.stub.server",
    "zones.stub.serverHelp",
    "zones.stub.serverAddresses",
    "zones.stub.addressesHelp",
    "zones.stub.needsAddress",
    "zones.stub.oneLabel",
    "zones.stub.addServer",
    "zones.stub.removeServer",
    "zones.fromDefaults",
    "zones.fromFile",
    "zones.file.label",
    "zones.file.help",
    "zones.replace",
    "zones.replaceTitle",
    "zones.replaceDescription",
    "zones.replaceCopy",
    "zones.replaceAction",
    "zones.replaced",
    "zones.replaceStale",
    "zones.replaceUnknown",
    "zones.edit.add",
    "zones.edit.actions",
    "zones.edit.edit",
    "zones.edit.remove",
    "zones.edit.removed",
    "zones.edit.changed",
    "zones.edit.turningOff",
    "zones.edit.turningOn",
    "zones.edit.undo",
    "zones.edit.undoLabel",
    "zones.edit.newTitle",
    "zones.edit.turnOnFirst",
    "zones.form.addTitle",
    "zones.form.editTitle",
    "zones.form.fixed",
    "zones.form.nameHelp",
    "zones.form.ttlHelp",
    "zones.form.ttlSetHelp",
    "zones.form.dataHelp",
    "zones.form.example",
    "zones.edit.droppedTtl",
    "zones.edit.emptySet",
    "zones.edit.emptySetLead",
    "zones.edit.emptySetUndo",
    "zones.edit.waitsKind",
    "zones.edit.waitsFrozen",
    "zones.edit.waitsOff",
    "zones.edit.waitsRole",
    "zones.edit.droppedOff",
    "zones.edit.newTtlsTitle",
    "zones.edit.undoTtlLabel",
    "zones.edit.reviewSetTtl",
    "zones.edit.unknownShort",
    "zones.edit.reviewTitle",
    "zones.edit.reviewHelp",
    "zones.edit.reviewAdd",
    "zones.edit.reviewRemove",
    "zones.edit.reviewTurnOff",
    "zones.edit.reviewTurnOn",
    "zones.edit.reviewChange",
    "zones.edit.newData",
    "zones.edit.newTtl",
    "zones.edit.unknown",
    "zones.edit.noTag",
    "zones.edit.tooMany",
    "zones.edit.moved",
    "zones.form.dataNameHelp",
    "zones.form.addToChanges",
    "zones.fields.asText",
    "zones.fields.asFields",
    "zones.fields.cannotHold",
    "zones.fields.openedAsText",
    "zones.fields.line",
    "zones.fields.dataNameHelp",
    "zones.fields.ipv4",
    "zones.fields.ipv4Help",
    "zones.fields.ipv6",
    "zones.fields.ipv6Help",
    "zones.fields.target",
    "zones.fields.cnameHelp",
    "zones.fields.dnameHelp",
    "zones.fields.ptrHelp",
    "zones.fields.nameServer",
    "zones.fields.nameServerHelp",
    "zones.fields.preference",
    "zones.fields.preferenceHelp",
    "zones.fields.mailServer",
    "zones.fields.mailServerHelp",
    "zones.fields.string",
    "zones.fields.stringHelp",
    "zones.fields.addString",
    "zones.fields.removeString",
    "zones.fields.split",
    "zones.fields.hardware",
    "zones.fields.system",
    "zones.fields.nameSrv",
    "zones.fields.nameTlsa",
    "zones.fields.nameSvcb",
    "zones.fields.nameDs",
    "zones.fields.mailbox",
    "zones.fields.mailboxHelp",
    "zones.fields.textName",
    "zones.fields.textNameHelp",
    "zones.fields.priority",
    "zones.fields.weight",
    "zones.fields.weightHelp",
    "zones.fields.port",
    "zones.fields.srvTargetHelp",
    "zones.fields.order",
    "zones.fields.orderHelp",
    "zones.fields.flags",
    "zones.fields.flagsHelp",
    "zones.fields.service",
    "zones.fields.regexp",
    "zones.fields.replacement",
    "zones.fields.replacementHelp",
    "zones.fields.critical",
    "zones.fields.criticalHelp",
    "zones.fields.tag",
    "zones.fields.tagIssue",
    "zones.fields.tagIssuewild",
    "zones.fields.tagIodef",
    "zones.fields.tagIssuemail",
    "zones.fields.tagOther",
    "zones.fields.tagName",
    "zones.fields.authority",
    "zones.fields.authorityHelp",
    "zones.fields.report",
    "zones.fields.reportHelp",
    "zones.fields.value",
    "zones.fields.uri",
    "zones.fields.svcPriorityHelp",
    "zones.fields.svcTargetHelp",
    "zones.fields.params",
    "zones.fields.paramsHelp",
    "zones.fields.param",
    "zones.fields.key",
    "zones.fields.mandatoryHelp",
    "zones.fields.alpnHelp",
    "zones.fields.portHelp",
    "zones.fields.ipv4hintHelp",
    "zones.fields.ipv6hintHelp",
    "zones.fields.echHelp",
    "zones.fields.dohpathHelp",
    "zones.fields.anotherKey",
    "zones.fields.keyNumber",
    "zones.fields.keyNumberHelp",
    "zones.fields.anotherHelp",
    "zones.fields.noValue",
    "zones.fields.addParam",
    "zones.fields.removeParam",
    "zones.fields.aliasParams",
    "zones.transfers.title",
    "zones.transfers.titleInfo",
    "zones.transfers.who",
    "zones.transfers.notify",
    "zones.transfers.fromDns",
    "zones.transfers.listFromDns",
    "zones.transfers.nobody",
    "zones.transfers.theseRules",
    "zones.transfers.theseServers",
    "zones.transfers.dnsSettings",
    "zones.transfers.dnsFailed",
    "zones.transfers.off",
    "zones.transfers.stopped",
    "zones.transfers.aname",
    "zones.transfers.titleOf",
    "zones.transfers.servers",
    "zones.transfers.serversHelp",
    "zones.transfers.review",
    "zones.transfers.saved",
    "zones.transfers.moved",
    "zones.transfers.whoThisZone",
    "zones.transfers.rule",
    "zones.transfers.networks",
    "zones.transfers.networksHelp",
    "zones.transfers.addRule",
    "zones.transfers.removeRule",
    "zones.transfers.moreConditions",
    "zones.edit.edit",
    "settings.table.ruleFrom",
    "zones.serialScheme",
    "zones.serialSchemeHelp",
    "zones.nsTtl.title",
    "zones.nsTtl.titleInfo",
    "zones.nsTtl.label",
    "zones.nsTtl.help",
    "zones.nsTtl.titleOf",
    "zones.nsTtl.useInherited",
    "zones.nsTtl.goesToInherited",
    "zones.nsTtl.seconds",
    "zones.nsTtl.inForceOwn",
    "zones.nsTtl.inForceInherited",
    "zones.nsTtl.range",
    "zones.nsTtl.saved",
  ]
  for (const key of used) {
    assert.ok(source.includes(`"${key}"`), `the page does not use ${key}`)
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
    ],
    NOW,
  )
  const phrases: Phrase[] = rows.flatMap((row) => [
    row.kind,
    row.state.word,
    ...(row.forgottenFreeze ? [row.forgottenFreeze] : []),
    ...(typeof row.records === "object" && row.records !== null ? [row.records] : []),
  ])
  assert.equal(new Set(phrases.map((phrase) => phrase.key)).size, 18)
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
  const rows = new Map(wordsTable(REPLACE_FEATURE))
  assert.ok(rows.size >= 30, `the table gave only ${rows.size} rows`)
  for (const key of REPLACE_LANDED) {
    assert.equal(english(key), rows.get(key), key)
  }
})
