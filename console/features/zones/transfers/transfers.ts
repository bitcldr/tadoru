// The rules of the panel "Transfers and NOTIFY" on the page of one primary
// zone: which rows the panel shows, the choice of each setting, the line
// under the rows, and who can change the settings. Also the rules of its
// drawer: the checks, the body of the save, the step after each answer, and
// the key rule. The component calls `t`, so this file gives keys of
// common.json and no English.
import type { OpenApiDocument } from "../../../lib/api/openapi.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import type { Applied, ServerSettings } from "../../../lib/api/settings.ts"
import type { ReplicationRow, TransferRuleBody, TransferRuleRow, ZoneRow } from "../../../lib/api/zones.ts"
import type { Pending } from "../../../lib/drafts/draft.ts"
import { rulesOf as settingRules } from "../../../lib/drafts/rules.ts"
import { type Entry, type RuleWords, ruleWords } from "../../../lib/drafts/tables.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import { sameValue } from "../../../lib/drafts/values.ts"
import type { Notice } from "../../../lib/feedback/toast.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { canWrite, type Role } from "../../../lib/session/store.ts"
import { canChangeZone } from "../../../lib/zone-rights.ts"
import { KEPT_NOWHERE } from "../records/records-outcome.ts"

// One row of the panel, in the order of the panel.
export type TransfersRow = "transfer" | "notify" | "servedSerial" | "firstSerial"

// The rows of the panel, in their order. The panel shows where the read fills
// one of them at least.
export const TRANSFERS_ROWS: readonly TransfersRow[] = ["transfer", "notify", "servedSerial", "firstSerial"]

// The choice of one setting of zone.toml. `dns` takes the value of [zones]
// in the DNS settings. `nobody` names nobody, whatever [zones] says. `these`
// names the rules or the servers of the zone.
export type Choice = "dns" | "nobody" | "these"

// null takes the rules of [zones]. A table with no rule closes the zone.
export function transferChoice(transfer: ReplicationRow["transfer"]): Choice {
  if (transfer === null) return "dns"
  return transfer.allow.length === 0 ? "nobody" : "these"
}

// null takes the list of [zones]. An empty list notifies nobody.
export function notifyChoice(notify: ReplicationRow["notify"]): Choice {
  if (notify === null) return "dns"
  return notify.length === 0 ? "nobody" : "these"
}

// A row of the panel that the read of the zone fills: its setting, its
// choice, and the entries of the zone under "Only these rules" or "Only
// these servers". An entry of a rule is its words, such as "From
// 192.0.2.53, 2001:db8::53" or "Signed with the key xfr.example, only over
// TLS or QUIC", and an entry of NOTIFY is the server as text.
export type TransfersEntry = RuleWords | string

export type TransfersLine = { row: "transfer" | "notify"; choice: Choice; entries: readonly TransfersEntry[] }

// The rows of the transfers and of NOTIFY, in the order of the panel. A
// primary zone read by its id always carries `replication`. A read without
// it, such as a stub, gives no row. serialLines gives the two serial rows.
export function transfersLines(
  rows: readonly TransfersRow[],
  replication: ReplicationRow | undefined,
): TransfersLine[] {
  if (replication === undefined) return []
  return rows.flatMap((row): TransfersLine[] => {
    if (row === "transfer") {
      const { transfer } = replication
      return [{ row, choice: transferChoice(transfer), entries: rulesOf(transfer?.allow ?? []) }]
    }
    if (row === "notify") return [{ row, choice: notifyChoice(replication.notify), entries: replication.notify ?? [] }]
    return []
  })
}

// A serial row of the panel, from the row of the apex in the serial witness.
// `serial` is null where the read carries no serial, such as a zone whose
// apex has no row, and the row then shows a dash. Both serials are the last
// copy that the witness published, and the served serial can be ahead of the
// serial of the zone (server manual/server/api.md, ZoneRow).
export type SerialLine = { row: "servedSerial" | "firstSerial"; serial: number | null }

export function serialLines(
  rows: readonly TransfersRow[],
  zone: Pick<ZoneRow, "served_serial" | "first_serial">,
): SerialLine[] {
  return rows.flatMap((row): SerialLine[] => {
    if (row === "servedSerial") return [{ row, serial: zone.served_serial ?? null }]
    if (row === "firstSerial") return [{ row, serial: zone.first_serial ?? null }]
    return []
  })
}

// The panel shows where the read fills one of its rows at least: the
// transfers or NOTIFY, or a serial. A serial row of a read that carries no
// serial shows a dash, but it alone gives no panel.
export function showsPanel(lines: readonly TransfersLine[], serials: readonly SerialLine[]): boolean {
  return lines.length > 0 || serials.some((line) => line.serial !== null)
}

// The panel reads GET /api/server only where a row takes the value of
// [zones].
export function readsDnsSettings(lines: readonly TransfersLine[]): boolean {
  return lines.some((line) => line.choice === "dns")
}

// The entries of [zones] in the DNS settings for a row that takes them: the
// words of each rule, or the servers to notify. No rule and no server give
// no entry, and the row then says "Nobody".
export function dnsEntries(row: TransfersLine["row"], settings: ServerSettings): readonly TransfersEntry[] {
  const zones = settings.zones
  return row === "transfer" ? rulesOf(zones?.transfer?.allow ?? []) : (zones?.notify ?? [])
}

// What a row that takes the value of [zones] shows, from the read of
// GET /api/server. `entries` is a read that worked. `stale` keeps the
// entries of an older read after a later read failed, with the line of the
// failure under them, so old rules never show as if they were new. `failed`
// is a first read that failed, and `loading` a first read that runs.
export type DnsView =
  | { kind: "entries"; entries: readonly TransfersEntry[] }
  | { kind: "stale"; entries: readonly TransfersEntry[] }
  | { kind: "failed" }
  | { kind: "loading" }

export function dnsView(
  row: TransfersLine["row"],
  read: { data: { settings: ServerSettings } | undefined; error: unknown },
): DnsView {
  const { data, error } = read
  if (data === undefined) return error ? { kind: "failed" } : { kind: "loading" }
  const entries = dnsEntries(row, data.settings)
  return error ? { kind: "stale", entries } : { kind: "entries", entries }
}

// The words of each rule. A rule of the zone leaves out `from`, `key` or
// `client_certificate` where it names none, and a rule of GET /api/server
// gives it as null.
function rulesOf(rules: readonly Entry[]): RuleWords[] {
  return rules.map((rule) => ruleWords(rule))
}

// The label of each row, and the word of each choice.
export const ROW_LABELS = { transfer: "zones.transfers.who", notify: "zones.transfers.notify" } as const

// The label of each serial row, and the help of its tooltip.
export const SERIAL_LABELS = {
  servedSerial: { label: "zones.transfers.servedSerial", info: "zones.transfers.servedSerialInfo" },
  firstSerial: { label: "zones.transfers.firstSerial", info: "zones.transfers.firstSerialInfo" },
} as const

export const CHOICE_WORDS = {
  transfer: { dns: "zones.transfers.fromDns", nobody: "zones.transfers.nobody", these: "zones.transfers.theseRules" },
  notify: {
    dns: "zones.transfers.listFromDns",
    nobody: "zones.transfers.nobody",
    these: "zones.transfers.theseServers",
  },
} as const

// The line under the rows, by the first rule that holds: a zone that is
// off, a zone that is stopped, a secondary zone with no copy that it serves,
// then a zone with ANAME records, which no transfer carries. The server
// documents no rule for the other values of `serving`, so they give no line,
// as a zone that serves as usual does.
export function transfersNote(zone: Pick<ZoneRow, "serving" | "anames">): Phrase | null {
  if (zone.serving === "off") return { key: "zones.transfers.off", values: {} }
  if (zone.serving === "stopped") return { key: "zones.transfers.stopped", values: {} }
  if (zone.serving === "unloaded" || zone.serving === "expired") return { key: "zones.transfers.noCopy", values: {} }
  if (zone.anames !== undefined && zone.anames.length > 0) return { key: "zones.transfers.aname", values: {} }
  return null
}

// An `operator` or an `admin` changes the settings of a primary zone that is
// not frozen, of a catalog zone, and of a secondary zone or a secondary
// catalog, because the route refuses a stub and a frozen zone. A secondary
// is never frozen. A member of a secondary catalog has no panel. A zone that
// is off can change them.
export function canChangeTransfers(zone: Pick<ZoneRow, "kind" | "state" | "made_by">, role: Role | null): boolean {
  return role !== null && zone.made_by === undefined && canChangeZone(zone, role)
}

// What the panel offers in its header: "Edit" where canChangeTransfers
// holds, the line "Thaw the zone first." for a writer of a frozen primary
// zone, and nothing for a viewer and for a stub.
export type TransfersEdit = "edit" | "thawFirst" | "none"

export function transfersEdit(zone: Pick<ZoneRow, "kind" | "state" | "made_by">, role: Role | null): TransfersEdit {
  if (canChangeTransfers(zone, role)) return "edit"
  // A writer of a primary zone that cannot change it holds a frozen zone.
  return role !== null && canWrite(role) && zone.kind === "primary" ? "thawFirst" : "none"
}

// The inputs of the drawer "Transfers and NOTIFY". Each setting keeps its
// choice and the text under "Only these rules" or "Only these servers", also
// while another choice shows, until the drawer closes. A rule has its
// networks, its keys and its pins, one on each line, and its switch "Only
// over TLS or QUIC". It keeps each other member of the read that the
// console does not know, so the body sends them back as they came.
export type RuleInput = {
  networks: string
  keys: string
  pins: string
  encrypted: boolean
  others: Readonly<Record<string, unknown>>
}

export type TransfersInputs = {
  transfer: { choice: Choice; rules: readonly RuleInput[] }
  notify: { choice: Choice; servers: string }
}

// A rule with no condition and no other member.
export const EMPTY_RULE: RuleInput = { networks: "", keys: "", pins: "", encrypted: false, others: {} }

// The inputs from the read, one network, key or server on each line. A read
// with no rule gives one empty rule, so "Only these rules" from another
// choice starts with it. A rule of the zone leaves out `from`, `key` or
// `client_certificate` where it names none, and always says `encrypted`.
export function transfersInputs(replication: ReplicationRow): TransfersInputs {
  const rules = (replication.transfer?.allow ?? []).map(({ from, key, client_certificate, encrypted, ...others }) => ({
    networks: (from ?? []).join("\n"),
    keys: (key ?? []).join("\n"),
    pins: (client_certificate ?? []).join("\n"),
    encrypted: encrypted === true,
    others,
  }))
  return {
    transfer: { choice: transferChoice(replication.transfer), rules: rules.length > 0 ? rules : [EMPTY_RULE] },
    notify: { choice: notifyChoice(replication.notify), servers: (replication.notify ?? []).join("\n") },
  }
}

// The limits of the schema: the rules of a zone, the networks, the keys and
// the pins of a rule, and the servers to notify. zone.toml takes the limits
// of [zones], so the limits of the rules and of the servers are those of
// ServerPatch, as the DNS page reads them. The limits of the networks, the
// keys and the pins of one rule are in TransferAllow. A limit that the
// schema does not give is not checked, and the server checks it.
export type TransfersLimits = { rules?: number; networks?: number; keys?: number; pins?: number; servers?: number }

export function transfersLimits(spec: OpenApiDocument): TransfersLimits {
  const book = settingRules(spec, "server")
  const limits: TransfersLimits = {}
  const rules = book.get("zones.transfer.allow")?.most
  const networks = maxItems(spec, "TransferAllow", "from")
  const keys = maxItems(spec, "TransferAllow", "key")
  const pins = maxItems(spec, "TransferAllow", "client_certificate")
  const servers = book.get("zones.notify")?.most
  if (rules !== undefined) limits.rules = rules
  if (networks !== undefined) limits.networks = networks
  if (keys !== undefined) limits.keys = keys
  if (pins !== undefined) limits.pins = pins
  if (servers !== undefined) limits.servers = servers
  return limits
}

function maxItems(spec: OpenApiDocument, schema: string, field: string): number | undefined {
  const properties = spec.components?.schemas?.[schema]?.properties
  const property = properties !== undefined && Object.hasOwn(properties, field) ? properties[field] : undefined
  if (typeof property !== "object" || property === null) return undefined
  const most: unknown = (property as { maxItems?: unknown }).maxItems
  return typeof most === "number" ? most : undefined
}

// The checks before the review, by field: "rules" and "servers" for the
// list of a choice, "rules.<index>" for the Networks of one rule,
// "rules.<index>.keys" for its Keys, and "rules.<index>.pins" for its pins.
// A rule needs networks, keys or pins, one of them at least.
// Only the choice that shows is checked, because the body sends only that
// one. The server checks the form of each address, network and name.
export type TransfersErrors = Record<string, Phrase>

export function transfersErrors(inputs: TransfersInputs, limits: TransfersLimits): TransfersErrors {
  const errors: TransfersErrors = {}
  if (inputs.transfer.choice === "these") {
    const { rules } = inputs.transfer
    if (rules.length === 0) errors.rules = { key: "zones.transfers.noRule", values: {} }
    else if (limits.rules !== undefined && rules.length > limits.rules) {
      errors.rules = tooMany("zones.transfers.tooManyRules", limits.rules)
    }
    rules.forEach((rule, index) => {
      const networks = linesOf(rule.networks)
      const keys = linesOf(rule.keys)
      const pins = linesOf(rule.pins)
      // A rule with a key or a pin and no network allows a holder of the key
      // at any address. The switch of TLS or QUIC is never a rule alone.
      if (networks.length === 0 && keys.length === 0 && pins.length === 0) {
        errors[`rules.${index}`] = { key: "zones.transfers.noNetwork", values: {} }
      } else if (limits.networks !== undefined && networks.length > limits.networks) {
        errors[`rules.${index}`] = tooMany("zones.transfers.tooManyNetworks", limits.networks)
      }
      if (limits.keys !== undefined && keys.length > limits.keys) {
        errors[`rules.${index}.keys`] = tooMany("zones.transfers.tooManyKeys", limits.keys)
      }
      if (limits.pins !== undefined && pins.length > limits.pins) {
        errors[`rules.${index}.pins`] = tooMany("zones.transfers.tooManyPins", limits.pins)
      }
    })
  }
  if (inputs.notify.choice === "these") {
    const servers = linesOf(inputs.notify.servers)
    if (servers.length === 0) errors.servers = { key: "zones.transfers.noServer", values: {} }
    else if (limits.servers !== undefined && servers.length > limits.servers) {
      errors.servers = tooMany("zones.transfers.tooManyServers", limits.servers)
    }
  }
  return errors
}

function tooMany(key: string, most: number): Phrase {
  return { key, values: { count: most } }
}

// A rule as the body sends it: `from`, `key`, `client_certificate`, or more
// than one, `encrypted` where it is true, and each other member of the read.
// A rule that is not encrypted names no `encrypted`, which the server reads
// as false.
export type RuleBody = TransferRuleBody & Readonly<Record<string, unknown>>

// The body of PATCH /api/zones/{id}, with only the keys that changed. A list
// names the rules or the servers of the zone, an empty list is "Nobody", and
// null takes the value of [zones] again.
export type TransfersBody = { "transfer.allow"?: RuleBody[] | null; notify?: string[] | null }

// The body of the inputs against the read. A list equal by text to the read
// is no change. The rules go in the order of the inputs, each one, so the
// place `transfer.allow[i]` of a refusal is the rule `i` of the inputs.
export function transfersBody(read: ReplicationRow, inputs: TransfersInputs): TransfersBody {
  const body: TransfersBody = {}
  const allow = transferValue(inputs.transfer)
  if (!sameValue(readRules(allow), read.transfer === null ? null : read.transfer.allow)) body["transfer.allow"] = allow
  const notify = notifyValue(inputs.notify)
  if (!sameValue(notify, read.notify)) body.notify = notify
  return body
}

// True where the form holds a change: a choice other than that of the read,
// or a body with a key. A change that the user takes back is no change, and
// text under a choice that does not show is none either.
export function transfersEdited(read: ReplicationRow, inputs: TransfersInputs): boolean {
  if (inputs.transfer.choice !== transferChoice(read.transfer)) return true
  if (inputs.notify.choice !== notifyChoice(read.notify)) return true
  return Object.keys(transfersBody(read, inputs)).length > 0
}

// One line of the review: a setting that the body changes, with its old
// value from the read and its new value from the inputs.
export type TransfersChange = { old: TransfersLine; new: TransfersLine }

// The changes of the review, in the order of the drawer. `rows` are the rows
// that the drawer shows. The old value comes from the read, so after a 409
// it is the value of the other change.
export function transfersReview(
  rows: readonly TransfersRow[],
  read: ReplicationRow,
  inputs: TransfersInputs,
): TransfersChange[] {
  const body = rowsBody(rows, transfersBody(read, inputs))
  const allow = body["transfer.allow"]
  const next: ReplicationRow = {
    transfer: allow === undefined ? read.transfer : allow === null ? null : { allow: readRules(allow) },
    notify: body.notify === undefined ? read.notify : body.notify,
    notify_key: read.notify_key,
    primary_key: read.primary_key,
  }
  const changed = rows.filter((row) =>
    row === "transfer" ? allow !== undefined : row === "notify" && body.notify !== undefined,
  )
  const after = transfersLines(changed, next)
  return transfersLines(changed, read).flatMap((old, index) => {
    const line = after[index]
    return line === undefined ? [] : [{ old, new: line }]
  })
}

// The body that "Save changes" sends: the keys of the rows of the drawer
// that changed against the read. After an unknown outcome, `sent` is the
// body that went, and it goes again as it was, so its key gets the first
// answer of the server, also where the new read already holds the
// change.
export function transfersSaveBody(
  rows: readonly TransfersRow[],
  read: ReplicationRow,
  inputs: TransfersInputs,
  sent: TransfersBody | null,
): TransfersBody {
  return sent ?? rowsBody(rows, transfersBody(read, inputs))
}

// The inputs over a new read of the zone, such as the read after a 409. A
// setting that the user did not change against the read that the form
// opened from takes the value of the new read, so a save never sends back an
// old value over the change of another user. A setting that the user changed
// keeps the inputs, and the review shows the new read as its old value.
export function transfersRebase(
  opened: ReplicationRow,
  read: ReplicationRow,
  inputs: TransfersInputs,
): TransfersInputs {
  const changed = transfersBody(opened, inputs)
  const fresh = transfersInputs(read)
  return {
    transfer: Object.hasOwn(changed, "transfer.allow") ? inputs.transfer : fresh.transfer,
    notify: Object.hasOwn(changed, "notify") ? inputs.notify : fresh.notify,
  }
}

// Whether the new read holds another value for a setting that the user changed, so a save of the inputs
// writes over the change of another user.
export function transfersClash(opened: ReplicationRow, read: ReplicationRow, inputs: TransfersInputs): boolean {
  const before = transfersBody(opened, inputs)
  const now = transfersBody(read, inputs)
  const keeps = (key: keyof TransfersBody) => Object.hasOwn(before, key) && Object.hasOwn(now, key)
  return (
    (keeps("transfer.allow") && !sameValue(opened.transfer, read.transfer)) ||
    (keeps("notify") && !sameValue(opened.notify, read.notify))
  )
}

// The keys of a body that belong to the rows of the drawer.
function rowsBody(rows: readonly TransfersRow[], body: TransfersBody): TransfersBody {
  const kept: TransfersBody = {}
  if (rows.includes("transfer") && body["transfer.allow"] !== undefined) kept["transfer.allow"] = body["transfer.allow"]
  if (rows.includes("notify") && body.notify !== undefined) kept.notify = body.notify
  return kept
}

function transferValue({ choice, rules }: TransfersInputs["transfer"]): RuleBody[] | null {
  if (choice === "dns") return null
  if (choice === "nobody") return []
  return rules.map((rule) => {
    const from = linesOf(rule.networks)
    const key = linesOf(rule.keys)
    const pins = linesOf(rule.pins)
    // The server refuses an empty list, so a rule sends only the lists that
    // hold an entry. A rule of pins alone or of keys alone sends no `from`. A
    // rule with none sends `from: []`, which the check before the review
    // stops. A read rule says `encrypted: false` where it is not encrypted.
    // That is the value of a rule that leaves it out, so the body sends only
    // true.
    return {
      ...rule.others,
      ...(rule.encrypted ? { encrypted: true } : {}),
      ...(from.length > 0 || (key.length === 0 && pins.length === 0) ? { from } : {}),
      ...(key.length > 0 ? { key } : {}),
      ...(pins.length > 0 ? { client_certificate: pins } : {}),
    }
  })
}

// The rules of a body as a read gives them. A rule that leaves `encrypted`
// out is not encrypted, so it equals the read rule that says false.
function readRules(rules: RuleBody[]): TransferRuleRow[]
function readRules(rules: RuleBody[] | null): TransferRuleRow[] | null
function readRules(rules: RuleBody[] | null): TransferRuleRow[] | null {
  return rules === null ? null : rules.map((rule) => ({ ...rule, encrypted: rule.encrypted ?? false }))
}

function notifyValue({ choice, servers }: TransfersInputs["notify"]): string[] | null {
  if (choice === "dns") return null
  if (choice === "nobody") return []
  return linesOf(servers)
}

// The entries of a text area: one on each line, with no space around it and
// no empty line.
export function linesOf(text: string): string[] {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "")
}

// Where the drawer shows the words of the server: under the Networks of one
// rule, under its Keys, under its pins, under the servers, or above the
// fields.
export type TransfersPlace =
  | { kind: "rule"; index: number }
  | { kind: "keys"; index: number }
  | { kind: "pins"; index: number }
  | { kind: "servers" }
  | { kind: "above" }

export type TransfersStep =
  // The drawer closes with the toast. `leave` is true where the zone is gone,
  // and the page goes back to the list.
  | { kind: "close"; notice: Notice; leave: boolean }
  // Another change came first. The drawer stays on the form with the inputs,
  // on the new read, with the line zones.transfers.moved. `revision` is the
  // revision that the server names, or null where it names none.
  | { kind: "moved"; revision: number | null }
  // The drawer goes back to the form, with the words of the server at `place`.
  | { kind: "form"; problem: Problem; place: TransfersPlace }
  // The drawer stays, with the line of a form: the same save sends the same key.
  | { kind: "unknown"; problem: Problem }
  // The page went away, so nothing shows.
  | { kind: "aborted" }

const ZONE_FROZEN = "/problems/zone-frozen"

// The answer to a save, or to its check, of a zone that is frozen. A freeze makes no revision, so the
// tag of an open form still matches, and only this answer or a new read tells of it.
export function isZoneFrozen(problem: Problem): boolean {
  return problem.status === 409 && problem.type === ZONE_FROZEN
}

// What the drawer does with the outcome of a save. `name` is the name of the
// zone, for the toasts. The page reads the zone and the list after each
// outcome but `aborted` (readsAfter of reads.ts).
export function transfersStep(outcome: SentOutcome<Applied>, name: string): TransfersStep {
  switch (outcome.kind) {
    case "saved": {
      const { revision } = outcome.answer
      const phrase = { key: "zones.transfers.saved", values: { name, revision } }
      return { kind: "close", notice: { kind: "saved", phrase, revision }, leave: false }
    }
    case "conflict":
      return { kind: "moved", revision: outcome.problem.current_revision ?? null }
    case "refused":
      // A replay holds the first refusal in its detail, so it shows above the
      // fields, never at the place of the first one.
      return { kind: "form", problem: outcome.problem, place: outcome.replay ? ABOVE : transfersPlace(outcome.problem) }
    case "failed":
      return failedStep(outcome.problem, name)
    case "unknown":
      return { kind: "unknown", problem: outcome.problem }
    case "aborted":
      return { kind: "aborted" }
  }
}

const ABOVE: TransfersPlace = { kind: "above" }

function failedStep(problem: Problem, name: string): TransfersStep {
  if (isZoneFrozen(problem)) {
    return {
      kind: "close",
      notice: { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
      leave: false,
    }
  }
  if (problem.status === 404) {
    return { kind: "close", notice: { kind: "info", phrase: { key: "zones.gone", values: { name } } }, leave: true }
  }
  // A 400, a 403, and every other failure, the status 0 of no answer
  // included: the drawer stays, with the words of the server above the fields.
  return { kind: "form", problem, place: ABOVE }
}

// The row of the review that a place belongs to, or null above the fields.
export function rowOfPlace(place: TransfersPlace): TransfersRow | null {
  if (place.kind === "above") return null
  return place.kind === "servers" ? "notify" : "transfer"
}

// The place of a 422 that names its setting, of a save or of a check: `transfer.allow[1].from`,
// `transfer.allow[1].encrypted` and `transfer.allow[1]` are the rule of
// index 1, `transfer.allow[1].key` its keys, `transfer.allow[1].client_certificate`
// or one pin of it its pins, and `notify` or `notify[2]` the servers. Places
// count from 0. Any other setting, `transfer.allow` alone included, shows
// above the fields.
export function transfersPlace(problem: Problem): TransfersPlace {
  if (problem.status !== 422) return ABOVE
  const setting = problem.setting ?? ""
  const keys = /^transfer\.allow\[(\d+)\]\.key/.exec(setting)
  if (keys !== null) return { kind: "keys", index: Number(keys[1]) }
  const pins = /^transfer\.allow\[(\d+)\]\.client_certificate/.exec(setting)
  if (pins !== null) return { kind: "pins", index: Number(pins[1]) }
  const rule = /^transfer\.allow\[(\d+)\]/.exec(setting)
  if (rule !== null) return { kind: "rule", index: Number(rule[1]) }
  if (/^notify(\[\d+\])?$/.test(setting)) return { kind: "servers" }
  return ABOVE
}

// The pending save after an outcome. The route keeps its first refusal
// under the key, the 404, 409 and 422 of its checks included, so the key
// stays only where the server kept nothing: no known outcome, a closed
// page, and a failure with a status of KEPT_NOWHERE of records-outcome.ts.
// After any other answer, the next save takes a new key, so a save after a
// 409 zone-frozen and a thaw does not get the old refusal again. The save
// of the lifetime of the NS records takes the same rule (ns-ttl.ts).
export function transfersPendingAfter<Body>(
  outcome: SentOutcome<Applied>,
  pending: Pending<Body> | null,
): Pending<Body> | null {
  switch (outcome.kind) {
    case "unknown":
    case "aborted":
      return pending
    case "failed":
      return KEPT_NOWHERE.has(outcome.problem.status) ? pending : null
    default:
      return null
  }
}
