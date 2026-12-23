// The rules of "Change kind" on the page of one zone: the kinds that a zone
// can change to, the fields of each, the body of the convert and of its
// check, the answer of the check, what the panel does with the answer of the
// save, and the key. The component calls `t`, so this file gives keys of
// common.json and no English, except the words of the server.
import type { Result } from "../../../lib/api/client.ts"
import type { Change } from "../../../lib/api/keys.ts"
import { NETWORK_PROBLEM_TYPE, type Problem } from "../../../lib/api/problem.ts"
import type { ConvertChecked, Converted, ConvertZone, ZoneRow } from "../../../lib/api/zones.ts"
import type { CheckLine } from "../../../lib/drafts/check.ts"
import { newKey, type Random } from "../../../lib/drafts/key.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import { sameValue } from "../../../lib/drafts/values.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { withoutFinalDot } from "../../../lib/record-line.ts"
import { lines, missingAddress, type SerialChoice, type ServerRow, serversBody } from "../add.ts"
import { needsAddresses } from "../view.ts"

// What a zone is now: a primary, a stub with one of its two sources, or a
// secondary.
export type ZoneKindNow = "primary" | "learned" | "static" | "secondary"

// What a zone can become: a primary, a stub that learns its servers from its
// primaries, a stub with the servers that the user lists, or a secondary that
// copies the zone from its primaries.
export type ConvertTarget = "primary" | "learned" | "listed" | "secondary"

// The kind of the zone as the read names it, or null for a kind that takes no
// change or that this console does not know, for a stub that the read gives no
// `stub` for, and for a secondary that a secondary catalog zone made.
export function kindNow(zone: Pick<ZoneRow, "kind" | "stub" | "made_by">): ZoneKindNow | null {
  if (zone.kind === "primary") return "primary"
  if (zone.kind === "secondary") return zone.made_by === undefined ? "secondary" : null
  if (zone.kind !== "stub" || zone.stub === undefined) return null
  return zone.stub.source === "learned" ? "learned" : "static"
}

// The kinds that the panel offers, in order: never the kind of the zone now,
// so the panel never sends a change to the same kind and source.
const TARGETS: Readonly<Record<ZoneKindNow, readonly ConvertTarget[]>> = {
  primary: ["learned", "listed", "secondary"],
  static: ["primary", "learned", "secondary"],
  learned: ["primary", "listed", "secondary"],
  secondary: ["primary", "learned", "listed"],
}

export function targetsOf(now: ZoneKindNow): readonly ConvertTarget[] {
  return TARGETS[now]
}

// What the user typed. Each target keeps its text while another shows, and
// the body holds only the fields of the target that shows.
export type ConvertDraft = {
  target: ConvertTarget
  nameServer: string
  addresses: string
  serial: SerialChoice
  primaries: string
  servers: ServerRow[]
  id: string
}

// The longest id that the server takes.
const ID_LENGTH = 40

const EMPTY_SERVER: ServerRow = { name: "", addresses: "" }

// The form as it opens. A learned stub starts the rows of the servers with
// the servers that it learned, because those are the servers that it uses
// now. A stub that has learned none yet, and a primary, start with one empty
// row. Primaries starts with the primaries that the zone asks now, because the
// new kind asks the same servers. Where the id holds a journal, Id starts with a free id. `ids` is the
// list of the zones, or null where it is not read.
export function convertStart(zone: ZoneRow, ids: readonly string[] | null): ConvertDraft {
  const now = kindNow(zone) ?? "primary"
  const learned = now === "learned" ? (zone.stub?.servers ?? []) : []
  const servers = learned.map((server) => ({
    name: withoutFinalDot(server.name),
    addresses: server.addresses.join("\n"),
  }))
  return {
    target: targetsOf(now)[0] ?? "primary",
    nameServer: "",
    addresses: "",
    serial: "default",
    primaries: primariesNow(zone).join("\n"),
    servers: servers.length > 0 ? servers : [EMPTY_SERVER],
    id: zone.journal === true ? freeId(zone.id, ids) : zone.id,
  }
}

// The primaries that a learned stub or a secondary asks now. A stub takes no
// primary over TLS or QUIC, and a secondary encrypts all of its primaries or
// none, so an encrypted list gives nothing.
function primariesNow(zone: ZoneRow): string[] {
  const now = kindNow(zone)
  if (now === "learned") return zone.stub?.primaries ?? []
  const primaries = now === "secondary" ? (zone.secondary?.primaries ?? []) : []
  return primaries.some((primary) => primary.includes("://")) ? [] : primaries
}

// The first id of the form `<id>-2`, `<id>-3` and on that the list does not
// hold, at most 40 characters: the base is cut by the length of the suffix.
// Without the list, the form takes `<id>-2`, and the check of the server says
// where a zone holds it.
export function freeId(id: string, ids: readonly string[] | null): string {
  const taken = new Set(ids ?? [])
  for (let number = 2; ; number++) {
    const suffix = `-${number}`
    const base = id.slice(0, ID_LENGTH - suffix.length).replace(/-+$/, "")
    const candidate = `${base}${suffix}`
    if (ids === null || !taken.has(candidate)) return candidate
  }
}

// True where the read says that the id holds a journal, or that the server
// did not look. The panel then says why it offers a new id.
export function journalHint(zone: Pick<ZoneRow, "journal">): boolean {
  return zone.journal === true
}

// True where the form differs from the form as it opened. A change that the
// user takes back is no change.
export function convertEdited(opened: ConvertDraft, draft: ConvertDraft): boolean {
  return !sameValue(opened, draft)
}

// The body of the convert and of its check. It holds the keys of the target
// that shows, as POST /api/zones takes them, and `id` only where it differs
// from the id of the zone. It holds no `name`, no `dnssec` and no
// `rebind_protection`, which the route refuses. A secondary that becomes a
// primary keeps the records of its copy, so the route takes no name server and
// no addresses there. The server checks the rest.
export function convertBody(draft: ConvertDraft, zone: Pick<ZoneRow, "id" | "name" | "kind">): ConvertZone {
  const id = draft.id.trim()
  const move = id === zone.id ? {} : { id }
  switch (draft.target) {
    case "learned":
      return { kind: "stub", primaries: lines(draft.primaries), ...move }
    case "listed":
      return { kind: "stub", servers: serversBody(draft.servers, zone.name), ...move }
    case "secondary":
      return { kind: "secondary", primaries: lines(draft.primaries), ...move }
    case "primary": {
      const copy = zone.kind === "secondary"
      const nameServer = copy ? "" : draft.nameServer.trim()
      const addresses = !copy && needsAddresses(zone.name, nameServer) ? lines(draft.addresses) : []
      return {
        kind: "primary",
        ...(nameServer === "" ? {} : { name_server: nameServer }),
        ...(addresses.length === 0 ? {} : { addresses }),
        ...(draft.serial === "default" ? {} : { serial: draft.serial }),
        ...move,
      }
    }
  }
}

// The row of the servers that has a server inside the zone and no address, or
// null. The server takes such a server beside a reachable one, and only logs
// a warning, so the panel refuses it before the review, as Add does.
export function convertMissing(draft: ConvertDraft, apex: string): number | null {
  return draft.target === "listed" ? missingAddress(draft.servers, apex) : null
}

// Where the words of a refusal go: under a field that shows, or above the
// fields. A refusal of `kind`, of no setting, or of a field of a target that
// does not show goes above.
export type ConvertPlace =
  { kind: "field"; field: "id" | "primaries" | "servers" | "nameServer" | "addresses" | "serial" } | { kind: "above" }

const FIELDS: Readonly<
  Record<ConvertTarget, Readonly<Record<string, Exclude<ConvertPlace, { kind: "above" }>["field"]>>>
> = {
  learned: { primaries: "primaries" },
  listed: { servers: "servers" },
  secondary: { primaries: "primaries" },
  primary: { name_server: "nameServer", addresses: "addresses", serial: "serial" },
}

export function placeOf(problem: Problem, target: ConvertTarget): ConvertPlace {
  const setting = problem.setting?.replace(/[[.].*$/, "")
  if (setting === undefined) return { kind: "above" }
  if (setting === "id") return { kind: "field", field: "id" }
  const field = FIELDS[target][setting]
  return field === undefined ? { kind: "above" } : { kind: "field", field }
}

// The answer of the check in the review.
// - checking: the check runs.
// - accepted: the convert passes every check that binds nothing. `already`
//   is the revision of a convert of the same key that landed, whose lists
//   the answer gives. `provisional` is true where a change of records still
//   settles, so the save can answer otherwise.
// - refused: the convert meets the same refusal.
// - stale: another change came first. The page reads the zone, and the check
//   runs again on the new read.
// - unsettled: the check did not finish: a 503, a network problem or the
//   deadline.
// - gone: no zone has this id.
// - failed: any other problem, such as a 500 or a 429. The review shows the
//   words of the server and no line of its own.
export type ConvertCheck =
  | { kind: "checking" }
  | {
      kind: "accepted"
      zone: string
      carried: string[]
      dropped: string[]
      already: number | null
      command: string | null
      provisional: boolean
    }
  | { kind: "refused"; problem: Problem; place: ConvertPlace; provisional: boolean }
  | { kind: "stale"; problem: Problem }
  | { kind: "unsettled"; problem: Problem }
  | { kind: "gone"; problem: Problem }
  | { kind: "failed"; problem: Problem }

const STALE_REVISION = "/problems/stale-revision"
const UNFINISHED = "/problems/unfinished"
const ALREADY_REFUSED = "/problems/already-refused"
const ZONE_FROZEN = "/problems/zone-frozen"
const ZONE_EXISTS = "/problems/zone-exists"
const LEDGER_UNREAD = "/problems/ledger-unread"
const INVALID_CONFIGURATION = "/problems/invalid-configuration"

// The refusals of the save: a 422, a 409 other than unfinished, and the
// refusals of the body or the headers.
const REFUSALS = new Set([400, 403, 413, 415, 422])

export function convertCheck(
  result: Result<ConvertChecked>,
  target: ConvertTarget,
): Exclude<ConvertCheck, { kind: "checking" }> {
  if (result.ok) {
    const { zone, carried, dropped, unchanged, command, revision, results_owed: owed } = result.data
    const landed = unchanged && typeof command === "string" && typeof revision === "number"
    return {
      kind: "accepted",
      zone,
      carried,
      dropped,
      already: landed ? revision : null,
      command: landed ? command : null,
      provisional: owed,
    }
  }
  const { problem } = result
  if (problem.status === 404) return { kind: "gone", problem }
  if (problem.status === 503 || problem.type === NETWORK_PROBLEM_TYPE) return { kind: "unsettled", problem }
  if (problem.status === 409 && problem.type === STALE_REVISION) return { kind: "stale", problem }
  const refuses = problem.status === 409 ? problem.type !== UNFINISHED : REFUSALS.has(problem.status)
  if (!refuses) return { kind: "failed", problem }
  const place = problem.type === ALREADY_REFUSED ? { kind: "above" as const } : placeOf(problem, target)
  return { kind: "refused", problem, place, provisional: problem.results_owed === true }
}

// The lines of the check above the change, in order: the answer, then the
// line of a provisional answer.
export function convertCheckLines(check: ConvertCheck | null): CheckLine[] {
  if (check === null) return []
  const provisional: CheckLine = { tone: "ochre", phrase: { key: "zones.convert.check.provisional", values: {} } }
  switch (check.kind) {
    case "checking":
      return [{ tone: "busy", phrase: { key: "zones.convert.check.checking", values: {} } }]
    case "accepted": {
      const answer: CheckLine =
        check.already === null
          ? { tone: "pine", phrase: { key: "zones.convert.check.accepted", values: {} } }
          : { tone: "pine", phrase: { key: "zones.convert.check.already", values: { revision: check.already } } }
      return check.provisional ? [answer, provisional] : [answer]
    }
    case "refused": {
      const answer: CheckLine = { tone: "crimson", phrase: { key: "zones.convert.check.refused", values: {} } }
      return check.provisional ? [answer, provisional] : [answer]
    }
    case "stale":
      return [{ tone: "ochre", phrase: { key: "zones.convert.check.stale", values: {} } }]
    case "unsettled":
      return [{ tone: "ochre", phrase: { key: "zones.convert.check.unsettled", values: {} } }]
    case "gone":
    case "failed":
      return []
  }
}

// The settings that the console names in words. A key that it does not know
// shows as the server gives it.
const SETTING_WORDS = new Set([
  "enabled",
  "update",
  "default_ttl",
  "ns_ttl",
  "record_expiry",
  "serial",
  "query_from",
  "notify",
  "notify_key",
  "transfer",
  "primaries",
  "dnssec",
  "rebind_protection",
  "notify_from",
  "primary_key",
  "primary_pins",
  "primary_client_certificate",
  "min_refresh",
  "max_refresh",
  "min_retry",
  "max_retry",
  "zonemd",
  "catalog",
  "catalog_groups",
  "catalog_leaving",
  "catalog_epoch",
])

// One setting of zone.toml in the review: the key and its plain word, such
// as "update: dynamic update rules", or the key alone.
export function settingPhrase(key: string): Phrase | string {
  return SETTING_WORDS.has(key) ? { key: `zones.convert.setting.${key}`, values: {} } : key
}

// One fact of the review, as WriteReview shows it.
export type ConvertFact = { label: Phrase; value: Phrase | string; mono?: boolean }

const label = (key: string): Phrase => ({ key: `zones.convert.fact.${key}`, values: {} })

// The word of the records of a zone that is no primary, for each target that it can take.
const RECORDS_WORDS: Readonly<
  Record<Exclude<ZoneKindNow, "primary">, Readonly<Partial<Record<ConvertTarget, string>>>>
> = {
  static: { primary: "toPrimaryFromStatic", learned: "toLearned", secondary: "toSecondary" },
  learned: { primary: "toPrimary", listed: "toListed", secondary: "toSecondary" },
  secondary: { primary: "toPrimaryFromCopy", learned: "toLearnedFromCopy", listed: "toListedFromCopy" },
}

// What happens to the records of the zone, for each change.
function recordsFact(now: ZoneKindNow, target: ConvertTarget, count: number | undefined): ConvertFact[] {
  if (now === "primary") {
    return target === "primary"
      ? []
      : [
          {
            label: label("records"),
            value: { key: "zones.convert.records.fromPrimary", values: { count: count ?? 0 } },
          },
        ]
  }
  const word = RECORDS_WORDS[now][target]
  return word === undefined
    ? []
    : [{ label: label("records"), value: { key: `zones.convert.records.${word}`, values: {} } }]
}

// The line and the facts of the review: the change, the id after it, the
// keys of the target, what happens to the records, and, once the check
// answers, one fact for each setting that goes over and each one that is
// dropped.
export function convertReview(
  zone: ZoneRow,
  body: ConvertZone,
  check: ConvertCheck | null,
): { line: Phrase; facts: ConvertFact[] } {
  const now = kindNow(zone) ?? "primary"
  const target = targetOfBody(body)
  const name = withoutFinalDot(zone.name)
  const line: Phrase = { key: `zones.convert.line.${now}.${target}`, values: { name } }
  const after = check?.kind === "accepted" ? check.zone : (body.id ?? zone.id)
  const facts: ConvertFact[] = [{ label: label("id"), value: after, mono: true }]
  if (target === "learned" || target === "secondary") {
    for (const primary of body.primaries ?? []) facts.push({ label: label("primary"), value: primary, mono: true })
  } else if (target === "listed") {
    for (const server of body.servers ?? []) {
      const addresses = server.addresses ?? []
      facts.push({ label: label("server"), value: [server.name, ...addresses].join(" "), mono: true })
    }
  } else {
    // A secondary keeps the records of its copy, so the server writes no NS record.
    if (now !== "secondary") {
      facts.push(
        body.name_server == null
          ? { label: label("nameServer"), value: { key: "zones.convert.fact.nameServerDefault", values: {} } }
          : { label: label("nameServer"), value: body.name_server, mono: true },
      )
    }
    for (const address of body.addresses ?? []) facts.push({ label: label("address"), value: address, mono: true })
    facts.push(
      body.serial == null
        ? { label: label("serial"), value: { key: "zones.convert.fact.serialDefault", values: {} } }
        : { label: label("serial"), value: body.serial, mono: true },
    )
  }
  facts.push(...recordsFact(now, target, zone.records))
  if (check?.kind === "accepted") {
    if (check.carried.length === 0) facts.push({ label: label("carried"), value: label("none") })
    for (const key of check.carried) facts.push({ label: label("carried"), value: settingPhrase(key) })
    if (check.dropped.length === 0) facts.push({ label: label("dropped"), value: label("none") })
    for (const key of check.dropped) facts.push({ label: label("dropped"), value: settingPhrase(key) })
  }
  return { line, facts }
}

// The notes under the facts of the review: what the new kind does that no
// setting of the check says, and what stays under the old id after a move.
export function convertNotes(now: ZoneKindNow, body: ConvertZone, id: string): Phrase[] {
  const target = targetOfBody(body)
  const notes: Phrase[] = []
  if (target === "secondary") notes.push({ key: "zones.convert.firstCopy", values: {} })
  if (becomesStub(now, target)) notes.push({ key: "zones.stub.defaults", values: {} })
  else if (target === "learned" || target === "listed") notes.push({ key: "zones.convert.keepsSettings", values: {} })
  if (body.id != null) notes.push({ key: "zones.convert.journalStays", values: { id } })
  return notes
}

// True where a zone that is no stub becomes one, so it takes the DNSSEC and
// the rebinding protection of a new stub. A stub that changes its source keeps
// its own.
export function becomesStub(now: ZoneKindNow, target: ConvertTarget): boolean {
  return (target === "learned" || target === "listed") && (now === "primary" || now === "secondary")
}

// The target of a body: a primary, a secondary, or a stub by the list it sends.
export function targetOfBody(body: ConvertZone): ConvertTarget {
  if (body.kind === "primary" || body.kind === "secondary") return body.kind
  return body.servers == null ? "learned" : "listed"
}

// True where the change drops the records of a primary, so the review offers
// the download and its button is in the destructive style.
export function dropsRecords(now: ZoneKindNow, target: ConvertTarget): boolean {
  return now === "primary" && target !== "primary"
}

// What the panel does with the outcome of the convert.
// - saved: it closes, the page shows the toast, and opens the page of the
//   new id where the zone moved.
// - form: back to the form, with the words of the server at their place.
// - review: it stays on the review, with the words of the server above the
//   change, and the file and the setting that a configuration refusal names.
// - stale: another change came first. It stays on the review with its line,
//   and the check runs again on the new read.
// - unknown: the answer did not say whether the convert landed: no answer, a
//   500 that can come after a convert that landed, or a ledger that did not
//   answer for the key. It stays on the review with the line and "Read
//   again". The same request sends the same key and the same tag.
// - frozen: it closes, with the toast "Thaw the zone first.".
// - gone: it closes, and the page goes back to the list.
export type ConvertStep =
  | { kind: "saved"; answer: Converted }
  | { kind: "form"; problem: Problem; place: ConvertPlace }
  | { kind: "review"; problem: Problem }
  | { kind: "stale" }
  | { kind: "unknown"; problem: Problem }
  | { kind: "frozen" }
  | { kind: "gone" }
  | { kind: "aborted" }

export function convertStep(outcome: SentOutcome<Converted>, target: ConvertTarget): ConvertStep {
  switch (outcome.kind) {
    case "saved":
      return { kind: "saved", answer: outcome.answer }
    case "aborted":
      return { kind: "aborted" }
    case "unknown":
      return { kind: "unknown", problem: outcome.problem }
    case "conflict":
      return { kind: "stale" }
    case "refused":
      // A replay of a first refusal names no field of this form. A
      // configuration that does not verify names its file and its setting,
      // which the review shows under the words of the server.
      if (outcome.replay || outcome.problem.type === INVALID_CONFIGURATION) {
        return { kind: "review", problem: outcome.problem }
      }
      return { kind: "form", problem: outcome.problem, place: placeOf(outcome.problem, target) }
    case "failed": {
      const { problem } = outcome
      if (problem.status === 404) return { kind: "gone" }
      if (problem.status === 409 && problem.type === ZONE_FROZEN) return { kind: "frozen" }
      if (problem.status === 409 && problem.type === ZONE_EXISTS) {
        return { kind: "form", problem, place: { kind: "field", field: "id" } }
      }
      if (problem.status === 500 || problem.type === LEDGER_UNREAD) return { kind: "unknown", problem }
      return { kind: "review", problem }
    }
  }
}

// The key of the convert. `pending` is the send that waits for its outcome.
// Its `tag` is the tag of its first try where that try can have landed, and
// null where the server kept nothing of it, so a resend takes the tag of the
// latest read. `checked` is the key of the last check, with its body. The
// check never writes `pending`.
export type ConvertPending = { key: string; body: ConvertZone; tag: string | null }
export type ConvertKeys = { pending: ConvertPending | null; checked: { key: string; body: ConvertZone } | null }

// One send of a check or a save: its key, its body and the tag of If-Match.
export type ConvertSend = { key: string; body: ConvertZone; tag: string }

export const NO_KEYS: ConvertKeys = { pending: null, checked: null }

// The key and the tag of a check or a save of this body: the key of the
// pending send while its body is the same, then the key of the last check
// while its body is the same, else a new key. So a save after a check of the
// same body sends the key of the check. A resend after an answer that can
// come after a convert that landed sends the tag of its first try too. The
// server answers a key that it knows from its ledger first, so that tag
// never turns a landed convert into a refusal. Where the convert did not
// land and the zone moved, it gets a 409, so a resend never writes over
// another change. After an answer that the server kept nowhere, the resend
// sends `tag`, the tag of the latest read.
export function convertKey(keys: ConvertKeys, body: ConvertZone, tag: string, random?: Random): ConvertSend {
  const { pending, checked } = keys
  if (pending !== null && sameValue(pending.body, body)) return { key: pending.key, body, tag: pending.tag ?? tag }
  if (checked !== null && sameValue(checked.body, body)) return { key: checked.key, body, tag }
  return { key: newKey(random), body, tag }
}

// The answers that the server keeps under no key: no answer, a slow body,
// too many tries, a 500 that can come after a convert that landed, and a
// busy server. The key stays after them.
const KEPT_NOWHERE = new Set([0, 408, 429, 500, 503])

// True where the convert can have landed though the answer does not say so:
// no answer, a 503 still-writing after its resends, a 409 unfinished, a 500,
// or a ledger that did not answer for the key.
export function mayHaveLanded(outcome: SentOutcome<unknown>): boolean {
  if (outcome.kind === "unknown" || outcome.kind === "aborted") return true
  return outcome.kind === "failed" && (outcome.problem.status === 500 || outcome.problem.type === LEDGER_UNREAD)
}

// The keys after the outcome of a save. The pending send stays after no
// answer, a page that closed, and an answer that the server keeps under no
// key. It keeps the tag of its first try only where that try can have
// landed. Every other outcome settles it. The key of the check goes after
// every outcome but a page that closed, because the save used it.
export function convertKeysAfter(keys: ConvertKeys, sent: ConvertSend, outcome: SentOutcome<unknown>): ConvertKeys {
  if (outcome.kind === "aborted") return { ...keys, pending: sent }
  if (mayHaveLanded(outcome)) return { pending: sent, checked: null }
  const kept = outcome.kind === "failed" && KEPT_NOWHERE.has(outcome.problem.status)
  return { pending: kept ? { ...sent, tag: null } : null, checked: null }
}

// The keys after a check of this body that the server answered with a 409
// stale-revision. The server reads a known key from its ledger first, so the
// pending send of the same body did not land. It keeps its key, and takes the
// tag of the latest read from now on, so the next check and the next save
// do not meet the same 409 again.
export function convertKeysStale(keys: ConvertKeys, body: ConvertZone): ConvertKeys {
  const { pending } = keys
  if (pending === null || !sameValue(pending.body, body)) return keys
  return { ...keys, pending: { ...pending, tag: null } }
}

// The keys after a check: the check keeps its key and body, and the pending
// send stays.
export function convertKeysChecked(keys: ConvertKeys, sent: ConvertSend): ConvertKeys {
  return { ...keys, checked: { key: sent.key, body: sent.body } }
}

// What the page reads after the outcome of a convert from `id`, or null for
// nothing. A convert that landed reads the list, the zone at the id that it
// gave, and its records. A convert to a new id whose outcome is not known can
// have landed, and then the old id holds no zone: the page reads the list
// alone, and never the old id. A 404 reads the list, which drops the row.
// Any other outcome reads the zone, so a stale tag gets the tag of the new
// revision.
export function convertReads(id: string, move: string | null, outcome: SentOutcome<Converted>): Change | null {
  if (outcome.kind === "aborted") return null
  if (outcome.kind === "saved") return { kind: "zone-file", id: outcome.answer.zone }
  if (move !== null && mayHaveLanded(outcome)) return { kind: "zone-list" }
  if (outcome.kind === "failed" && outcome.problem.status === 404) return { kind: "zone-list" }
  return { kind: "zone-file", id }
}

// The id that a pending send moves the zone to, or null.
export function pendingMove(keys: ConvertKeys): string | null {
  return keys.pending?.body.id ?? null
}

// The key of each word of the toast after a convert: the kind or the source
// that the zone has now.
export function savedPhrase(target: ConvertTarget, name: string, revision: number): Phrase {
  return { key: `zones.convert.saved.${target}`, values: { name, revision } }
}
