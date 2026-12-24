// The rules of the Add dialog and of the keys of the zone changes. The
// component keeps the text that the user typed, and these functions turn
// it into the body.
import type {
  NewImport,
  NewStubServer,
  NewZone,
  NewZoneKind,
  RevisionWarning,
  SerialScheme,
} from "../../lib/api/zones.ts"
import type { FileWarnings } from "../../lib/drafts/check.ts"
import type { Pending } from "../../lib/drafts/draft.ts"
import { keyFor, pendingAfter } from "../../lib/drafts/key.ts"
import type { SentOutcome } from "../../lib/drafts/save.ts"
import type { Translate } from "../../lib/feedback/problem-message.ts"
import { type Phrase, textOf } from "../../lib/phrase.ts"
import { nameFromFile } from "./import/import.ts"
import type { ZoneAction } from "./outcome.ts"
import { idFromName, insideZone, needsAddresses } from "./view.ts"

// The most servers that a static stub takes.
export const MAX_SERVERS = 8

// How a stub finds its servers.
export type StubSourceKind = "learned" | "listed"

// One server of a static stub, as typed: its name, and its addresses one on
// each line.
export type ServerRow = { name: string; addresses: string }

const EMPTY_SERVER: ServerRow = { name: "", addresses: "" }

// What the user typed. `idEdited` is true once the user changed Id by hand,
// and then the name no longer fills it.
// Where the records of a new primary come from.
export type RecordsSource = "defaults" | "file"

// How the serial of a new primary moves: the scheme of the DNS settings,
// which sends no `serial`, or a scheme that the zone keeps in its zone.toml.
export type SerialChoice = "default" | SerialScheme

// Each scheme of the generated types, so a scheme that a newer server adds
// fails the type check here until the form offers it.
const SCHEMES = { increment: "increment", unixtime: "unixtime", date: "date" } as const satisfies {
  [scheme in SerialScheme]: scheme
}

// The choices of the serial, in the order of the form.
export const SERIAL_CHOICES: readonly SerialChoice[] = ["default", ...Object.values(SCHEMES)]

// What a copy of a secondary needs of its ZONEMD record: the rule of the DNS settings, which
// sends no `zonemd`, or a rule that the zone keeps in its zone.toml.
export type ZonemdRule = NonNullable<NewZone["zonemd"]>
export type ZonemdChoice = "default" | ZonemdRule

const ZONEMD_RULES = { verify: "verify", require: "require", off: "off" } as const satisfies {
  [rule in ZonemdRule]: rule
}

// The choices of the ZONEMD check, in the order of the form.
export const ZONEMD_CHOICES: readonly ZonemdChoice[] = ["default", ...Object.values(ZONEMD_RULES)]

export type AddDraft = {
  kind: NewZoneKind
  name: string
  // True once the user typed a name, and then a zone file no longer fills it.
  nameEdited: boolean
  id: string
  idEdited: boolean
  nameServer: string
  addresses: string
  // The primaries of a stub that learns its servers, of a secondary or of a secondary catalog, one
  // on each line. Each names the servers that hold the zone, so the kinds share the text.
  primaries: string
  // The sources of a local root, one address on each line. Empty takes the built-in list. It is
  // apart from the primaries of a stub, which name other servers.
  rootPrimaries: string
  source: StubSourceKind
  // The servers of a stub that lists them. It starts with one empty row.
  servers: ServerRow[]
  // The records of a primary: an SOA and an NS record, or the chosen file.
  records: RecordsSource
  file: File | null
  // The serial scheme of a primary.
  serial: SerialChoice
  // The name of the shared key that a secondary signs its requests to the primaries with.
  primaryKey: string
  // The ZONEMD check of a secondary, the pins of its primaries, one on each line, and whether it
  // shows them the client certificate of this server.
  zonemd: ZonemdChoice
  pins: string
  clientCertificate: boolean
  // The names at or below which a secondary catalog makes its members, one on each line, and the
  // most members that it makes, as typed. Empty takes the number of the server.
  memberNames: string
  maxMembers: string
}

export const EMPTY_ADD: AddDraft = {
  kind: "primary",
  name: "",
  nameEdited: false,
  id: "",
  idEdited: false,
  nameServer: "",
  addresses: "",
  primaries: "",
  rootPrimaries: "",
  source: "learned",
  servers: [EMPTY_SERVER],
  records: "defaults",
  file: null,
  serial: "default",
  primaryKey: "",
  zonemd: "default",
  pins: "",
  clientCertificate: false,
  memberNames: "",
  maxMembers: "",
}

// The name of the root zone, which a local root always takes, and the id that its form starts
// with while the user has not typed one.
export const ROOT_NAME = "."
export const ROOT_ID = "root"

// The draft after the user chose a kind. While the user has not typed an id, a local root takes
// the id `root`, and another kind the id of the name again.
export function withKind(draft: AddDraft, kind: NewZoneKind): AddDraft {
  if (draft.idEdited) return { ...draft, kind }
  return { ...draft, kind, id: kind === "local_root" ? ROOT_ID : idFromName(draft.name) }
}

// The draft after the user typed a name: Id follows until the user edits it.
export function withName(draft: AddDraft, name: string): AddDraft {
  return { ...draft, name, nameEdited: name !== "", id: draft.idEdited ? draft.id : idFromName(name) }
}

// The draft after the user chose a zone file. The name of the file fills Name
// while the user has not typed one, and Name then fills Id.
export function withFile(draft: AddDraft, file: File): AddDraft {
  const name = draft.nameEdited ? null : nameFromFile(file.name)
  const next = { ...draft, file }
  if (name === null) return next
  return { ...next, name, id: draft.idEdited ? draft.id : idFromName(name) }
}

// The body of an add from a zone file, which is also its pending body. It
// holds the text itself and not a digest of it: the same file gives the same
// string, so a resend keeps its key, and a changed file gives a new key. The
// compare of two strings is cheap, and a digest would need an async step.
// `serial` is there only where the user chose a scheme.
export type ImportBody = { name: string; id: string; text: string; serial?: SerialScheme }

export function importBody(draft: AddDraft, text: string): ImportBody {
  return { name: draft.name.trim(), id: draft.id.trim(), text, ...serialOf(draft) }
}

// The query of the import of a new zone: its name, and its scheme where the
// user chose one.
export function importQuery(body: ImportBody): NewImport {
  return body.serial === undefined ? { name: body.name } : { name: body.name, serial: body.serial }
}

// The `serial` of a body: nothing for the scheme of the DNS settings.
function serialOf(draft: AddDraft): { serial?: SerialScheme } {
  return draft.serial === "default" ? {} : { serial: draft.serial }
}

// True when the draft differs from the empty form, so a close asks first.
// A choice counts, such as Stub or a file, and so does the text of
// a field that the chosen kind hides, because the form keeps it. A change
// that the user takes back is no change. The flags that say whether the user
// typed Name or Id do not count: they show nothing.
export function addEdited(draft: AddDraft): boolean {
  const changed = SHOWN_KEYS.some((key) => draft[key] !== EMPTY_ADD[key])
  const servers =
    draft.servers.length !== EMPTY_ADD.servers.length ||
    draft.servers.some((row) => row.name !== EMPTY_SERVER.name || row.addresses !== EMPTY_SERVER.addresses)
  return changed || servers
}

// The fields of the draft that the user sees, the rows of the servers aside.
const SHOWN_KEYS = [
  "kind",
  "name",
  "id",
  "nameServer",
  "addresses",
  "primaries",
  "rootPrimaries",
  "source",
  "records",
  "file",
  "serial",
  "primaryKey",
  "zonemd",
  "pins",
  "clientCertificate",
  "memberNames",
  "maxMembers",
] as const satisfies readonly (keyof AddDraft)[]

// The draft after the user typed an id.
export function withId(draft: AddDraft, id: string): AddDraft {
  return { ...draft, id, idEdited: true }
}

// The lines of a list field, trimmed, with no empty line.
export function lines(text: string): string[] {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "")
}

// The rows with one more empty server row, up to the most that the server
// takes.
export function withMoreServers(servers: readonly ServerRow[]): ServerRow[] {
  return servers.length >= MAX_SERVERS ? [...servers] : [...servers, EMPTY_SERVER]
}

// The rows without the row at `index`. The last row stays.
export function withoutServer(servers: readonly ServerRow[], index: number): ServerRow[] {
  return servers.length <= 1 ? [...servers] : servers.filter((_, at) => at !== index)
}

// The rows with the row at `index` changed.
export function withServerRow(servers: readonly ServerRow[], index: number, change: Partial<ServerRow>): ServerRow[] {
  return servers.map((row, at) => (at === index ? { ...row, ...change } : row))
}

// The servers of the body: a row with an empty name goes, and so do the
// addresses of a server outside the zone, which the server refuses.
export function serversBody(rows: readonly ServerRow[], apex: string): NewStubServer[] {
  return rows
    .map((row) => ({ name: row.name.trim(), addresses: lines(row.addresses) }))
    .filter((row) => row.name !== "")
    .map(({ name, addresses }) => (insideZone(name, apex) && addresses.length > 0 ? { name, addresses } : { name }))
}

// The row of the form that holds the server at `at` of the body, or null. The body leaves out a row
// with an empty name, so its third server can be the fourth row.
export function serverRowOf(rows: readonly ServerRow[], at: number): number | null {
  const named = rows.flatMap((row, index) => (row.name.trim() === "" ? [] : [index]))
  return named[at] ?? null
}

// The index of the first row with a server inside the zone and no address, or
// null. Rows with an empty name do not count, as in serversBody. The server
// takes such a server beside a reachable one and only logs a warning, so the
// dialog refuses it before the send.
export function missingAddress(rows: readonly ServerRow[], apex: string): number | null {
  const at = rows.findIndex(
    (row) => row.name.trim() !== "" && insideZone(row.name, apex) && lines(row.addresses).length === 0,
  )
  return at === -1 ? null : at
}

// True where the most members of a new secondary catalog are no whole number, so the body cannot
// hold them. The server checks the bounds of a number.
export function badMaxMembers(draft: AddDraft): boolean {
  return draft.kind === "secondary_catalog" && !wholeOrEmpty(draft.maxMembers)
}

// True for a number that a body can hold, and for an empty field, which leaves it to the server.
export function wholeOrEmpty(text: string): boolean {
  return /^(\d{1,9})?$/.test(text.trim())
}

// The body of the add. A choice keeps the text of the fields that it hides,
// but the body holds only the fields that show. A primary has no `kind`, as
// before. A stub sends its primaries or its servers as they are, so the server
// refuses an empty list or one over eight. A name server left empty is left out of a
// primary, and so is a list of addresses that is empty or that the dialog does
// not show, and the serial scheme of the DNS settings. A stub sends no serial,
// which the server refuses. A catalog zone sends its name and its id alone,
// because the server builds its records and refuses any other key. The server
// checks the rest. A local root sends the name of the root zone, and its sources only where the
// user wrote some: without them, the server takes the built-in list, and it refuses an empty list.
// A secondary sends its primaries as they are, and the shared key, the ZONEMD check, the pins and
// the client certificate only where the user set them. The pins and the certificate go whatever the primaries
// are, so none of them is lost in silence. The server refuses them beside plain primaries, but its words
// do not say why, so fieldRefusal of outcome.ts adds the reason. A secondary catalog sends the
// same, its member names as they are, and its most members where the user wrote a number.
export function addBody(draft: AddDraft): NewZone {
  const name = draft.name.trim()
  const id = draft.id.trim()
  if (draft.kind === "catalog") return { name, id, kind: "catalog" }
  if (draft.kind === "local_root") {
    const primaries = lines(draft.rootPrimaries)
    return { name: ROOT_NAME, id, kind: "local_root", ...(primaries.length === 0 ? {} : { primaries }) }
  }
  if (draft.kind === "secondary" || draft.kind === "secondary_catalog") {
    const key = draft.primaryKey.trim()
    const pins = lines(draft.pins)
    const max = draft.maxMembers.trim()
    return {
      name,
      id,
      kind: draft.kind,
      primaries: lines(draft.primaries),
      ...(draft.kind === "secondary_catalog" ? { member_names: lines(draft.memberNames) } : {}),
      ...(draft.kind === "secondary_catalog" && max !== "" ? { max_members: Number(max) } : {}),
      ...(key === "" ? {} : { primary_key: key }),
      ...(draft.zonemd === "default" ? {} : { zonemd: draft.zonemd }),
      ...(pins.length === 0 ? {} : { primary_pins: pins }),
      ...(draft.clientCertificate ? { primary_client_certificate: true } : {}),
    }
  }
  if (draft.kind === "stub") {
    return draft.source === "listed"
      ? { name, id, kind: "stub", servers: serversBody(draft.servers, name) }
      : { name, id, kind: "stub", primaries: lines(draft.primaries) }
  }
  const nameServer = draft.nameServer.trim()
  const addresses = needsAddresses(name, nameServer) ? lines(draft.addresses) : []
  return {
    name,
    id,
    ...(nameServer === "" ? {} : { name_server: nameServer }),
    ...(addresses.length === 0 ? {} : { addresses }),
    ...serialOf(draft),
  }
}

// The pending change of each zone and action: its key and body. startPending
// sets it before the send, and keepPending drops it once the outcome is known.
// An add has no zone yet, so its slot has an empty id.
export type ZonePending = ReadonlyMap<string, Pending<unknown>>

function slotOf(action: ZoneAction, id: string): string {
  return `${action}:${id}`
}

// The change to send: the pending key while the body is the same, else a new
// key.
export function sentFor(pending: ZonePending, action: ZoneAction, id: string, body: unknown): Pending<unknown> {
  return { key: keyFor(pending.get(slotOf(action, id)) ?? null, body), body }
}

// The map with `sent` in its slot, set before the send. A second click while
// the first try is in flight then finds the same key.
export function startPending(
  pending: ZonePending,
  action: ZoneAction,
  id: string,
  sent: Pending<unknown>,
): ZonePending {
  return new Map(pending).set(slotOf(action, id), sent)
}

// The map after an outcome: a known outcome drops the slot, and an unknown one
// keeps `sent`, so the same action sends the same key again.
export function keepPending(
  pending: ZonePending,
  action: ZoneAction,
  id: string,
  sent: Pending<unknown>,
  outcome: SentOutcome<unknown>,
): ZonePending {
  const next = new Map(pending)
  const kept = pendingAfter(outcome, sent)
  if (kept === null) next.delete(slotOf(action, id))
  else next.set(slotOf(action, id), kept)
  return next
}

// The map after the outcome of a send. A drawer that closed during the send,
// by the back gesture of a phone, dropped its slot, and the outcome keeps it
// dropped, so the text of a zone file does not stay in memory. Else as
// keepPending.
export function pendingAfterSend(
  pending: ZonePending,
  action: ZoneAction,
  id: string,
  sent: Pending<unknown>,
  outcome: SentOutcome<unknown>,
  closed: boolean,
): ZonePending {
  return closed ? dropPending(pending, action, id) : keepPending(pending, action, id, sent, outcome)
}

// The map without the slot of `action` and `id`. A closed dialog drops its
// slot, so the text of a zone file does not stay in memory.
export function dropPending(pending: ZonePending, action: ZoneAction, id: string): ZonePending {
  const next = new Map(pending)
  next.delete(slotOf(action, id))
  return next
}

// The warnings whose words the console says itself, because the words of the
// server name a key of the file and not a field of the form.
const WARNINGS: ReadonlyMap<RevisionWarning["code"], string> = new Map([
  ["catalog_unsigned", "zones.addWarnings.catalogUnsigned"],
  ["catalog_members_unsigned", "zones.addWarnings.catalogMembersUnsigned"],
])

// What the server warns of in the zone `id` after its add, as sentences. The
// answer lists the warnings of the whole configuration, so those of another file stay out.
export function zoneWarnings(id: string, warnings: readonly RevisionWarning[], primaries: readonly string[]): Phrase[] {
  const own = warnings.filter((warning) => warning.file === `zones/${id}/zone.toml`)
  return warningPhrases(own, primaries)
}

// The sentences of `warnings`, all of one zone. The server warns of a catalog with no shared key for
// every transport. Over TLS or QUIC the certificate check protects the copy, so nothing is wrong where
// every one of `primaries`, the entries that the body sent, is encrypted.
function warningPhrases(warnings: readonly RevisionWarning[], primaries: readonly string[]): Phrase[] {
  const encrypted = primaries.length > 0 && primaries.every((primary) => /^(tls|quic):\/\//.test(primary))
  return warnings
    .filter((warning) => !(encrypted && warning.code === "catalog_unsigned"))
    .map(({ code, detail }): Phrase => {
      const key = WARNINGS.get(code)
      if (key !== undefined) return { key, values: {} }
      return { key: "zones.addWarnings.other", values: { detail: /[.!?]$/.test(detail) ? detail : `${detail}.` } }
    })
}

// True where a warning is about the zone `id`. A warning about its records names their file. One that
// the server finds with a setting of the node or of [zones] names node.toml or server.toml, and only
// its words name the zone. The entry `more` counts the warnings that the server left out.
function ofZone(id: string, { file, code, detail }: RevisionWarning): boolean {
  return code !== "more" && (file.startsWith(`zones/${id}/`) || detail.startsWith(`zone ${id} `))
}

// What the review of a change of zone.toml shows of the warnings of its check: those about the zone (ofZone), in
// the words of the toast after an add. The answer of the server can be cut (fileWarnings).
export function zoneCheckWarnings(
  id: string,
  warnings: readonly RevisionWarning[] | undefined,
  primaries: readonly string[],
  t: Translate,
): FileWarnings {
  const list = warnings ?? []
  return {
    words: warningPhrases(
      list.filter((warning) => ofZone(id, warning)),
      primaries,
    ).map((phrase) => textOf(phrase, t)),
    cut: list.some(({ code }) => code === "more"),
  }
}
