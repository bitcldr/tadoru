// What a page shows after a change of a zone: the field of a refusal, the
// toast, and whether the page reads again. The component calls `t`, so
// this file gives keys of common.json and the problem of the server.
import type { Problem } from "../../lib/api/problem.ts"
import { problemMessage, type Translate } from "../../lib/feedback/problem-message.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import type { SentOutcome } from "../../lib/drafts/save.ts"
import { type AddDraft, type ServerRow, serverRowOf } from "./add.ts"
import { needsAddresses } from "./view.ts"

export type ZoneAction = "add" | "remove" | "turnOff" | "turnOn" | "freeze" | "thaw" | "replace"

// The field of the Add dialog that the server names.
export type SecondaryField = "primaries" | "primaryKey" | "zonemd" | "pins" | "clientCertificate"
// The two more fields of a secondary catalog.
export type CatalogField = "memberNames" | "maxMembers"
// The fields of a new primary that starts empty.
export type PrimaryField = "nameServer" | "addresses"
// "server" is one row of the servers of a static stub: its Name or its Addresses (refusedServer).
export type ZoneField = "id" | "name" | "server" | PrimaryField | SecondaryField | CatalogField

export type ZoneResult =
  // The change landed. The page shows its own toast, which needs the answer.
  | { kind: "saved" }
  // The words of the server under a field of the Add dialog.
  | { kind: "field"; field: ZoneField; problem: Problem }
  // The words of the server above the fields of the Add dialog, or in the
  // Thaw or the Replace dialog.
  | { kind: "form"; problem: Problem }
  // The line of a form. The same action sends the same key.
  | { kind: "unknown"; problem: Problem }
  // No zone has this id: another change removed it. The notice is the toast
  // "{{name}} is gone". The list reads again, and the page goes back to the list.
  | { kind: "gone"; notice: Notice }
  // A toast, and a read of the list or of the zone where `reload` is true.
  | { kind: "toast"; notice: Notice; reload: boolean }
  // The list or the zone reads again, and the dialog keeps its values.
  | { kind: "reload" }
  | { kind: "aborted" }

const ZONE_EXISTS = "/problems/zone-exists"
const ZONE_FROZEN = "/problems/zone-frozen"
const ZONE_NOT_FROZEN = "/problems/zone-not-frozen"
const CATALOG_IN_USE = "/problems/catalog-in-use"
export const UNREADABLE_BODY = "/problems/unreadable-body"

// The zones that the toast of a catalog zone in use names by their names.
// The rest it counts.
const IN_USE_NAMED = 3

// The field of each setting that the server names in a refusal of an add.
const FIELDS: ReadonlyMap<string, ZoneField> = new Map([
  ["id", "id"],
  ["name", "name"],
  ["name_server", "nameServer"],
  ["addresses", "addresses"],
  ["primaries", "primaries"],
  ["primary_key", "primaryKey"],
  ["zonemd", "zonemd"],
  ["primary_pins", "pins"],
  ["primary_client_certificate", "clientCertificate"],
  ["member_names", "memberNames"],
  ["max_members", "maxMembers"],
])

// The field of the Add dialog that a problem belongs to: Id for `zone-exists`,
// else the field of its setting. An entry of a list, such as
// `primary_pins[1]`, belongs to the field of the list, and the name or an address
// of a server to its row. Every other problem, such as one of the whole list `servers`,
// gives null and shows above the fields.
export function fieldOfZoneProblem(problem: Problem): ZoneField | null {
  if (problem.type === ZONE_EXISTS) return "id"
  if (refusedServer(problem) !== null) return "server"
  return FIELDS.get(problem.setting?.replace(/\[.*$/, "") ?? "") ?? null
}

// The field of a row of the servers.
export type ServerPart = "name" | "addresses"

// The server that the problem refuses, by its place in the list that the body sent, from 0, and the
// field of its row: `servers[2].name` gives 2 and its Name, and `servers[0].addresses[1]` gives 0 and
// its Addresses. Null for every other problem.
export function refusedServer({ setting }: Problem): { at: number; part: ServerPart } | null {
  const [, at, address] = /^servers\[(\d+)\]\.(?:name|(addresses)(?:\[\d+\])?)$/.exec(setting ?? "") ?? []
  return at === undefined ? null : { at: Number(at), part: address === undefined ? "name" : "addresses" }
}

// The row of the form that holds the refused server, and its field. Null for every other problem,
// and for a server that no row holds.
export function refusedRow(problem: Problem, rows: readonly ServerRow[]): { row: number; part: ServerPart } | null {
  const server = refusedServer(problem)
  const row = server === null ? null : serverRowOf(rows, server.at)
  return server === null || row === null ? null : { row, part: server.part }
}

// The sentence of the console for a refusal of a field that only primaries over TLS or QUIC take.
const PLAIN_PRIMARIES: ReadonlyMap<ZoneField, string> = new Map([
  ["pins", "zones.newSecondary.plainPins"],
  ["clientCertificate", "zones.newSecondary.plainCertificate"],
])

// The words under a field after a refusal: the title of the problem, the number of the entry where
// the setting ends with one of a list, from 1, and the detail. The words of a server stand in its own
// row, so they have the number of its address alone. A body with pins or a client certificate
// gets the same fixed detail for almost each refusal, so the detail alone does not say what is
// wrong. For the same reason, the console says itself that pins and the client certificate need
// primaries over TLS or QUIC. `primaries` holds the entries that the body sent. For a value that does
// not read, the server speaks of the body and its columns, so the words are those of the console.
export function fieldRefusal(problem: Problem, primaries: readonly string[], t: Translate): string {
  const at = /\[(\d+)\]$/.exec(problem.setting ?? "")?.[1]
  if (problem.type === UNREADABLE_BODY) return unreadableWords(problem.setting, at, t)
  const { title, detail } = problemMessage(problem, t)
  const said =
    detail === undefined
      ? title
      : at === undefined
        ? t("zones.refusedField", { title, detail })
        : t("zones.refusedEntry", { title, detail, entry: Number(at) + 1 })
  const plain = primaries.some((primary) => /^(tls|quic):\/\//.test(primary))
    ? undefined
    : PLAIN_PRIMARIES.get(fieldOfZoneProblem(problem) ?? "id")
  return plain === undefined ? said : `${t(plain)} ${said}`
}

// `at` is the place of the entry in its list, from 0.
function unreadableWords(setting: string | undefined, at: string | undefined, t: Translate): string {
  if (at === undefined) return t("zones.unreadable.value")
  const address = /^(servers\[\d+\]\.)?addresses\[/.test(setting ?? "")
  return t(address ? "zones.unreadable.address" : "zones.unreadable.entry", { entry: Number(at) + 1 })
}

// True where the form of this draft shows the field, so words can stand under it. A local root
// has no Name. A primary from a zone file has no Name server, and its Addresses show only where the
// server needs them. A stub has rows of servers where the user lists them. A secondary and a
// secondary catalog have the other fields with a place for their words, and the secondary catalog
// alone has its own two. The words of a field that does not show go above the fields.
export function showsField(draft: AddDraft, field: ZoneField): boolean {
  const { kind } = draft
  if (field === "id") return true
  if (field === "name") return kind !== "local_root"
  if (field === "server") return kind === "stub" && draft.source === "listed"
  if (field === "nameServer") return kind === "primary" && draft.records !== "file"
  if (field === "addresses") return showsField(draft, "nameServer") && needsAddresses(draft.name, draft.nameServer)
  if (field === "memberNames" || field === "maxMembers") return kind === "secondary_catalog"
  return kind === "secondary" || kind === "secondary_catalog"
}

// What the page shows for the outcome of `action`. `name` is the name of the
// zone, for the toasts. `names` gives the name of a zone by its id, with no
// final dot, for the zones that a catalog zone in use names.
export function zoneOutcome(
  action: ZoneAction,
  outcome: SentOutcome<unknown>,
  name: string,
  names: ReadonlyMap<string, string> = new Map(),
): ZoneResult {
  switch (outcome.kind) {
    case "saved":
      return { kind: "saved" }
    case "aborted":
      return { kind: "aborted" }
    case "unknown":
      return { kind: "unknown", problem: outcome.problem }
    case "conflict":
      return { kind: "reload" }
    case "refused":
      return refused(action, outcome.problem, outcome.replay)
    case "failed":
      return failed(action, outcome.problem, name, names)
  }
}

function toastFailed(problem: Problem): ZoneResult {
  return { kind: "toast", notice: { kind: "failed", problem }, reload: false }
}

// A 422, or the replay of a first refusal, which holds the first one. A
// replay shows above the fields, never at the place of the first refusal.
function refused(action: ZoneAction, problem: Problem, replay: boolean): ZoneResult {
  const field = action === "add" && !replay ? fieldOfZoneProblem(problem) : null
  if (field !== null) return { kind: "field", field, problem }
  if (action === "add" || action === "thaw" || action === "replace") return { kind: "form", problem }
  return toastFailed(problem)
}

// A 409 or a 404 that the sequence does not know, and any other failure.
function failed(action: ZoneAction, problem: Problem, name: string, names: ReadonlyMap<string, string>): ZoneResult {
  if (action === "add") {
    const field = fieldOfZoneProblem(problem)
    return field === null ? { kind: "form", problem } : { kind: "field", field, problem }
  }
  const turn = action === "remove" || action === "turnOff" || action === "turnOn" || action === "replace"
  if (turn && problem.status === 409 && problem.type === ZONE_FROZEN) {
    return {
      kind: "toast",
      notice: { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
      reload: false,
    }
  }
  if (action === "remove" && problem.status === 409 && problem.type === CATALOG_IN_USE && problem.zones) {
    return { kind: "toast", notice: inUseNotice(name, problem.zones, names), reload: false }
  }
  if (problem.status === 404) {
    return { kind: "gone", notice: { kind: "info", phrase: { key: "zones.gone", values: { name } } } }
  }
  if (action === "freeze" && problem.status === 409 && problem.type === ZONE_FROZEN) {
    return {
      kind: "toast",
      notice: { kind: "info", phrase: { key: "zones.frozenFirst", values: { name } } },
      reload: true,
    }
  }
  if (action === "thaw" && problem.status === 409 && problem.type === ZONE_NOT_FROZEN) {
    return {
      kind: "toast",
      notice: { kind: "info", phrase: { key: "zones.thawedFirst", values: { name } } },
      reload: true,
    }
  }
  return toastFailed(problem)
}

// The toast of a removal of a catalog zone that zones name: the first three by
// their names, an id with no name as itself, and a count of the rest. Up to
// three zones, the count is of the zones, so one zone gets its own words. The
// change read the list or the zone again already, so the toast reads nothing.
export function inUseNotice(name: string, zones: readonly string[], names: ReadonlyMap<string, string>): Notice {
  const named = zones.slice(0, IN_USE_NAMED).map((id) => names.get(id) ?? id)
  const more = zones.length - named.length
  const values = { name, zones: named.join(", "), count: more > 0 ? more : zones.length }
  const key = more > 0 ? "zones.catalog.inUseMore" : "zones.catalog.inUse"
  return { kind: "failedPhrase", phrase: { key, values } }
}
