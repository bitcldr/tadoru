// The rules of the Add dialog and of the keys of the zone changes. The design
// is in docs/06-serve/01-zones.md, under "Add a zone". The component keeps
// the text that the user typed, and these functions turn it into the body.
import type { NewStubServer, NewZone, NewZoneKind } from "../api/zones.ts"
import type { Pending } from "../settings/draft.ts"
import { keyFor, pendingAfter } from "../settings/key.ts"
import type { SentOutcome } from "../settings/save.ts"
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
export type AddDraft = {
  kind: NewZoneKind
  name: string
  id: string
  idEdited: boolean
  nameServer: string
  addresses: string
  // The primaries of a stub that learns its servers, one address on each line.
  primaries: string
  source: StubSourceKind
  // The servers of a stub that lists them. It starts with one empty row.
  servers: ServerRow[]
}

export const EMPTY_ADD: AddDraft = {
  kind: "primary",
  name: "",
  id: "",
  idEdited: false,
  nameServer: "",
  addresses: "",
  primaries: "",
  source: "learned",
  servers: [EMPTY_SERVER],
}

// The draft after the user typed a name: Id follows until the user edits it.
export function withName(draft: AddDraft, name: string): AddDraft {
  return { ...draft, name, id: draft.idEdited ? draft.id : idFromName(name) }
}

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

// The draft with one more empty server row, up to the most that the server takes.
export function addServer(draft: AddDraft): AddDraft {
  if (draft.servers.length >= MAX_SERVERS) return draft
  return { ...draft, servers: [...draft.servers, EMPTY_SERVER] }
}

// The draft without the server row at `index`. The last row stays.
export function removeServer(draft: AddDraft, index: number): AddDraft {
  if (draft.servers.length <= 1) return draft
  return { ...draft, servers: draft.servers.filter((_, at) => at !== index) }
}

// The draft with the row at `index` changed.
export function withServer(draft: AddDraft, index: number, change: Partial<ServerRow>): AddDraft {
  return { ...draft, servers: draft.servers.map((row, at) => (at === index ? { ...row, ...change } : row)) }
}

// The servers of the body: a row with an empty name goes, and so do the
// addresses of a server outside the zone, which the server refuses.
export function serversBody(rows: readonly ServerRow[], apex: string): NewStubServer[] {
  return rows
    .map((row) => ({ name: row.name.trim(), addresses: lines(row.addresses) }))
    .filter((row) => row.name !== "")
    .map(({ name, addresses }) => (insideZone(name, apex) && addresses.length > 0 ? { name, addresses } : { name }))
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

// The body of the add. A choice keeps the text of the fields that it hides,
// but the body holds only the fields that show. A primary has no `kind`, as
// before. A stub sends its primaries or its servers as they are, so the server
// refuses an empty list or one over eight. A name server left empty is left out of a
// primary, and so is a list of addresses that is empty or that the dialog does
// not show. The server checks the rest.
export function addBody(draft: AddDraft): NewZone {
  const name = draft.name.trim()
  const id = draft.id.trim()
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
  }
}

// The pending change of each zone and action: its key and body. startPending
// sets it before the send, and keepPending drops it once the outcome is known
// (ADR-023). An add has no zone yet, so its slot has an empty id.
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
// the first try is in flight then finds the same key (ADR-023).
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
