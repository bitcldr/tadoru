// The rules of the Add dialog and of the keys of the zone changes. The design
// is in docs/06-serve/01-zones.md, under "Add a zone". The component keeps
// the text that the user typed, and these functions turn it into the body.
import type { NewZone, NewZoneKind } from "../api/zones.ts"
import type { Pending } from "../settings/draft.ts"
import { keyFor, pendingAfter } from "../settings/key.ts"
import type { SentOutcome } from "../settings/save.ts"
import type { ZoneAction } from "./outcome.ts"
import { idFromName, needsAddresses } from "./view.ts"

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
}

export const EMPTY_ADD: AddDraft = {
  kind: "primary",
  name: "",
  id: "",
  idEdited: false,
  nameServer: "",
  addresses: "",
  primaries: "",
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

// The body of the add. A choice keeps the text of the fields that it hides,
// but the body holds only the fields that show. A primary has no `kind`, as
// before. A stub sends its primaries as they are, so the server refuses an
// empty list or one over eight. A name server left empty is left out of a
// primary, and so is a list of addresses that is empty or that the dialog does
// not show. The server checks the rest.
export function addBody(draft: AddDraft): NewZone {
  const name = draft.name.trim()
  const id = draft.id.trim()
  if (draft.kind === "stub") return { name, id, kind: "stub", primaries: lines(draft.primaries) }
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
