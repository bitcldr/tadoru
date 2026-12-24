// The rules of "Add a public forwarder": whether the button shows, the services that the search
// shows, the transports and the facts of a service, the inputs that a pick sets, and the view
// of the entry form of a forward. The picker (forwarder-picker.tsx) draws them.

import type { ForwarderProfile } from "../../lib/api/forwarders.ts"
import type { IdleWord } from "../../lib/form-close.ts"
import type { Field } from "../../lib/drafts/fields.ts"
import type { EntryInputs, TableKey } from "../../lib/drafts/tables.ts"
import { type Input, inputOf, shownInput } from "../../lib/drafts/values.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { fold } from "../../lib/places/match.ts"

// "forwarders" is the picker of the field Forwarders, and "forward" the picker of Servers in the
// entry form of a forward by name.
export type PickerTarget = "forwarders" | "forward"

// The place of the button: a setting of a file, or a member of a list of tables.
export type PickerPlace = Pick<Field, "file" | "key" | "readOnly"> | { table: TableKey; key: string }

// The button shows for a writer, on Forwarders of server.toml that is not read-only, or on the
// member `to` of a forward. The entry form gets `writer` already false for a read-only list of
// tables.
export function offersPicker(target: PickerTarget, place: PickerPlace, writer: boolean): boolean {
  if (!writer) return false
  if (target === "forwarders") {
    return "file" in place && place.file === "server" && place.key === "forwarders" && !place.readOnly
  }
  return "table" in place && place.table === "forward" && place.key === "to"
}

// The services that the search shows, in the order of the server, and the pick that stays. Each
// word of the search, split at the spaces, must be in the service or in the operator, with no case
// and no accent. So "1.1.1.1" finds that service alone. A search that hides the pick clears it.
export type ShownProfiles = { profiles: ForwarderProfile[]; picked: string | null }

export function shownProfiles(
  catalog: readonly ForwarderProfile[],
  search: string,
  picked: string | null,
): ShownProfiles {
  const words = fold(search)
    .split(/\s+/)
    .filter((word) => word !== "")
  const profiles = catalog.filter((profile) => {
    const texts = [profile.service, profile.operator].map(fold)
    return words.every((word) => texts.some((text) => text.includes(word)))
  })
  return { profiles, picked: profiles.some((profile) => profile.id === picked) ? picked : null }
}

// The transports in the order of the picker: encrypted first, so the first pick
// of a service is encrypted where it offers that. The catalog of a newer server
// gives h3.
const TRANSPORTS: readonly string[] = ["tls", "https", "quic", "h3", "tcp", "udp"]

// One radio of "Transport". A transport that the console does not know shows as the server writes
// it, after the known ones, with the description of `other`.
export type TransportChoice = {
  transport: string
  label: Phrase | string
  about: Phrase
  entries: readonly string[]
  inUse: boolean
  // Why the user cannot pick it now, or null where a save takes its entries.
  refused: Phrase | null
}

// The transports over QUIC. No proxy carries them, so the reason names the proxy.
const OVER_QUIC: ReadonlySet<string> = new Set(["quic", "h3"])

// A profile with no `usable` says nothing of the transports, so each one can be picked. An empty list
// says that a save takes none.
export function transportsOf(profile: ForwarderProfile): TransportChoice[] {
  const inUse: ReadonlySet<string> = new Set(profile.in_use)
  const usable: ReadonlySet<string> | undefined = profile.usable && new Set(profile.usable)
  const rank = (transport: string) => {
    const index = TRANSPORTS.indexOf(transport)
    return index === -1 ? TRANSPORTS.length : index
  }
  const choices = profile.entries.map(({ transport, entries }): TransportChoice => {
    const known = TRANSPORTS.includes(transport)
    const words = `settings.catalog.transports.${transport}`
    return {
      transport,
      label: known ? { key: `${words}.label`, values: {} } : transport,
      about: { key: known ? `${words}.about` : "settings.catalog.transports.other", values: {} },
      entries,
      inUse: inUse.has(transport),
      refused:
        (usable?.has(transport) ?? true)
          ? null
          : { key: `settings.catalog.refused.${OVER_QUIC.has(transport) ? "quic" : "other"}`, values: {} },
    }
  })
  return choices.sort((a, b) => rank(a.transport) - rank(b.transport))
}

// The facts of the picked service. Each value has its words, and a value of a newer server shows
// as the server writes it (filters) or in the sentence of `other` (dnssec, ecs). A link shows only
// where safeLink keeps it.
export type ProfileFacts = {
  filters: (Phrase | string)[]
  dnssec: Phrase
  ecs: Phrase
  asOf: Phrase
  privacy: string | null
  homepage: string | null
}

const FILTERS: ReadonlySet<string> = new Set(["malware", "adult", "ads"])
const STATED: ReadonlySet<string> = new Set(["yes", "no", "unknown"])

export function profileFacts(profile: ForwarderProfile): ProfileFacts {
  const filters = profile.filters.map((word: string): Phrase | string =>
    FILTERS.has(word) ? { key: `settings.catalog.filter.${word}`, values: {} } : word,
  )
  return {
    filters: filters.length === 0 ? [{ key: "settings.catalog.filter.none", values: {} }] : filters,
    dnssec: stated("dnssec", profile.dnssec),
    ecs: stated("ecs", profile.ecs),
    asOf: { key: "settings.catalog.asOf", values: { date: profile.as_of } },
    privacy: safeLink(profile.privacy),
    homepage: safeLink(profile.homepage),
  }
}

function stated(fact: "dnssec" | "ecs", value: string): Phrase {
  if (STATED.has(value)) return { key: `settings.catalog.${fact}Value.${value}`, values: {} }
  return { key: `settings.catalog.${fact}Value.other`, values: { value } }
}

// The address of a link, only where URL reads it with the protocol https:.
export function safeLink(text: string): string | null {
  try {
    const url = new URL(text)
    return url.protocol === "https:" ? url.href : null
  } catch {
    return null
  }
}

// What a pick does with the entries in the field now.
export type ListMode = "replace" | "add"

// The lines of an input that are not blank, each without the spaces at its ends.
function heldLines(shown: string): string[] {
  return shown
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "")
}

// The field holds entries where a line of its shown input is not blank. Then the picker offers
// "Replace" and "Add".
export function holdsEntries(shown: string): boolean {
  return heldLines(shown).length > 0
}

// The input after a pick. A replace gives the entries, one on each line. An add keeps the lines
// that are not blank, and adds each entry that is not one of them.
export function nextList(mode: ListMode, shown: string, entries: readonly string[]): string {
  if (mode === "replace") return entries.join("\n")
  const lines = heldLines(shown)
  return [...lines, ...entries.filter((entry) => !lines.includes(entry))].join("\n")
}

// The input that a field shows in the draft: the edit of the user, or the input of the value that
// the form read. After "Use the default", the input of the default (shownInput). form.tsx gives
// each setting the same input.
export function draftInput(
  field: Field,
  draft: { base: Readonly<Record<string, unknown>>; edits: Readonly<Record<string, Input>> },
): string {
  const edit = draft.edits[field.key]
  return String(shownInput(field, edit !== undefined ? edit : inputOf(field, draft.base[field.key])))
}

// The shown input of "Resolution mode" in the draft, which form.tsx gives the setting Forwarders.
// `fields` are the fields of the form with their rules, so "Use the default" there gives its
// default. A form without the field gives none.
export function resolutionInput(
  fields: readonly Field[],
  draft: { base: Readonly<Record<string, unknown>>; edits: Readonly<Record<string, Input>> },
): string | undefined {
  const field = fields.find((entry) => entry.file === "server" && entry.key === "resolution")
  return field === undefined ? undefined : draftInput(field, draft)
}

// The line of recurse shows, and the pick sets "Resolution mode" to forward, where the picker of
// Forwarders opens while the draft has the mode at recurse. A forward by name
// works in both modes.
export function setsForward(target: PickerTarget, resolution: string | undefined): boolean {
  return target === "forwarders" && resolution === "recurse"
}

// The entries of the picked transport, and what to do with the entries there now.
export type PickedEntries = { entries: readonly string[]; mode: ListMode }

// The shown input of the field or the member, and for Forwarders the shown input of "Resolution
// mode" in the draft.
export type PickerInputs = { list: string; resolution?: string }

// One input that a pick sets: the key of the setting or of the member, and its new input.
export type PickChange = { key: string; input: string }

export function pickChanges(target: PickerTarget, inputs: PickerInputs, pick: PickedEntries): PickChange[] {
  const list = {
    key: target === "forwarders" ? "forwarders" : "to",
    input: nextList(pick.mode, inputs.list, pick.entries),
  }
  return setsForward(target, inputs.resolution) ? [list, { key: "resolution", input: "forward" }] : [list]
}

// The transport that "Transport" shows picked: the pick of the user where the server takes it, or
// else the first that the server takes in the order of the console, so the first pick is encrypted
// where it can be. A service with no transport that the server takes gives none.
export function chosenTransport(
  choices: readonly TransportChoice[],
  transport: string | null,
): TransportChoice | undefined {
  const usable = choices.filter((choice) => choice.refused === null)
  return usable.find((choice) => choice.transport === transport) ?? usable[0]
}

// What a click on "Use this forwarder" does. "use" gives the inputs that change, and the drawer
// closes. "missing" shows "Pick a service." and keeps the drawer open: no service that the search
// shows is picked, or the picked one offers no transport that the server takes.
export type UseOutcome = { kind: "use"; changes: PickChange[] } | { kind: "missing" }

export function outcomeOfUse(
  target: PickerTarget,
  inputs: PickerInputs,
  profile: ForwarderProfile | undefined,
  transport: string | null,
  mode: ListMode,
): UseOutcome {
  const choice = profile === undefined ? undefined : chosenTransport(transportsOf(profile), transport)
  if (choice === undefined) return { kind: "missing" }
  return { kind: "use", changes: pickChanges(target, inputs, { entries: choice.entries, mode }) }
}

// The view of the entry form of a forward: the form, or the picker in its place. "Back"
// and "Use this forwarder" go back to the form. A close by the user in the picker acts as
// "Back". A close in the form gives "drawer": the drawer closes a form with no change at
// once, and arms Cancel in a form with a change. The entry form sends no close: the drawer
// runs "Back" for each close in the picker, and handles the rest itself.
export type PickerView = "form" | "picker"
export type PickerEvent = "pick" | "back" | "use" | "close"

export function pickerView(view: PickerView, event: Exclude<PickerEvent, "close">): PickerView
export function pickerView(view: PickerView, event: PickerEvent): PickerView | "drawer"
export function pickerView(view: PickerView, event: PickerEvent): PickerView | "drawer" {
  switch (event) {
    case "pick":
      return "picker"
    case "back":
    case "use":
      return "form"
    case "close":
      return view === "picker" ? "form" : "drawer"
  }
}

// The picker shows second in its drawer, in place of the entry form of a forward.
// `onBack` goes back to the form, and `edited` says whether the entry form holds a change.
export type PickerBack = { onBack: () => void; edited: boolean }

// Where the focus goes as the picker shows. A first view gets it from the open of the drawer
// (null). A second view takes it, because the button that showed it is gone: the search on a wide
// screen, and the drawer on a phone or where no search shows, as an open of the drawer does.
export function pickerFocus(second: boolean, mobile: boolean, searchShown: boolean): "search" | "drawer" | null {
  if (!second) return null
  return !mobile && searchShown ? "search" : "drawer"
}

// The footer of the picker. As a first view, Cancel closes it at once. As a second view, the
// button says "Back", and it and each close by the user run `onBack` and hold the drawer. The
// drawer learns from `edited` whether the entry form holds a change.
export function pickerFooter(back: PickerBack | undefined): {
  word: IdleWord
  edited: boolean
  onBack: (() => void) | undefined
} {
  return { word: back ? "back" : "cancel", edited: back?.edited ?? false, onBack: back?.onBack }
}

// The inputs of the entry form after "Use this forwarder": each input that the pick changes, and
// the others as they were.
export function afterUse(inputs: Readonly<EntryInputs>, changes: readonly PickChange[]): EntryInputs {
  return { ...inputs, ...Object.fromEntries(changes.map((change) => [change.key, change.input])) }
}
