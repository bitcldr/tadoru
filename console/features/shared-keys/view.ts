// The rules of the Shared keys page as pure functions, so a test holds each row of the tables of
// answers: what the drawer of a new key does with an answer, what the view of a lost answer says,
// and what a remove does. No rule here sees a secret, except keyClause, which writes the one that
// the server made into a clause for the peer.
import type { Result } from "../../lib/api/client.ts"
import type { KeyUse, Problem } from "../../lib/api/problem.ts"
import type { AddedTsigKey, NewTsigKey, TsigAlgorithm, TsigFault, TsigKey, TsigKeys } from "../../lib/api/tsig-keys.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import { formatDateTime } from "../../lib/format.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { settingAddress, zoneAddress } from "../../lib/places/table.ts"

const KEY_EXISTS = "/problems/tsig-key-exists"
const KEY_UNKNOWN = "/problems/tsig-key-unknown"
const KEY_IN_USE = "/problems/tsig-key-in-use"
const KEYS_UNREADABLE = "/problems/tsig-keys-unreadable"
const KEYS_UNWRITTEN = "/problems/tsig-keys-unwritten"
const UNAVAILABLE = "/problems/unavailable"
const BUSY = "/problems/busy"

const phrase = (key: string, values: Phrase["values"] = {}): Phrase => ({ key, values })

// The choice of the secret in the form.
export type SecretKind = "made" | "base64" | "text"

// What the form sent: the name as typed, the algorithm, the kind of the secret, and the length of a
// given secret where the console can count it. It never holds the secret.
export type SentKey = { name: string; algorithm: TsigAlgorithm; secret: SecretKind; octets: number | null }

// The names of the list that the page held at the send. null: the page had no read, a failed read,
// or a fault.
export type Before = readonly string[] | null

// The field of the form under which a refusal shows.
export type KeyField = "name" | "algorithm" | "secret"

const FIELDS: Readonly<Record<string, KeyField>> = {
  name: "name",
  algorithm: "algorithm",
  secret_base64: "secret",
  secret_text: "secret",
}

// An answer is sure where the server says that the change did not start or did not land. Only a
// problem document with a type of the server counts. A page of a proxy (about:blank) and a problem
// of the console are never sure.
function ofServer(problem: Problem): boolean {
  return problem.type.startsWith("/problems/")
}

const isBusy = (problem: Problem) => problem.status === 429 && problem.type === BUSY

// What the drawer of a new key does with an answer, and whether the list and the health read again.
// "secret": the view of the secret once. "close": the drawer closes with the toast. "field": the
// words of the server under the field. "wait": one second, then the same send once more. "top": the
// words at the top of the form, with "Try again" where `retry` holds. "runs": a second 429 after
// "Try again" of the view of a lost answer. "lost": the view of a lost answer.
export type AddStep = (
  | { kind: "secret"; added: AddedTsigKey }
  | { kind: "close"; notice: Notice }
  | { kind: "field"; field: KeyField; problem: Problem }
  | { kind: "wait" }
  | { kind: "top"; problem: Problem | null; phrase: Phrase | null; retry: boolean }
  | { kind: "runs" }
  | { kind: "lost" }
) & { reads: boolean }

export type AddContext = {
  // An earlier send of this name from this drawer has no sure answer, so it can be in place.
  earlier: boolean
  // The sends of this click that got a 429 busy before.
  tries: number
  // The send is "Try again" of the view of a lost answer.
  lost: boolean
}

export function addStep(result: Result<AddedTsigKey>, context: AddContext): AddStep {
  if (result.ok) {
    const added = result.data
    if (added.secret_base64 !== undefined) return { kind: "secret", added, reads: true }
    const name = { name: added.name }
    const notice: Notice = added.durable
      ? { kind: "done", phrase: phrase("sharedKeys.addedToast", name) }
      : {
          kind: "warning",
          phrase: phrase("sharedKeys.addedNotDurable", name),
          description: phrase("sharedKeys.notDurable"),
        }
    return { kind: "close", notice, reads: true }
  }
  const { problem } = result
  if (!ofServer(problem)) return { kind: "lost", reads: true }
  // An earlier send can have made the key, and the server answers its retry with this 409.
  if (problem.type === KEY_EXISTS) {
    if (context.earlier || context.lost) return { kind: "lost", reads: true }
    return { kind: "field", field: "name", problem, reads: false }
  }
  if (isBusy(problem)) {
    if (context.tries === 0) return { kind: "wait", reads: false }
    if (context.lost) return { kind: "runs", reads: false }
    return top(problem, null, false, false)
  }
  if (problem.type === KEYS_UNWRITTEN) return top(null, phrase("sharedKeys.unwritten"), true, false)
  if (problem.type === KEYS_UNREADABLE) return top(problem, null, false, true)
  if (problem.status === 503 && (problem.type === UNAVAILABLE || problem.type === BUSY)) {
    return top(problem, null, true, false)
  }
  const field = problem.setting === undefined ? undefined : FIELDS[problem.setting]
  if (problem.status === 422 && field !== undefined) return { kind: "field", field, problem, reads: false }
  if (problem.status >= 400 && problem.status < 500) return top(problem, null, false, false)
  return { kind: "lost", reads: true }
}

function top(problem: Problem | null, words: Phrase | null, retry: boolean, reads: boolean): AddStep {
  return { kind: "top", problem, phrase: words, retry, reads }
}

// Two names of a key are the same in lower case, with one last dot dropped. A typed name with a
// backslash holds an escape, which this rule cannot read, so it matches no name.
export function sameKeyName(typed: string, listed: string): boolean {
  if (typed.includes("\\")) return false
  const plain = (name: string) => (name.endsWith(".") ? name.slice(0, -1) : name).toLowerCase()
  return plain(typed) === plain(listed)
}

// The line of the view of a lost answer, from the read of the list after it.
// "unknown", "unsettled", "not": an ochre line, with "Try again" ("Read again" too, except for
// "unsettled"). "before", "unsure", "other": the facts of the entry, with "Back to the form".
// "made": the crimson line with the facts and "Remove key". "given": the drawer closes with the
// toast.
export type LostStep =
  | { kind: "unknown" | "unsettled" | "not" }
  | { kind: "before" | "unsure" | "other" | "made"; key: TsigKey }
  | { kind: "given"; key: TsigKey; notice: Notice }

export function lostStep(sent: SentKey, before: Before, read: Result<TsigKeys>): LostStep {
  if (!read.ok) return { kind: "unknown" }
  const { fault, keys } = read.data
  if (fault === "unsettled") return { kind: "unsettled" }
  if (fault !== null || sent.name.includes("\\")) return { kind: "unknown" }
  const key = keys.find((entry) => sameKeyName(sent.name, entry.name))
  if (key === undefined) return { kind: "not" }
  // A name on the server does not prove that this drawer made the key.
  if (before === null) return { kind: "unsure", key }
  if (before.some((name) => sameKeyName(sent.name, name))) return { kind: "before", key }
  if (!matches(key, sent)) return { kind: "other", key }
  if (sent.secret === "made") return { kind: "made", key }
  return { kind: "given", key, notice: { kind: "done", phrase: phrase("sharedKeys.lostGiven", { name: key.name }) } }
}

// The entry is the key that the form sent: the same algorithm, made where the server made the
// secret, and the length of a given secret where the console counted it.
function matches(key: TsigKey, sent: SentKey): boolean {
  if (key.algorithm !== sent.algorithm) return false
  if (key.made !== (sent.secret === "made")) return false
  return sent.octets === null || sent.secret === "made" || key.secret_octets === sent.octets
}

// What a remove does with an answer, and whether the list and the health read again: after every
// answer but a 400 and a 403, because the DELETE can have changed the file or cleared `unsettled`.
// "removed", "gone": a toast. "inUse": the box "Not removed" with the settings. "wait": one second,
// then the same DELETE once more. "busy": a second 429. "unwritten": the words of the console.
// "refused": the words of the server. "uncertain": the outcome is not known, with "Remove again".
export type RemoveStep = (
  | { kind: "removed" | "gone" | "wait" | "unwritten" | "uncertain" }
  | { kind: "inUse"; uses: readonly KeyUse[] }
  | { kind: "busy" | "refused"; problem: Problem }
) & { reads: boolean }

export function removeStep(result: Result<unknown>, tries: number): RemoveStep {
  if (result.ok) return { kind: "removed", reads: true }
  const { problem } = result
  const reads = problem.status !== 400 && problem.status !== 403
  if (!ofServer(problem)) return { kind: "uncertain", reads }
  if (problem.type === KEY_UNKNOWN) return { kind: "gone", reads }
  if (problem.type === KEY_IN_USE) return { kind: "inUse", uses: problem.used_by ?? [], reads }
  if (isBusy(problem)) return tries === 0 ? { kind: "wait", reads: false } : { kind: "busy", problem, reads }
  if (problem.type === KEYS_UNWRITTEN) return { kind: "unwritten", reads }
  if (problem.status === 503 && [UNAVAILABLE, BUSY, KEYS_UNREADABLE].includes(problem.type)) {
    return { kind: "refused", problem, reads }
  }
  if (problem.status >= 400 && problem.status < 500) return { kind: "refused", problem, reads }
  return { kind: "uncertain", reads }
}

// The toast of a remove from the menu of a row. "inUse" shows a box, and "wait" sends again, so
// neither has one. "uncertain" gets the action "Remove again" from the page.
export function removeNotice(step: RemoveStep, name: string): Notice | null {
  switch (step.kind) {
    case "removed":
      return { kind: "done", phrase: phrase("sharedKeys.removed", { name }) }
    case "gone":
      return { kind: "info", phrase: phrase("sharedKeys.gone", { name }) }
    case "unwritten":
      return { kind: "failedPhrase", phrase: phrase("sharedKeys.removeUnwritten", { name }) }
    case "uncertain":
      return { kind: "warning", phrase: phrase("sharedKeys.removeUncertain", { name }) }
    case "busy":
    case "refused":
      return { kind: "failed", problem: step.problem }
    case "inUse":
    case "wait":
      return null
  }
}

// The `key` clause of a made secret, which many servers read, or null where the name holds a quote
// or a backslash: the peer can read an escape in the clause in another way.
export function keyClause(added: Pick<AddedTsigKey, "name" | "algorithm" | "secret_base64">): string | null {
  const { name, algorithm, secret_base64: secret } = added
  if (secret === undefined || /["\\]/.test(name)) return null
  return `key "${name}" {\n    algorithm ${algorithm};\n    secret "${secret}";\n};`
}

// "Added", in the zone of the browser. The server gives Unix seconds.
export function addedAt(key: Pick<TsigKey, "created_at">): string {
  return formatDateTime(key.created_at * 1000)
}

// The words of the column "Secret": its length, and who made it. Never the secret.
export function secretLine(key: Pick<TsigKey, "made" | "secret_octets">): Phrase {
  return phrase(key.made ? "sharedKeys.made" : "sharedKeys.given", { count: key.secret_octets })
}

// One line for each setting that names the key: "Zone <id>: <setting>", or "DNS settings:
// <setting>" for server.toml. The component draws the id and the setting in the mono face.
export function useLines(uses: readonly KeyUse[]): Phrase[] {
  return uses.map((use) =>
    use.zone === undefined
      ? phrase("sharedKeys.useServer", { setting: use.setting })
      : phrase("sharedKeys.useZone", { id: use.zone, setting: use.setting }),
  )
}

// The rules of transfers of a zone.toml, the one setting of a zone that the panel "Transfers and
// NOTIFY" of its page shows.
const ZONE_RULES = "transfer.allow["

// The address that a line of a use opens. A rule of a zone opens the page of the zone at its panel
// "Transfers and NOTIFY", and another setting of a zone opens the page alone. A setting of
// server.toml opens its field on the DNS page: the setting up to its first "[", such as
// zones.transfer.allow for zones.transfer.allow[0].key. null where no field has that key, so the
// line is no link.
export function lineHref(use: KeyUse): string | null {
  if (use.zone !== undefined) {
    return use.setting.startsWith(ZONE_RULES) ? zoneAddress(use.zone, "transfers") : zoneAddress(use.zone)
  }
  const at = use.setting.indexOf("[")
  return settingAddress("server", at === -1 ? use.setting : use.setting.slice(0, at))
}

// The group of a word of a key file that does not read, which gives the fix.
export type FaultGroup = "owner" | "kind" | "damaged" | "unread" | "unsettled" | "other"

const GROUPS: Readonly<Record<TsigFault, FaultGroup>> = {
  wrong_owner: "owner",
  wrong_mode: "owner",
  directory_wrong_owner: "owner",
  directory_wrong_mode: "owner",
  link: "kind",
  not_a_file: "kind",
  directory_link: "kind",
  directory_not_a_directory: "kind",
  too_large: "damaged",
  not_toml: "damaged",
  version: "damaged",
  bad_entry: "damaged",
  duplicate: "damaged",
  too_many: "damaged",
  unread: "unread",
  directory_unread: "unread",
  unsettled: "unsettled",
}

// A newer server can send a word that this console does not know: its group is "other".
export function faultGroup(word: string): FaultGroup {
  return Object.hasOwn(GROUPS, word) ? GROUPS[word as TsigFault] : "other"
}

// The three lines of the box of a fault: what does not read, how to fix it, and what that means.
export function faultLines(word: string): { what: Phrase; fix: Phrase; noKey: Phrase } {
  const group = faultGroup(word)
  return {
    what: group === "other" ? phrase("sharedKeys.fault.other", { reason: word }) : phrase(`sharedKeys.fault.${word}`),
    fix: phrase(`sharedKeys.faultFix.${group}`),
    noKey: phrase("sharedKeys.faultNoKey"),
  }
}

// The length of a given secret in octets, where the console can count it: the UTF-8 of a text, and
// the base64 of RFC 4648 with its padding. Any other base64 gives null, and the server judges it.
export function secretOctets(kind: SecretKind, value: string): number | null {
  if (kind === "made") return null
  if (kind === "text") return new TextEncoder().encode(value).length
  if (value.length === 0 || value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) return null
  const padding = value.endsWith("==") ? 2 : value.endsWith("=") ? 1 : 0
  return (value.length / 4) * 3 - padding
}

// The values of the form: the name as typed, the algorithm, the choice of the secret, and the text
// of each choice of a given secret.
export type KeyForm = { name: string; algorithm: TsigAlgorithm; secret: SecretKind; base64: string; text: string }

// The body of the POST. The value of a choice that is not picked does not go in it.
export function keyBody(form: KeyForm): NewTsigKey {
  const body: NewTsigKey = { name: form.name, algorithm: form.algorithm }
  if (form.secret === "base64") body.secret_base64 = form.base64
  if (form.secret === "text") body.secret_text = form.text
  return body
}

// What the form keeps of a send for the view of a lost answer. It never holds the secret.
export function sentOf(form: KeyForm): SentKey {
  const value = form.secret === "base64" ? form.base64 : form.text
  return { name: form.name, algorithm: form.algorithm, secret: form.secret, octets: secretOctets(form.secret, value) }
}

// The names of the list that the page holds at a send, or null where the page has no read, the
// last read failed, or the key file does not read.
export function beforeOf(status: string | undefined, list: TsigKeys | undefined): Before {
  if (status !== "success" || list === undefined || list.fault !== null) return null
  return list.keys.map((key) => key.name)
}

// The check of the console before a send: a name, and the text of a given secret. The server
// checks the rest.
export function missingOf(form: KeyForm): { name: boolean; secret: boolean } {
  const value = form.secret === "base64" ? form.base64 : form.text
  return { name: form.name === "", secret: form.secret !== "made" && value === "" }
}
