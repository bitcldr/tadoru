// The members of one [[source]] of blocking.toml, the inputs of its dialog,
// and the entry that the dialog gives back. A test holds the members to the
// schema BlockingSource of tests/fixtures/openapi.json.

import type { DevicePolicy } from "../../lib/api/devices.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { Entry } from "../../lib/drafts/list-changes.ts"
import type { Role } from "../../lib/session/store.ts"

// `whole` is a whole number, such as a gate or refresh_hours.
export type SourceKind = "text" | "choice" | "switch" | "whole"

export type SourceMember = {
  key: string
  kind: SourceKind
  required?: true
  choices?: readonly string[]
  // The default of the schema, where the source leaves the member out.
  fallback?: string | boolean
}

// The six gates of a source. An empty gate takes the gate of the file.
export const GATES = [
  "max_source_bytes",
  "max_invalid_percent",
  "min_rules",
  "min_share_percent",
  "max_compiled_bytes",
  "max_count_drift_percent",
] as const

export const SOURCE_MEMBERS: readonly SourceMember[] = [
  { key: "id", kind: "text", required: true },
  { key: "url", kind: "text" },
  { key: "path", kind: "text" },
  { key: "private", kind: "switch", fallback: false },
  { key: "action", kind: "choice", choices: ["block", "allow"], fallback: "block" },
  { key: "subtree", kind: "switch", fallback: true },
  { key: "exceptions", kind: "choice", choices: ["source", "global"], fallback: "source" },
  { key: "format", kind: "choice", choices: ["auto", "abp"], fallback: "auto" },
  { key: "refresh_hours", kind: "whole" },
  ...GATES.map((key): SourceMember => ({ key, kind: "whole" })),
]

// Where the list is: a web address or a file in the configuration folder.
export type Where = "url" | "path"

// A place of "Where the list is": a place of a source, or "A file from this
// computer", which uploads the file (features/blocklists/upload-form.tsx).
export type Place = Where | "upload"

// The places that "Where the list is" offers. The form of a known list
// offers only a web address, so "Done" is its one write. `upload` says
// that the form of a new list offers "A file from this computer": the user
// can write.
export function placesOf(fromCatalog: boolean, upload = false): readonly Place[] {
  if (fromCatalog) return ["url"]
  return upload ? ["url", "path", "upload"] : ["url", "path"]
}

// "Reach an address inside your network" (`private`): a switch for an admin,
// and its value as text for every other role, because only an admin may set
// it. A path takes no private, so for a file in the config root the switch
// of an admin is disabled in place (`disabled`), and the text of another role
// says off: the choice of the place rules it out, and no field moves. A file
// from this computer opens another form, which has no such field.
export function privateField(role: Role, place: Place): "switch" | "disabled" | "text" | null {
  if (place === "upload") return null
  if (role !== "admin") return "text"
  return place === "url" ? "switch" : "disabled"
}

// What the list does: it blocks its names, or it allows them.
export type Action = "block" | "allow"

// The action of an entry, or of the inputs of the form. A source with no
// action, or with a word that the console does not know, blocks.
export function actionOf(value: unknown): Action {
  return value === "allow" ? "allow" : "block"
}

// The keys of the words of the form, of the question of "Remove" and of the
// review of "Delete" that follow the action, because an allow list blocks
// nothing.
export type ActionWords = {
  about: string
  subtree: string
  subtreeHelp: string
  askRemoveDetail: string
  askDeleteDetail: string
}

export function actionWords(action: Action): ActionWords {
  if (action === "allow") {
    return {
      about: "blocklists.dialog.aboutAllow",
      subtree: "blocklists.dialog.subtreeAllow",
      subtreeHelp: "blocklists.dialog.help.subtreeAllow",
      askRemoveDetail: "blocklists.askRemoveDetailAllow",
      askDeleteDetail: "blocklists.askDeleteDetailAllow",
    }
  }
  return {
    about: "blocklists.dialog.about",
    subtree: "blocklists.dialog.subtree",
    subtreeHelp: "blocklists.dialog.help.subtree",
    askRemoveDetail: "blocklists.askRemoveDetail",
    askDeleteDetail: "blocklists.askDeleteDetail",
  }
}

// The file that an upload of the list `id` writes, in the configuration
// folder of the server.
export function uploadPlace(id: string): string {
  return `blocklists/${id}.txt`
}

// True where the entry reads the file that an upload of its id writes, so it
// is an uploaded list. That is also true for a source that a person wrote by
// hand at that place. The path compares as list_path() of the server reads
// it: after a trim, with each empty step and each "." step taken out, as the
// steps of a path of Rust are. A path that starts with "/" is no path that
// the server takes. The rule needs no report of the source.
export function isUploaded(entry: Entry): boolean {
  const { id, path } = entry
  if (typeof id !== "string" || typeof path !== "string") return false
  const trimmed = path.trim()
  if (trimmed.startsWith("/")) return false
  const steps = trimmed.split("/").filter((step) => step !== "" && step !== ".")
  return steps.join("/") === uploadPlace(id)
}

// The inputs of the dialog: `where` and `origin` for the url or the path,
// a boolean for a switch, and text for every other member. `fixedOrigin` is
// true for an uploaded list of the read, whose form keeps "Where the list
// is" and the path read-only.
export type SourceInputs = Record<string, string | boolean>

export type Built = { ok: true; entry: Entry } | { ok: false; errors: Record<string, Phrase> }

const SETTABLE = SOURCE_MEMBERS.filter((member) => member.key !== "id" && member.key !== "url" && member.key !== "path")

// The members that take back the value of the read where the inputs equal
// it, so a list turned to allow and back to block equals the read.
const RESTORED = new Set(["action", "exceptions"])

// The inputs of a source, or of a new one with no entry. `base` is the entry
// of the read for the same source, or none for a source that the draft
// added. An allow entry holds no `exceptions`, so its inputs take the pick of
// the read, and a switch back to block shows it. An uploaded list of the read
// gets `fixedOrigin`, so an edit cannot move it to a web address or to
// another file and leave its file behind. A list that the draft added has no
// file on the server yet, so its path stays free.
export function sourceInputs(entry: Entry = {}, base?: Entry): SourceInputs {
  const path = typeof entry.path === "string" ? entry.path : null
  const url = typeof entry.url === "string" ? entry.url : ""
  const inputs: SourceInputs = {
    id: typeof entry.id === "string" ? entry.id : "",
    where: path === null ? "url" : "path",
    origin: path ?? url,
  }
  if (base !== undefined && isUploaded(base)) inputs.fixedOrigin = true
  for (const member of SETTABLE) {
    const value = entry[member.key]
    if (member.kind === "switch") inputs[member.key] = typeof value === "boolean" ? value : member.fallback === true
    else if (member.kind === "choice") inputs[member.key] = typeof value === "string" ? value : String(member.fallback)
    else inputs[member.key] = typeof value === "number" ? String(value) : ""
  }
  const kept = base?.exceptions
  if (actionOf(entry.action) === "allow" && (entry.exceptions ?? null) === null && typeof kept === "string") {
    inputs.exceptions = kept
  }
  return inputs
}

// The entry of the inputs. It starts from the entry that the dialog opened,
// so a member that the console does not know stays. A source of the read
// keeps its id. A new source needs an id that no other source of the draft
// has (`taken`). The origin that the user did not pick goes: to null where
// the entry held the key, so an entry that the user did not change equals
// the read. An empty number goes out, or stays null where the read gave
// null. A switch or a choice keeps the value of the entry where the user did
// not change it, and a new entry leaves it out at the default of the schema.
// A source that the draft added (`added`) has no read to equal: on each edit
// it leaves out a switch or a choice at its default, and the origin that the
// user did not pick. An allow source takes no `exceptions`, and a source
// with a path takes no `private`: null where the entry held the key, and no
// key for a new entry. The inputs keep the pick, so a switch back to block
// or to a web address loses nothing. `base` is the entry of the read,
// as for sourceInputs: where the inputs of `action` or `exceptions` equal
// the read, the entry takes the value of the read back, also null or no
// key. So an edit in a second open that goes back to the read equals the
// read. With `fixedOrigin`, the entry keeps its path and its url whatever the
// inputs hold. The server checks the rest.
export function sourceOf(
  inputs: SourceInputs,
  taken: readonly string[],
  before?: Entry,
  added = false,
  base?: Entry,
): Built {
  const entry: Record<string, unknown> = { ...before }
  const errors: Record<string, Phrase> = {}
  if (before === undefined) {
    const id = text(inputs.id)
    if (id === "") errors.id = phrase("settings.table.required")
    else if (taken.includes(id)) errors.id = phrase("blocklists.dialog.idTaken")
    else entry.id = id
  }
  if (inputs.fixedOrigin !== true) {
    const where: Where = inputs.where === "path" ? "path" : "url"
    const other: Where = where === "url" ? "path" : "url"
    const origin = text(inputs.origin)
    if (origin === "") errors.origin = phrase("settings.table.required")
    else entry[where] = origin
    if (added) delete entry[other]
    else if (Object.hasOwn(entry, other)) entry[other] = null
  }
  const allow = actionOf(inputs.action) === "allow"
  const onPath = inputs.where === "path"
  for (const member of SETTABLE) {
    const old = before?.[member.key]
    if ((member.key === "exceptions" && allow) || (member.key === "private" && onPath)) {
      if (!added && Object.hasOwn(entry, member.key)) entry[member.key] = null
      else delete entry[member.key]
      continue
    }
    if (member.kind === "whole") {
      const raw = text(inputs[member.key])
      if (raw === "") {
        if (old === null) entry[member.key] = null
        else delete entry[member.key]
      } else if (/^\d+$/.test(raw)) {
        entry[member.key] = Number(raw)
      } else {
        errors[member.key] = phrase("settings.wholeNumber")
      }
      continue
    }
    const value = member.kind === "switch" ? inputs[member.key] === true : text(inputs[member.key])
    if (added && value === member.fallback) {
      delete entry[member.key]
      continue
    }
    if (base !== undefined && RESTORED.has(member.key) && value === shownValue(member, base[member.key])) {
      if (Object.hasOwn(base, member.key)) entry[member.key] = base[member.key]
      else delete entry[member.key]
      continue
    }
    if (value === old) continue
    if (value === member.fallback && (old === undefined || old === null)) {
      if (old === undefined) delete entry[member.key]
    } else {
      entry[member.key] = value
    }
  }
  return Object.keys(errors).length > 0 ? { ok: false, errors } : { ok: true, entry }
}

// The number that an empty gate takes, for each kind of source, and where it
// comes from: a setting of blocking.toml (`file`), or the server.
export type GateDefault = { value: number; from: "file" | "server" }
export type GateDefaults = Record<Where, Partial<Record<string, GateDefault>>>

// The defaults of the gates in a read of blocking.toml, by the order of the
// server: the number of the file, for both kinds of source, then the number of
// gate_defaults for the kind. An older server sends no gate_defaults, so a gate
// that its file does not name has no default here.
export function gateDefaults(read: Readonly<Record<string, unknown>>): GateDefaults {
  const reported = member(read, "gate_defaults")
  const of = (where: Where) => {
    const found: Partial<Record<string, GateDefault>> = {}
    for (const gate of GATES) {
      const file = read[gate]
      const server = member(reported, where)[gate]
      if (typeof file === "number") found[gate] = { value: file, from: "file" }
      else if (typeof server === "number") found[gate] = { value: server, from: "server" }
    }
    return found
  }
  return { url: of("url"), path: of("path") }
}

function member(value: Readonly<Record<string, unknown>>, key: string): Readonly<Record<string, unknown>> {
  const inner = value[key]
  return typeof inner === "object" && inner !== null ? (inner as Record<string, unknown>) : {}
}

// The line of the default under the help of a gate, "Default: 100.".
export function gateNote(found: GateDefault | undefined): Phrase | undefined {
  if (found === undefined) return undefined
  const key = found.from === "file" ? "blocklists.dialog.gateFromFile" : "settings.limits.fallback"
  return { key, values: { value: found.value } }
}

// The help of a gate. For a source with a path, the server needs 1 rule where
// neither the source nor blocking.toml names a number, so "Fewest rules" has a
// help of its own there.
export function gateHelp(gate: string, where: Where): Phrase {
  if (gate === "min_rules" && where === "path") return phrase("blocklists.dialog.help.min_rules_path")
  return phrase(`blocklists.dialog.help.${gate}`)
}

// The groups that name the source in their list of sources. A group of every
// source (`sources = "all"`) does not count: the server refuses the removal
// only where a group names the id. No answer gives no group.
export function groupsNaming(policy: DevicePolicy | null, id: string): string[] {
  if (policy === null) return []
  return policy.groups
    .filter((group) => group.sources === "named" && group.resolved_sources.includes(id))
    .map((group) => group.name)
}

// The state of the read of the devices that the question before a removal watches.
export type DevicesRead = { data: DevicePolicy | undefined; isSuccess: boolean; isFetching: boolean }

// The groups that the question before the removal of source `id` names. A closed question (`id`
// null), a read that runs, and a failed read name no group, so the question never names the
// groups of an earlier open.
export function shownGroups(id: string | null, read: DevicesRead): string[] {
  if (id === null || !read.isSuccess || read.isFetching || read.data === undefined) return []
  return groupsNaming(read.data, id)
}

// The value of a choice as the form shows it: the word of the entry, or the
// default where the entry has none.
function shownValue(member: SourceMember, value: unknown): string | boolean | undefined {
  return typeof value === "string" ? value : member.fallback
}

function text(value: string | boolean | undefined): string {
  return typeof value === "string" ? value.trim() : ""
}

function phrase(key: string): Phrase {
  return { key, values: {} }
}
