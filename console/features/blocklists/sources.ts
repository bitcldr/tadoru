// The members of one [[source]] of blocking.toml, the inputs of its dialog,
// and the entry that the dialog gives back. A test holds the members to the
// schema BlockingSource of tests/fixtures/openapi.json. The design is in
// docs/03-filter/02-blocklists.md, under "Change the sources" (ADR-040).

import type { DevicePolicy } from "../../lib/api/devices.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { Entry } from "../../lib/drafts/list-changes.ts"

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
  { key: "subtree", kind: "switch", fallback: true },
  { key: "exceptions", kind: "choice", choices: ["source", "global"], fallback: "source" },
  { key: "format", kind: "choice", choices: ["auto", "abp"], fallback: "auto" },
  { key: "refresh_hours", kind: "whole" },
  ...GATES.map((key): SourceMember => ({ key, kind: "whole" })),
]

// Where the list is: a web address or a file in the configuration folder.
export type Where = "url" | "path"

// The inputs of the dialog: `where` and `origin` for the url or the path,
// a boolean for a switch, and text for every other member.
export type SourceInputs = Record<string, string | boolean>

export type Built = { ok: true; entry: Entry } | { ok: false; errors: Record<string, Phrase> }

const SETTABLE = SOURCE_MEMBERS.filter((member) => member.key !== "id" && member.key !== "url" && member.key !== "path")

// The inputs of a source, or of a new one with no entry.
export function sourceInputs(entry: Entry = {}): SourceInputs {
  const path = typeof entry.path === "string" ? entry.path : null
  const url = typeof entry.url === "string" ? entry.url : ""
  const inputs: SourceInputs = {
    id: typeof entry.id === "string" ? entry.id : "",
    where: path === null ? "url" : "path",
    origin: path ?? url,
  }
  for (const member of SETTABLE) {
    const value = entry[member.key]
    if (member.kind === "switch") inputs[member.key] = typeof value === "boolean" ? value : member.fallback === true
    else if (member.kind === "choice") inputs[member.key] = typeof value === "string" ? value : String(member.fallback)
    else inputs[member.key] = typeof value === "number" ? String(value) : ""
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
// user did not pick. The server checks the rest.
export function sourceOf(inputs: SourceInputs, taken: readonly string[], before?: Entry, added = false): Built {
  const entry: Record<string, unknown> = { ...before }
  const errors: Record<string, Phrase> = {}
  if (before === undefined) {
    const id = text(inputs.id)
    if (id === "") errors.id = phrase("settings.table.required")
    else if (taken.includes(id)) errors.id = phrase("blocklists.dialog.idTaken")
    else entry.id = id
  }
  const where: Where = inputs.where === "path" ? "path" : "url"
  const other: Where = where === "url" ? "path" : "url"
  const origin = text(inputs.origin)
  if (origin === "") errors.origin = phrase("settings.table.required")
  else entry[where] = origin
  if (added) delete entry[other]
  else if (Object.hasOwn(entry, other)) entry[other] = null
  for (const member of SETTABLE) {
    const old = before?.[member.key]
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
    if (value === old) continue
    if (value === member.fallback && (old === undefined || old === null)) {
      if (old === undefined) delete entry[member.key]
    } else {
      entry[member.key] = value
    }
  }
  return Object.keys(errors).length > 0 ? { ok: false, errors } : { ok: true, entry }
}

// The help of a gate. For a source with a path, an empty "Fewest rules" is 1,
// whatever the file says, so its help says that.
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

function text(value: string | boolean | undefined): string {
  return typeof value === "string" ? value.trim() : ""
}

function phrase(key: string): Phrase {
  return { key, values: {} }
}
