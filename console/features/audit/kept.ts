// The values that the audit kept of one change, for the panel of a row and of a revision. The server
// keeps a value only where that is safe, so each setting and each file can say in place of its values why
// there are none. The component calls `t`, so this file gives keys of common.json and no English.
import type { KeptChanges, KeptPath, KeptSetting } from "../../lib/api/audit.ts"
import type { Changes } from "../../lib/api/revisions.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { type What, whatOf } from "./changes.ts"
import { entryOf, type MadeFile, type MadeSetting, valueChange } from "./made.ts"
import { fileLineOf } from "./preview.ts"

const note = (key: string, values: Phrase["values"] = {}): Phrase => ({ key: `audit.kept.${key}`, values })

// The files with their settings. `changed` has the names, and says whether a file came, changed or went.
export function keptFiles(kept: KeptChanges, changed?: Changes): MadeFile[] {
  const words = new Map(changed?.files.map(({ file, change }) => [file, change]))
  return (kept.files ?? []).map((path) => {
    const line = fileLineOf({ file: path.file, change: words.get(path.file) ?? "replaced" })
    return { file: path.file, line, ...partOf(path) }
  })
}

function partOf(path: KeptPath): Pick<MadeFile, "settings" | "note"> {
  if ("values" in path) {
    const { settings, unknown = 0 } = path.values
    return {
      settings: settings.map((setting) => ({ setting: setting.setting, change: changeOf(setting) })),
      note: unknown > 0 ? note("unknown", { count: unknown }) : null,
    }
  }
  if ("lines" in path) {
    const { added, removed } = path.lines
    return { settings: null, note: note("lines", { added, removed }) }
  }
  return { settings: null, note: note("too_large" in path ? "tooLarge" : "unread") }
}

// The side of a value that is null had no value, so the default applied there.
function changeOf(setting: KeptSetting): MadeSetting["change"] {
  if ("value" in setting) return valueChange(setting.value.before ?? undefined, setting.value.after ?? undefined)
  if ("list" in setting) {
    const { added, removed } = setting.list
    if (added.length === 0 && removed.length === 0) return { kind: "note", note: note("order") }
    // The server compared the whole entries before it took a private part out of them. Two that look the same
    // here can still differ, so each one shows as the server gives it.
    return { kind: "entries", added: added.map(entryOf), removed: removed.map(entryOf), changed: [], same: 0 }
  }
  return { kind: "note", note: note("hidden") }
}

// What the audit cannot say of the whole change: a record that did not read, or files that did not fit.
export function keptNote({ unread = false, more = 0 }: KeptChanges): Phrase | null {
  if (unread) return note("unread")
  return more > 0 ? note("more", { count: more }) : null
}

// The names of the files that changed and have no values here, such as those that did not fit.
export function namesLeft(kept: KeptChanges, changed: Changes | null | undefined): What | null {
  if (changed == null) return null
  const told = new Set(kept.files?.map(({ file }) => file))
  return whatOf({ ...changed, files: changed.files.filter(({ file }) => !told.has(file)) })
}
