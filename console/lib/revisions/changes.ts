// The files and the settings that a revision changed, as the What column of
// the History page shows them under the summary of the server. The design
// is in docs/04-server/04-history.md. The server gives `changed` with at
// most 64 files and 32 settings of each, and counts the rest in `more` and
// `more_settings`. The short form shows fewer, and counts what it leaves out
// in the same "and N more". The component calls `t`, so this file gives keys
// of common.json and no English. A file name and a setting name are data.
import type { Changes } from "../api/revisions.ts"
import type { components } from "../api/schema.d.ts"
import type { Phrase } from "../phrase.ts"

type FileChange = components["schemas"]["FileChange"]

// The short form shows this many files, and this many settings of each.
export const SHOWN_FILES = 3
export const SHOWN_SETTINGS = 5

// One line of a file: "Changed server.toml: max_retries, failure_ttl", then
// "and 3 more" where settings are left out.
export type FileLine = { text: Phrase; more: Phrase | null }

// The lines of the files, then "and 2 more files" where files are left out.
export type ChangeLines = { lines: FileLine[]; more: Phrase | null }

// The What of a row with `changed`: the short form, and the full form where
// the short one leaves out a name that the server gave. Where the short form
// leaves out nothing, `all` is null, and the row offers no "Show all
// changes".
export type What = { short: ChangeLines; all: ChangeLines | null }

// The parts of a line of a file, so that the component can set a file name
// and setting names in the mono face. The component asks `t` for the text
// with MARKS in place of the names, then lineParts cuts the text at the
// marks. A name is never parsed as markup, so a name such as "<0>" shows as
// it is.
export const MARKS = { file: "\u0000file\u0000", settings: "\u0000settings\u0000" } as const

export type LinePart = { kind: "text" | "file" | "settings"; text: string }

export function lineParts(marked: string, values: Phrase["values"]): LinePart[] {
  return marked
    .split(/(\u0000file\u0000|\u0000settings\u0000)/)
    .filter((text) => text !== "")
    .map((text) => {
      if (text === MARKS.file) return { kind: "file", text: String(values.file ?? "") }
      if (text === MARKS.settings) return { kind: "settings", text: String(values.settings ?? "") }
      return { kind: "text", text }
    })
}

const VERBS = new Set(["added", "replaced", "removed"])

// A `changed` with no file and no count gives null, and the row shows the
// summary alone.
export function whatOf(changed: Changes): What | null {
  if (changed.files.length === 0 && (changed.more ?? 0) === 0) return null
  const short = changeLines(changed, SHOWN_FILES, SHOWN_SETTINGS)
  return { short, all: hidesNames(changed) ? changeLines(changed, Infinity, Infinity) : null }
}

// Whether the short form leaves out a file or a setting that the server
// named. A count of the server alone does not count, because the full form
// can only show the same count.
function hidesNames(changed: Changes): boolean {
  const files = changed.files
  return files.length > SHOWN_FILES || files.some((file) => (file.settings?.length ?? 0) > SHOWN_SETTINGS)
}

function changeLines(changed: Changes, shownFiles: number, shownSettings: number): ChangeLines {
  const shown = changed.files.slice(0, shownFiles)
  const left = changed.files.length - shown.length + (changed.more ?? 0)
  // With no file named, the count stands alone: "70 files changed".
  const key = shown.length === 0 ? "revisions.change.filesCount" : "revisions.change.moreFiles"
  return {
    lines: shown.map((file) => fileLine(file, shownSettings)),
    more: left > 0 ? { key, values: { count: left } } : null,
  }
}

// A change that a newer server adds shows as it comes, with the `other` key.
// An empty list of settings means that only comments or the layout changed.
// A list that the server could not fill, with only a count, says the count.
function fileLine(change: FileChange, shownSettings: number): FileLine {
  const { file } = change
  const verb = VERBS.has(change.change) ? change.change : "other"
  const values: Record<string, string> = verb === "other" ? { file, change: change.change } : { file }
  const names = change.settings ?? []
  const counted = change.more_settings ?? 0
  if (names.length === 0) {
    if (counted > 0) {
      return {
        text: { key: `revisions.change.${verb}`, values },
        more: { key: "revisions.change.settingsCount", values: { count: counted } },
      }
    }
    if (change.settings !== undefined && change.change === "replaced") {
      return { text: { key: "revisions.change.layout", values: { file } }, more: null }
    }
    return { text: { key: `revisions.change.${verb}`, values }, more: null }
  }
  const shown = names.slice(0, shownSettings)
  const left = names.length - shown.length + counted
  return {
    text: { key: `revisions.change.${verb}Settings`, values: { ...values, settings: shown.join(", ") } },
    more: left > 0 ? { key: "revisions.change.moreSettings", values: { count: left } } : null,
  }
}
