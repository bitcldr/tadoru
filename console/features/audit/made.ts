// What one revision changed, with the values, for the panel of a revision. The server gives the value
// before and the value after of each setting. A list, such as the blocked names, shows the entries that
// came, went and changed, because two long lists side by side hide the one line that differs. The
// component calls `t`, so this file gives keys of common.json and no English. A name and a value are data.
import type { ChangedFile, MadeChange } from "../../lib/api/revisions.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { FileLine } from "./changes.ts"
import { fileLineOf, jsonText, type ValueText, valueText } from "./preview.ts"

// One entry of a list: what names it, and the rest of its values, or null where it has none.
export type Entry = { name: string; rest: string | null }

export type ValueChange =
  | { kind: "values"; before: ValueText; after: ValueText }
  | {
      kind: "entries"
      added: Entry[]
      removed: Entry[]
      changed: { name: string; before: string | null; after: string | null }[]
      // How many entries are the same on both sides.
      same: number
    }
  // The audit says that the setting changed, and keeps no value of it.
  | { kind: "note"; note: Phrase }

export type MadeSetting = { setting: string; change: ValueChange }

// A file that the revision changed. `settings` is null for a file with no settings, such as the records
// of a zone or a blocklist. `note` says what the audit kept in place of values.
export type MadeFile = { file: string; line: FileLine; settings: MadeSetting[] | null; note?: Phrase | null }

export function madeFiles(pages: readonly MadeChange[]): MadeFile[] {
  return pages.flatMap((page) => page.files.map(madeFile))
}

function madeFile(changed: ChangedFile): MadeFile {
  return {
    file: changed.file,
    line: fileLineOf(changed),
    settings:
      changed.settings?.map(({ setting, before, after }) => ({ setting, change: valueChange(before, after) })) ?? null,
  }
}

// The keys that name an entry of a list of tables, in the order of preference.
const NAMES = ["id", "name", "pattern"] as const

export function valueChange(before: unknown, after: unknown): ValueChange {
  const old = listOf(before, after)
  const next = listOf(after, before)
  if (old === null || next === null) return { kind: "values", before: valueText(before), after: valueText(after) }
  const oldTexts = new Set(old.map(jsonText))
  const nextTexts = new Set(next.map(jsonText))
  const gone = old.filter((item) => !nextTexts.has(jsonText(item))).map(entryOf)
  const came = next.filter((item) => !oldTexts.has(jsonText(item))).map(entryOf)
  // Only the order differs, or an entry that the list holds twice, so the two lists say more.
  if (gone.length === 0 && came.length === 0) {
    return { kind: "values", before: valueText(before), after: valueText(after) }
  }
  const names = new Map(gone.map((entry) => [entry.name, entry]))
  const both = new Set(came.map(({ name }) => name).filter((name) => names.has(name)))
  return {
    kind: "entries",
    added: came.filter(({ name }) => !both.has(name)),
    removed: gone.filter(({ name }) => !both.has(name)),
    changed: came
      .filter(({ name }) => both.has(name))
      .map(({ name, rest }) => ({ name, before: names.get(name)?.rest ?? null, after: rest })),
    same: next.length - came.length,
  }
}

// The value as a list, or null for another value. A list of tables that a file does not hold is empty. An
// absent list of plain values can have a default with entries, so it is no list here.
function listOf(value: unknown, other: unknown): unknown[] | null {
  if (Array.isArray(value)) return value
  const tables = Array.isArray(other) && other.length > 0 && other.every(isTable)
  return value === undefined && tables ? [] : null
}

function isTable(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

export function entryOf(item: unknown): Entry {
  if (!isTable(item)) return { name: typeof item === "string" ? item : jsonText(item), rest: null }
  const key = NAMES.find((name) => typeof item[name] === "string")
  if (key === undefined) return { name: jsonText(item), rest: null }
  const rest = Object.entries(item).filter(([name]) => name !== key)
  return {
    name: String(item[key]),
    rest: rest.length === 0 ? null : rest.map(([name, value]) => `${name}: ${jsonText(value)}`).join(", "),
  }
}
