// The rules of the tabs of a settings page: the tabs of a file, the tab of a
// setting, the mark of each tab, and the tab of the ?tab= parameter. The
// groups are TABS in fields.ts (ADR-024). The design is in
// docs/04-server/01-forms.md, under "The tabs".

import type { Draft } from "./draft.ts"
import { changedKeys } from "./form.ts"
import { fieldsOf, type SettingsFile, TABS, type TabGroup } from "./fields.ts"

// The id of the last tab, "Other settings", for the settings of the answer
// that the table does not know.
export const OTHER_TAB = "other"

// The mark of a tab. An error is a field that does not parse or that the
// server refused. A conflict waits for a pick of the user. A change is an
// edit of the draft.
export type TabMark = "error" | "conflict" | "changed"

// The tabs of the file, in the order of the page. "Other settings" is the
// last tab, and only when the answer has a setting that the table does not
// know.
export function tabsOf(file: SettingsFile, other: boolean): TabGroup[] {
  const tabs = [...TABS[file]]
  if (other) tabs.push({ id: OTHER_TAB, label: "settings.otherSettings", sections: [] })
  return tabs
}

// The id of the tab that holds the setting, or null for a key that no field
// of the file holds.
export function tabOf(file: SettingsFile, key: string): string | null {
  const field = fieldsOf(file).find((entry) => entry.key === key)
  if (field === undefined) return null
  return TABS[file].find((tab) => tab.sections.includes(field.section))?.id ?? null
}

// The mark of each tab that holds an error, a conflict or a change. A tab
// with none is not in the result. One tab shows one mark: an error first,
// then a conflict, then a change. errors holds the keys of the fields that
// do not parse and the key that the server refused.
export function tabMarks(
  file: SettingsFile,
  draft: Draft,
  found: { errors: readonly string[]; conflicts: readonly string[] },
): Record<string, TabMark> {
  const marks: Record<string, TabMark> = {}
  const mark = (keys: readonly string[], kind: TabMark) => {
    for (const key of keys) {
      const id = tabOf(file, key)
      if (id !== null && marks[id] === undefined) marks[id] = kind
    }
  }
  mark(found.errors, "error")
  mark(found.conflicts, "conflict")
  mark(changedKeys(draft), "changed")
  return marks
}

// The tab of the ?tab= parameter. An id that no tab has, and no parameter,
// give the first tab. "other" is a tab only while that tab shows.
export function parseTab(file: SettingsFile, value: string | null, other: boolean): string {
  const tabs = tabsOf(file, other)
  const first = tabs[0]
  if (first === undefined) throw new Error(`the file ${file} has no tab`)
  return tabs.find((tab) => tab.id === value)?.id ?? first.id
}
