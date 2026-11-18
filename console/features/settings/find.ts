// The ids of a setting on the page, and what the form does with ?setting= in
// the address, which the search box of the shell writes. The design is in
// docs/01-foundation/09-search.md, under "The move to a place" (ADR-064).

import type { Field, SettingsFile } from "../../lib/drafts/fields.ts"
import { fieldsOf, SECRETS, TABS } from "../../lib/drafts/fields.ts"

// The id of the input of a setting, also for the scroll to a refused field.
export function settingId(field: Pick<Field, "file" | "key">): string {
  return `setting-${field.file}-${field.key.replace(".", "-")}`
}

// The id of the row of a setting: its label, its input, its short text and
// its limits.
export function settingRowId(field: Pick<Field, "file" | "key">): string {
  return `${settingId(field)}-row`
}

// The id of a section of a settings page.
export function sectionId(section: string): string {
  return `section-${section}`
}

// The step for the setting of ?setting=. "open": the setting is on another
// tab, which opens first. "show": the tab of the setting shows. The form
// gives the focus to the first id of `focus` that takes it: the input, the
// row of a setting with no input, or the section of a setting that the draft
// hides. It marks the first id of `mark` that the page holds: the row, or
// the section. A secret goes the same way: its first button, its row, its
// section. "drop": no field and no secret of the file has the key.
export type SettingStep =
  { kind: "open"; tab: string } | { kind: "show"; focus: readonly string[]; mark: readonly string[] } | { kind: "drop" }

export function settingStep(file: SettingsFile, key: string, active: string): SettingStep {
  const secret = SECRETS.find((entry) => entry.file === file && entry.name === key)
  const field = secret ? { file, key, section: secret.section } : fieldsOf(file).find((entry) => entry.key === key)
  const tab = field === undefined ? undefined : TABS[file].find((each) => each.sections.includes(field.section))
  if (field === undefined || tab === undefined) return { kind: "drop" }
  if (tab.id !== active) return { kind: "open", tab: tab.id }
  const row = settingRowId(field)
  const section = sectionId(field.section)
  return { kind: "show", focus: [settingId(field), row, section], mark: [row, section] }
}

// How long the row of a setting keeps its mark, in milliseconds. The fade of
// app/globals.css takes the same time.
export const MARK_MILLISECONDS = 1600
