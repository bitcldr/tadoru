// The draft of the sources of blocking.toml on the Blocklists page. It is the
// draft of lists of lib/drafts/lists-draft.ts with one list, `source`: a
// list that the user reorders, whose entries keep their id (ADR-040.5,
// ADR-042). This file adds what is the sources' own: the state of each row
// and the ids that a dialog cannot take. The design is in
// docs/03-filter/02-blocklists.md, under "Change the sources".

import type { SourceReport } from "../../lib/api/blocklists.ts"
import type { Entry } from "../../lib/drafts/list-changes.ts"
import {
  draftOf,
  initialLists,
  type ListRefusal,
  type ListSpec,
  type ListsState,
  type Mark,
  type Row,
  rowsOf,
} from "../../lib/drafts/lists-draft.ts"
import { type Action, actionOf } from "./sources.ts"

export type { Mark }

export type SourceRefusal = ListRefusal

export type SourceRow = Row

export type JoinedRow = SourceRow & { origin: string; report: SourceReport | null }

export const SOURCE: ListSpec = { name: "source", nameOf: (entry) => String(entry.id ?? ""), moves: true, id: "id" }

export function initialSources(): ListsState {
  return initialLists([SOURCE], "blocking")
}

// Each row with the report of its id, or null where the server has none yet
// or the read of the state failed.
export function joinRows(rows: readonly SourceRow[], reports: readonly SourceReport[] | null): JoinedRow[] {
  const byId = new Map((reports ?? []).map((report) => [report.id, report]))
  return rows.map((row) => {
    const { url, path } = row.entry
    const origin = typeof path === "string" ? path : typeof url === "string" ? url : ""
    return { ...row, origin, report: byId.get(String(row.entry.id)) ?? null }
  })
}

// The ids that a new or edited source cannot take: each source of the draft
// and each removed source, apart from the one that the dialog edits.
export function takenIds(state: ListsState, key: string | null): string[] {
  return rowsOf(state, "source")
    .filter((row) => row.key !== key)
    .map((row) => String(row.entry.id ?? ""))
}

// True where the refusal is about clients.toml, such as a group that names a
// removed source. The page then links to the Devices page.
export function aboutDevices(refusal: SourceRefusal | null): boolean {
  return refusal?.problem.file?.split("/").pop() === "clients.toml"
}

// The entry of the read for the row `key`, or none for a source that the
// draft added. The form of a source uses it to give back the values of the
// read (sourceOf).
export function readEntry(state: ListsState, key: string): Entry | undefined {
  const draft = draftOf(state, SOURCE.name)
  if (draft.added.includes(key)) return undefined
  return draft.base.find((item) => item.key === key)?.entry
}

// What the list of the row `key` does now, for the words of "Remove". A
// source of the read takes the action of the read, else that of its report,
// because a change of the action in the draft does not serve before the
// save. A source that the draft added takes the action of the draft.
export function removalAction(state: ListsState, key: string, report: SourceReport | null): Action {
  const draft = draftOf(state, SOURCE.name)
  if (draft.added.includes(key)) return actionOf(draft.list.find((item) => item.key === key)?.entry.action)
  const read = readEntry(state, key)
  if (read !== undefined) return actionOf(read.action)
  return actionOf(report?.action)
}
