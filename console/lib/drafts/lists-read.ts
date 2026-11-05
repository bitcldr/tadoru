// The read of a file of lists under a draft of lists, on the query of the file (07-server-state.md).
// The hook of the Blocklists and Rules pages watches the query of blocking.toml, and the devices page
// that of clients.toml. The hook lands each new answer on the draft with withListsRead of
// lists-draft.ts.
import type { QueryClient } from "@tanstack/query-core"

import { keys } from "../api/keys.ts"
import type { Entry } from "./list-changes.ts"
import type { ListsFileName, ListSpec } from "./lists-draft.ts"

// The lists of the specs in the settings of a read. A list that the file does not hold is empty.
export function listsOfRead(
  specs: readonly ListSpec[],
  settings: Readonly<Record<string, unknown>>,
): Record<string, Entry[]> {
  return Object.fromEntries(specs.map((spec) => [spec.name, (settings[spec.name] ?? []) as Entry[]]))
}

// Where the hook stands toward the answers of the query. `landed` is the dataUpdatedAt of the last
// answer that landed on the draft, `droppedAt` the dataUpdatedAt of the key at the last save or pick,
// and `saving` is true while a save runs.
export type Landing = { landed: number; droppedAt: number; saving: boolean }

// What the hook reads of the result of the query.
export type ReadResult = { data: unknown; dataUpdatedAt: number; isFetchedAfterMount: boolean }

// Whether the answer of the query lands on the draft now:
// - only an answer that this page fetched. A page opened right after another page that watched the
//   key finds that answer in the cache, and it must not start a draft from an old base and tag;
// - each answer once;
// - no answer that was in the cache at a save or a pick, even one whose effect had not run yet;
// - no answer while a save runs. It lands after the outcome, on the state of the save.
export function landsRead({ landed, droppedAt, saving }: Landing, result: ReadResult): boolean {
  if (result.data === undefined || !result.isFetchedAfterMount || saving) return false
  return result.dataUpdatedAt !== landed && result.dataUpdatedAt > droppedAt
}

// A read that started before a save or a pick drops its answer, so an old read never swaps the tag
// and the base under a shown answer (ADR-036.9). The query stops the read in flight and keeps the
// data before it. The hook keeps the dataUpdatedAt that this gives as `droppedAt`, so an answer
// that the cache already held never lands either. A save that reads again starts a new read after
// this.
export function dropListsRead(client: QueryClient, file: ListsFileName): number {
  const key = keys.settings(file)
  void client.cancelQueries({ queryKey: key })
  return client.getQueryState(key)?.dataUpdatedAt ?? 0
}
