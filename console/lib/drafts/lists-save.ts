// The save and the dry run of the lists of a file, blocking.toml or clients.toml, as mutations
// (07-server-state.md). The hook of the Blocklists, Rules and devices pages runs them. They follow
// the save of a settings form in features/settings/reads.ts: the resends of ADR-023, the session of
// the start, and the step of the page first. Tests give their own fetch as the last parameter.
import type { MutationFunctionContext, QueryFunctionContext, QueryKey } from "@tanstack/query-core"

import type { Result } from "../api/client.ts"
import { changeDevices, checkDevices, devicesQuery } from "../api/devices.ts"
import { startChange } from "../api/keys.ts"
import {
  type Applied,
  type CheckedChange,
  changeBlocking,
  checkBlocking,
  type Guard,
  type Settings,
  settingsQuery,
} from "../api/settings.ts"
import type { ListsBody, ListsFileName } from "./lists-draft.ts"
import { type SaveOutcome, sendGuarded } from "./save.ts"

// A file whose lists of tables a draft of lists edits (ADR-040, ADR-062): its name, the query of its
// read with the tag, the place of the lists in the settings of that read, and its change and its
// dry run.
export type ListsFile = {
  file: ListsFileName
  query: (send?: typeof fetch) => {
    queryKey: QueryKey
    queryFn: (context: QueryFunctionContext) => Promise<Settings<unknown>>
  }
  lists: (settings: unknown) => Readonly<Record<string, unknown>>
  change: (body: ListsBody, guard: Guard, send?: typeof fetch) => Promise<Result<Applied>>
  check: (body: ListsBody, guard: Guard, send?: typeof fetch) => Promise<Result<CheckedChange>>
}

// blocking.toml, for the Blocklists and Rules pages. Its lists are keys of the settings.
export const BLOCKING_LISTS: ListsFile = {
  file: "blocking",
  query: (send) => settingsQuery("blocking", send),
  lists: (settings) => settings as Readonly<Record<string, unknown>>,
  change: changeBlocking,
  check: checkBlocking,
}

// clients.toml, for the devices page. Its lists are in `file` of GET /api/clients, which a list that
// the file leaves out is absent from. The query is that of devicesQuery with no `select`, so its data
// keeps the tag.
export const CLIENTS_LISTS: ListsFile = {
  file: "clients",
  query: (send) => {
    const { queryKey, queryFn } = devicesQuery(send)
    return { queryKey, queryFn }
  },
  lists: (settings) => (settings as { file?: Readonly<Record<string, unknown>> }).file ?? {},
  change: changeDevices,
  check: checkDevices,
}

// One save of the lists: the body, the tag and the key of the draft, the signal of the page, which
// stops the resends when the page closes, and the step that puts the outcome into the draft. The
// step comes with the save, so the options of the mutation hold no state of the page.
export type ListsSaveRun = {
  body: ListsBody
  etag: string
  key: string
  signal?: AbortSignal
  settle: (outcome: SaveOutcome) => void
}

// The save never throws. Its `settle` puts the outcome into the draft first, so the read that a
// saved or a stale save starts lands on the draft of the save. Then a saved save runs the actions
// of the file: for blocking.toml, the file, the sources and the rest of ["blocking"], the health and
// the revisions, and for clients.toml, the file and the revisions. A save that met a newer revision
// marks the file stale, so the merge runs on the new read. A save that answers in a later session,
// or after the page closed, marks nothing.
export function listsSave({ file, change }: ListsFile, send?: typeof fetch) {
  return {
    mutationFn: ({ body, etag, key, signal }: ListsSaveRun) =>
      sendGuarded((guard) => change(body, guard, send), etag, key, { signal }),
    // The variables hold the step of the page and its signal, so the mutation goes from the cache
    // as soon as it ends, and keeps no page alive.
    gcTime: 0,
    onMutate: (_save: ListsSaveRun, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (outcome: SaveOutcome, { settle }: ListsSaveRun, apply: ReturnType<typeof startChange> | undefined) => {
      settle(outcome)
      if (!apply) return
      if (outcome.kind === "saved") void apply({ kind: "settings", file })
      if (outcome.kind === "conflict") void apply({ kind: "settings-conflict", file })
    },
  }
}

// One dry run: the body and the guard that the save would send.
export type ListsDryRun = { body: ListsBody; guard: Guard }

// The dry run of the review (ADR-036). It changes nothing, so it has no action.
export function listsCheck({ check }: ListsFile, send?: typeof fetch) {
  return { mutationFn: ({ body, guard }: ListsDryRun) => check(body, guard, send) }
}
