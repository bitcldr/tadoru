// The save and the dry run of the lists of blocking.toml, as mutations (07-server-state.md). The
// hook of the Blocklists and Rules pages runs them. They follow the save of a settings form in
// features/settings/reads.ts: the resends of ADR-023, the session of the start, and the step of the
// page first. Tests give their own fetch as the last parameter.
import type { MutationFunctionContext } from "@tanstack/query-core"

import { startChange } from "../api/keys.ts"
import { changeBlocking, checkBlocking, type Guard } from "../api/settings.ts"
import type { ListsBody } from "./lists-draft.ts"
import { type SaveOutcome, sendGuarded } from "./save.ts"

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
// of blocking.toml: the file, the sources and the rest of ["blocking"], the health and the
// revisions. A save that met a newer revision marks the file stale, so the merge runs on the new
// read. A save that answers in a later session, or after the page closed, marks nothing.
export function listsSave(send?: typeof fetch) {
  return {
    mutationFn: ({ body, etag, key, signal }: ListsSaveRun) =>
      sendGuarded((guard) => changeBlocking(body, guard, send), etag, key, { signal }),
    // The variables hold the step of the page and its signal, so the mutation goes from the cache
    // as soon as it ends, and keeps no page alive.
    gcTime: 0,
    onMutate: (_save: ListsSaveRun, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (outcome: SaveOutcome, { settle }: ListsSaveRun, apply: ReturnType<typeof startChange> | undefined) => {
      settle(outcome)
      if (!apply) return
      if (outcome.kind === "saved") void apply({ kind: "settings", file: "blocking" })
      if (outcome.kind === "conflict") void apply({ kind: "settings-conflict", file: "blocking" })
    },
  }
}

// One dry run: the body and the guard that the save would send.
export type ListsDryRun = { body: ListsBody; guard: Guard }

// The dry run of the review (ADR-036). It changes nothing, so it has no action.
export function listsCheck(send?: typeof fetch) {
  return { mutationFn: ({ body, guard }: ListsDryRun) => checkBlocking(body, guard, send) }
}
