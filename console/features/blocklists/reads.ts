// The changes of the blocklists page on the cache of queries (07-server-state.md, "What each rule
// of today becomes"): the pass of one source, "Refresh all", and the upload and the delete of a list file. The list of the sources is the
// query of sourcesQuery, which the overview reads too. The read of the known lists is here too.
// Tests give their own fetch as the last parameter.
import type { MutationFunctionContext, QueryClient, QueryFunctionContext } from "@tanstack/query-core"

import {
  acceptBlocklist,
  deleteList,
  type PassAnswer,
  readBlocklists,
  readCatalog,
  refreshAllBlocklists,
  refreshBlocklist,
  type ListUploaded,
  type SourceReport,
  uploadList,
} from "../../lib/api/blocklists.ts"
import { type Result, unwrap } from "../../lib/api/client.ts"
import type { Applied } from "../../lib/api/settings.ts"
import { keys, startChange } from "../../lib/api/keys.ts"
import { sendKeyed, type SentOutcome } from "../../lib/drafts/save.ts"
import * as session from "../../lib/session/store.ts"
import { refreshAll, type RefreshAllOptions, type RunOutcome } from "./refresh-run.ts"
import { type PendingSend, writeOutcome } from "../../lib/drafts/write.ts"
import type { PendingUpload } from "./upload.ts"
import { afterPass } from "./view.ts"

// The known lists of "Add a known list". The picker reads them only while it is open, and does
// not poll. A save of blocking.toml marks them stale (keys.blocking), so `source` of each row
// follows the running lists.
export function catalogQuery(send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.blockingCatalog,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readCatalog(signal, send)),
  }
}

// Puts the list that a change gives into the query of the sources. `next` gives null where the
// answer does not fit the list on the screen, and nothing changes then. With no list, such as
// before the first read, nothing changes either, and the read in flight goes on. Else a read in
// flight stops first, so its older answer cannot land over the list of the change.
async function putSources(client: QueryClient, next: (sources: SourceReport[]) => SourceReport[] | null) {
  const queryKey = keys.blockingSources
  const fits = (sources: SourceReport[] | undefined) => sources !== undefined && next(sources) !== null
  if (!fits(client.getQueryData<SourceReport[]>(queryKey))) return
  await client.cancelQueries({ queryKey, exact: true })
  client.setQueryData<SourceReport[]>(queryKey, (sources) =>
    sources === undefined ? undefined : (next(sources) ?? sources),
  )
}

// The pass of one source: a refresh, or an accept of the copy with this checksum.
export type Pass = { id: string; checksum?: string }

type Started = { apply: ReturnType<typeof startChange>; generation: number }

// The pass of one source. It keeps the session of its start, so an answer after a log out changes
// nothing (startChange). `answered` gets each answer, for its toast, also after the page closed. A
// done answer replaces its row at once (afterPass). Then the list is read again, because the
// state on the server can differ after any answer. `ended` runs when the pass settles, also where
// it failed, so the page clears its wait.
export function passChange(answered: (result: Result<PassAnswer>) => void, ended: () => void, send?: typeof fetch) {
  return {
    mutationFn: ({ id, checksum }: Pass) =>
      checksum === undefined ? refreshBlocklist(id, send) : acceptBlocklist(id, checksum, send),
    onMutate: (_pass: Pass, { client }: MutationFunctionContext): Started => ({
      apply: startChange(client),
      generation: session.generation(),
    }),
    onSuccess: async (
      result: Result<PassAnswer>,
      _pass: Pass,
      started: Started | undefined,
      { client }: MutationFunctionContext,
    ) => {
      answered(result)
      if (!started || session.generation() !== started.generation) return
      await putSources(client, (sources) => afterPass(sources, result))
      void started.apply({ kind: "blocklists" })
    },
    onSettled: () => ended(),
  }
}

// "Refresh all", from the sources on the screen. The signal stops the reads of the run, such as
// when the user leaves the page. A test gives its own wait.
export type Run = { sources: readonly SourceReport[] } & Pick<
  RefreshAllOptions,
  "signal" | "onGoesOn" | "onProgress" | "wait"
>

// The run of "Refresh all" (refreshAll). Each list that it reads goes into the query of the
// sources, so the table shows it. It keeps the session of its start (startChange). `ended` gets
// the outcome, also after the page closed, where it is "aborted". At the end, the list is read
// again.
export function runChange(ended: (outcome: RunOutcome) => void, send?: typeof fetch) {
  return {
    mutationFn: ({ sources, ...run }: Run, { client }: MutationFunctionContext) =>
      refreshAll(sources, {
        ...run,
        refresh: () => refreshAllBlocklists(send),
        read: (signal) => readBlocklists(signal, send),
        onRead: (list) => void putSources(client, () => list),
      }),
    onMutate: (_run: Run, { client }: MutationFunctionContext) => startChange(client),
    onSettled: (
      outcome: RunOutcome | undefined,
      _error: unknown,
      run: Run,
      apply: ReturnType<typeof startChange> | undefined,
    ) => {
      ended(outcome === undefined || run.signal.aborted ? { kind: "aborted" } : outcome)
      if (apply) void apply({ kind: "blocklists" })
    },
  }
}

// One upload: the request, its key and the tag of the read of blocking.toml
// that it sends (nextSend). A test gives its own wait between the resends.
export type Upload = PendingUpload & { wait?: (ms: number) => Promise<void> }

// The upload of a list file, with the resends of ADR-069.3 (sendKeyed), so it never throws. It
// takes no signal of the page: a write that the server got can land, so it runs to its end, and
// its toast still says what the server did. It keeps the session of its start (startChange). An
// upload makes a revision of blocking.toml, so a saved upload runs the actions of the file, and the
// page reads the file and the sources again. A 409 stale-revision marks the file stale, so the
// page reads it again and the form checks the name on the new read. A 500 is an unknown outcome
// (writeOutcome).
export function uploadChange(send?: typeof fetch) {
  return {
    mutationFn: async ({ request, key, etag, wait }: Upload) =>
      writeOutcome(await sendKeyed((guard) => uploadList(request, guard, send), etag, key, { wait })),
    gcTime: 0,
    onMutate: (_upload: Upload, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (
      outcome: SentOutcome<ListUploaded>,
      _upload: Upload,
      apply: ReturnType<typeof startChange> | undefined,
    ) => {
      if (!apply) return
      if (outcome.kind === "saved") void apply({ kind: "settings", file: "blocking" })
      if (outcome.kind === "conflict") void apply({ kind: "settings-conflict", file: "blocking" })
    },
  }
}

// One delete of an uploaded list: the id, its key and the tag of the read of blocking.toml that it
// sends (nextSend). A test gives its own wait between the resends.
export type Delete = PendingSend<{ id: string }> & { wait?: (ms: number) => Promise<void> }

// The delete of an uploaded list and its file, with the resends and the key rule of the upload
// (ADR-069.3, ADR-072), and like it with no signal of the page. A delete makes a revision of
// blocking.toml, so a saved delete runs the actions of the file. A 409 stale-revision marks the
// file stale, so the page reads it again.
export function deleteChange(send?: typeof fetch) {
  return {
    mutationFn: async ({ request, key, etag, wait }: Delete) =>
      writeOutcome(await sendKeyed((guard) => deleteList(request.id, guard, send), etag, key, { wait })),
    gcTime: 0,
    onMutate: (_delete: Delete, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (outcome: SentOutcome<Applied>, _delete: Delete, apply: ReturnType<typeof startChange> | undefined) => {
      if (!apply) return
      if (outcome.kind === "saved") void apply({ kind: "settings", file: "blocking" })
      if (outcome.kind === "conflict") void apply({ kind: "settings-conflict", file: "blocking" })
    },
  }
}
