import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useState } from "react"

import { useCan } from "@/hooks/use-can"
import { startChange } from "@/lib/api/keys"
import { FIRST_PAGE, readRevisions } from "@/lib/api/revisions"
import type { Applied } from "@/lib/api/settings"
import type { Entry } from "@/lib/drafts/list-changes"
import type { SentOutcome } from "@/lib/drafts/save"
import { deleteChange } from "@/features/blocklists/reads"
import { type CommandCheck, checkCommand, nextPending, nextSend, type PendingSend, settled } from "@/lib/drafts/write"
import { deleteKept } from "@/features/blocklists/view"

export type Deletes = {
  // The delete whose outcome is unknown: its key, its id and its tag.
  pending: PendingSend<{ id: string }> | null
  sending: boolean
  // Sends the delete of `id` with the tag of the read. It gives the outcome,
  // or null where the page has no read to send against.
  send: (id: string) => Promise<SentOutcome<Applied> | null>
  // Looks for the command of the pending delete in the history, after an
  // unknown outcome that named it. A landed or a refused command settles
  // the key. The review gives the toast.
  check: () => Promise<CommandCheck>
}

// The delete of an uploaded list on the Blocklists page. As for the upload,
// the page keeps the pending key, so a close of the review keeps it, and the
// resend of the same id sends the key and the tag of its first try
// (nextSend), so it gets the first answer. A read of blocking.toml (`read`,
// null before the first) that moved from the tag of the key, or that no
// longer holds the uploaded list of the pending id, drops the key
// (deleteKept).
export function useDelete(
  etag: string | undefined,
  read: { entries: readonly Entry[]; etag: string | undefined } | null,
): Deletes {
  const [pending, setPending] = useState<PendingSend<{ id: string }> | null>(null)
  const kept = deleteKept(pending, read)
  if (kept !== pending) setPending(kept)
  const client = useQueryClient()
  const seesHistory = useCan("history", "view")
  const { mutateAsync, isPending } = useMutation(deleteChange())

  async function send(id: string) {
    if (etag === undefined) return null
    const sent = nextSend(kept, { id }, etag)
    setPending(sent)
    const outcome = await mutateAsync(sent)
    setPending((current) => nextPending(current, sent, outcome))
    return outcome
  }

  // The pending delete is that of this render, before "Read again" reads
  // blocking.toml: a read that moved drops the key, and the command with it.
  async function check(): Promise<CommandCheck> {
    const asked = kept
    // A change that lands runs the actions of a 200 on the cache, in the session of its start.
    const apply = startChange(client)
    const found = await checkCommand(asked, seesHistory ? () => readRevisions(FIRST_PAGE) : null)
    if (asked !== null && found.kind !== "unknown") setPending((current) => settled(current, asked))
    if (found.kind === "landed") void apply({ kind: "settings", file: "blocking" })
    return found
  }

  return { pending: kept, sending: isPending, send, check }
}
