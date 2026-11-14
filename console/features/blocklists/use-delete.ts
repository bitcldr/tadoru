import { useMutation } from "@tanstack/react-query"
import { useState } from "react"

import type { Applied } from "@/lib/api/settings"
import type { Entry } from "@/lib/drafts/list-changes"
import type { SentOutcome } from "@/lib/drafts/save"
import { deleteChange } from "@/features/blocklists/reads"
import { nextPending, nextSend, type PendingSend } from "@/features/blocklists/upload"
import { deleteKept } from "@/features/blocklists/view"

export type Deletes = {
  // The delete whose outcome is unknown: its key, its id and its tag.
  pending: PendingSend<{ id: string }> | null
  sending: boolean
  // Sends the delete of `id` with the tag of the read. It gives the outcome,
  // or null where the page has no read to send against.
  send: (id: string) => Promise<SentOutcome<Applied> | null>
}

// The delete of an uploaded list on the Blocklists page (ADR-069.3). As for
// the upload, the page keeps the pending key, so a close of the review keeps
// it, and the resend of the same id sends the key and the tag of its first
// try (nextSend), so it gets the first answer. A read of blocking.toml
// (`read`, null before the first) that moved from the tag of the key, or that
// no longer holds the uploaded list of the pending id, drops the key
// (deleteKept).
export function useDelete(
  etag: string | undefined,
  read: { entries: readonly Entry[]; etag: string | undefined } | null,
): Deletes {
  const [pending, setPending] = useState<PendingSend<{ id: string }> | null>(null)
  const kept = deleteKept(pending, read)
  if (kept !== pending) setPending(kept)
  const { mutateAsync, isPending } = useMutation(deleteChange())

  async function send(id: string) {
    if (etag === undefined) return null
    const sent = nextSend(kept, { id }, etag)
    setPending(sent)
    const outcome = await mutateAsync(sent)
    setPending((current) => nextPending(current, sent, outcome))
    return outcome
  }

  return { pending: kept, sending: isPending, send }
}
