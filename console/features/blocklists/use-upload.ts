import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import { useAuditAction } from "@/hooks/use-audit-action"
import { useCan } from "@/hooks/use-can"
import type { ListUploaded } from "@/lib/api/blocklists"
import { startChange } from "@/lib/api/keys"
import { FIRST_PAGE, readRevisions } from "@/lib/api/revisions"
import type { SentOutcome } from "@/lib/drafts/save"
import { info, saved } from "@/lib/feedback/toast"
import { startWork } from "@/lib/session/work"
import { uploadChange } from "@/features/blocklists/reads"
import { type CommandCheck, checkCommand, nextPending, nextSend, settled } from "@/lib/drafts/write"
import { type PendingUpload, type UploadRequest, uploadPhrase } from "@/features/blocklists/upload"

export type Uploads = {
  // The upload whose outcome is unknown: its key, its request and its tag.
  pending: PendingUpload | null
  sending: boolean
  // Sends the request with the tag of the read. It gives the outcome, or
  // null where the page has no read to send against.
  send: (request: UploadRequest) => Promise<SentOutcome<ListUploaded> | null>
  // Looks for the command of the pending upload in the history, after an
  // unknown outcome that named it.
  check: () => Promise<CommandCheck>
}

// The upload of a list file on the Blocklists page. The page keeps the
// pending key, not the drawer, so a close of the drawer keeps it, and the
// resend of the same request sends the key and the tag of its first try
// (nextSend), so it gets the first answer. A saved upload gives its toast
// with "Show in Audit", also where the drawer has closed.
// A 202 of an accept, whose pass still runs, gives the info toast.
export function useUpload(etag: string | undefined): Uploads {
  const { t } = useTranslation()
  const inAudit = useAuditAction()
  const client = useQueryClient()
  const seesHistory = useCan("history", "view")
  const [pending, setPending] = useState<PendingUpload | null>(null)
  const { mutateAsync, isPending } = useMutation(uploadChange())

  function toast(answer: Parameters<typeof uploadPhrase>[0], id: string) {
    const words = uploadPhrase(answer, id)
    if (words.toast === "info") info(t(words.key, words.values))
    else {
      saved(t(words.key, words.values), inAudit(answer.revision))
    }
  }

  async function send(request: UploadRequest) {
    if (etag === undefined) return null
    const sent = nextSend(pending, request, etag)
    setPending(sent)
    const outcome = await mutateAsync(sent)
    setPending((current) => nextPending(current, sent, outcome))
    if (outcome.kind === "saved") toast(outcome.answer, request.id)
    return outcome
  }

  // The history knows the outcome once it holds the row of the command. A
  // command that landed gives the toast of a saved upload, and a refused one
  // gives none. Both settle the key, so the next upload is a new change.
  async function check(): Promise<CommandCheck> {
    const asked = pending
    const work = startWork()
    // A change that lands runs the actions of a 200 on the cache, in the session of its start.
    const apply = startChange(client)
    const found = await checkCommand(asked, seesHistory ? () => readRevisions(FIRST_PAGE) : null)
    if (asked === null || found.kind === "unknown") return found
    setPending((current) => settled(current, asked))
    if (found.kind === "landed") void apply({ kind: "settings", file: "blocking" })
    if (found.kind !== "landed") return found
    await work.here()
    toast({ revision: found.revision }, asked.request.id)
    return found
  }

  return { pending, sending: isPending, send, check }
}
