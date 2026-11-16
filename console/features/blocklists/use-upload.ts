import { useMutation } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import type { ListUploaded } from "@/lib/api/blocklists"
import { historyHref } from "@/lib/drafts/form"
import type { SentOutcome } from "@/lib/drafts/save"
import { info, saved } from "@/lib/feedback/toast"
import { uploadChange } from "@/features/blocklists/reads"
import { nextPending, nextSend } from "@/lib/drafts/write"
import { type PendingUpload, type UploadRequest, uploadPhrase } from "@/features/blocklists/upload"

export type Uploads = {
  // The upload whose outcome is unknown: its key, its request and its tag.
  pending: PendingUpload | null
  sending: boolean
  // Sends the request with the tag of the read. It gives the outcome, or
  // null where the page has no read to send against.
  send: (request: UploadRequest) => Promise<SentOutcome<ListUploaded> | null>
}

// The upload of a list file on the Blocklists page (ADR-069.3). The page
// keeps the pending key, not the drawer, so a close of the drawer keeps it,
// and the resend of the same request sends the key and the tag of its first
// try (nextSend), so it gets the first answer. A saved upload
// gives its toast with "Show in History", also where the drawer has closed.
// A 202 of an accept, whose pass still runs, gives the info toast.
export function useUpload(etag: string | undefined): Uploads {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [pending, setPending] = useState<PendingUpload | null>(null)
  const { mutateAsync, isPending } = useMutation(uploadChange())

  async function send(request: UploadRequest) {
    if (etag === undefined) return null
    const sent = nextSend(pending, request, etag)
    setPending(sent)
    const outcome = await mutateAsync(sent)
    setPending((current) => nextPending(current, sent, outcome))
    if (outcome.kind === "saved") {
      const { revision } = outcome.answer
      const words = uploadPhrase(outcome.answer, request.id)
      if (words.toast === "info") info(t(words.key, words.values))
      else {
        saved(t(words.key, words.values), {
          label: t("settings.showInHistory"),
          onClick: () => void navigate(historyHref(revision)),
        })
      }
    }
    return outcome
  }

  return { pending, sending: isPending, send }
}
