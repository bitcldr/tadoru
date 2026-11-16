import { useMutation } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import type { ListImported } from "@/lib/api/rules"
import { historyHref } from "@/lib/drafts/form"
import type { SentOutcome } from "@/lib/drafts/save"
import { nextPending, nextSend } from "@/lib/drafts/write"
import { info, saved } from "@/lib/feedback/toast"
import { importChange, importPhrase, type ImportRequest, type PendingImport } from "@/features/rules/import"

export type Imports = {
  // The import whose outcome is unknown: its key, its request and its tag.
  pending: PendingImport | null
  sending: boolean
  // Sends the request with the tag of the read. It gives the outcome, or
  // null where the page has no read to send against.
  send: (request: ImportRequest) => Promise<SentOutcome<ListImported> | null>
}

// The import of the Rules page (ADR-069.3), as the upload of the Blocklists
// page: the page keeps the pending key, not the drawer, so a close of the
// drawer keeps it, and the resend of the same request sends the key and the
// tag of its first try (nextSend), so it gets the first answer. A saved
// import gives its toast with "Show in History", also where the drawer has
// closed. A file that adds nothing gives the info toast.
export function useImport(etag: string | undefined): Imports {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [pending, setPending] = useState<PendingImport | null>(null)
  const { mutateAsync, isPending } = useMutation(importChange())

  async function send(request: ImportRequest) {
    if (etag === undefined) return null
    const sent = nextSend(pending, request, etag)
    setPending(sent)
    const outcome = await mutateAsync(sent)
    setPending((current) => nextPending(current, sent, outcome))
    if (outcome.kind === "saved") {
      const { revision } = outcome.answer
      const words = importPhrase(outcome.answer, request.into)
      const more = words.description ? t(words.description.key, words.description.values) : undefined
      if (words.toast === "info") info(t(words.key, words.values))
      else {
        const action = { label: t("settings.showInHistory"), onClick: () => void navigate(historyHref(revision)) }
        saved(t(words.key, words.values), action, more)
      }
    }
    return outcome
  }

  return { pending, sending: isPending, send }
}
