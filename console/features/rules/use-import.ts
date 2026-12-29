import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import { useAuditAction } from "@/hooks/use-audit-action"
import { useCan } from "@/hooks/use-can"
import { startChange } from "@/lib/api/keys"
import { FIRST_PAGE, readRevisions } from "@/lib/api/revisions"
import type { ListImported } from "@/lib/api/rules"
import type { SentOutcome } from "@/lib/drafts/save"
import { type CommandCheck, checkCommand, nextPending, nextSend, settled } from "@/lib/drafts/write"
import { info, saved } from "@/lib/feedback/toast"
import { startWork } from "@/lib/session/work"
import { importChange, importPhrase, type ImportRequest, type PendingImport } from "@/features/rules/import"

export type Imports = {
  // The import whose outcome is unknown: its key, its request and its tag.
  pending: PendingImport | null
  sending: boolean
  // Sends the request with the tag of the read. It gives the outcome, or
  // null where the page has no read to send against.
  send: (request: ImportRequest) => Promise<SentOutcome<ListImported> | null>
  // Looks for the command of the pending import in the history, after an
  // unknown outcome that named it.
  check: () => Promise<CommandCheck>
}

// The import of the Rules page, as the upload of the Blocklists page: the
// page keeps the pending key, not the drawer, so a close of the drawer
// keeps it, and the resend of the same request sends the key and the tag of
// its first try (nextSend), so it gets the first answer. A saved import
// gives its toast with "Show in Audit", also where the drawer has closed.
// A file that adds nothing gives the info toast.
export function useImport(etag: string | undefined): Imports {
  const { t } = useTranslation()
  const inAudit = useAuditAction()
  const client = useQueryClient()
  const seesHistory = useCan("history", "view")
  const [pending, setPending] = useState<PendingImport | null>(null)
  const { mutateAsync, isPending } = useMutation(importChange())

  async function send(request: ImportRequest) {
    if (etag === undefined) return null
    const sent = nextSend(pending, request, etag)
    setPending(sent)
    const outcome = await mutateAsync(sent)
    setPending((current) => nextPending(current, sent, outcome))
    if (outcome.kind === "saved") toast(outcome.answer, request.into)
    return outcome
  }

  function toast(answer: Parameters<typeof importPhrase>[0], into: ImportRequest["into"]) {
    const words = importPhrase(answer, into)
    const more = words.description ? t(words.description.key, words.description.values) : undefined
    if (words.toast === "info") info(t(words.key, words.values))
    else {
      const action = inAudit(answer.revision)
      saved(t(words.key, words.values), action, more)
    }
  }

  // The history knows the outcome once it holds the row of the command. A
  // command that landed gives the toast of a keyed repeat, which names its
  // revision, because the row holds no counts. Both a landed and a refused
  // command settle the key.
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
    toast({ revision: found.revision }, asked.request.into)
    return found
  }

  return { pending, sending: isPending, send, check }
}
