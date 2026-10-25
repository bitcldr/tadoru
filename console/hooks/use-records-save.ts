"use client"

import { useRouter } from "next/navigation"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Problem } from "@/lib/api/problem"
import { changeRecords } from "@/lib/api/zones"
import { info, notify, saved } from "@/lib/feedback/toast"
import { sendKeyed } from "@/lib/settings/save"
import { emptyDraft, type RecordsDraft, recordsSave } from "@/lib/zones/records-draft"
import { recordsPendingAfter, recordsStep } from "@/lib/zones/records-outcome"

type Options = {
  id: string
  // The name of the zone without its final dot, for the toasts.
  name: string
  // The ETag of the first page of the records, for If-Match.
  etag: string | undefined
  draft: RecordsDraft
  setDraft: React.Dispatch<React.SetStateAction<RecordsDraft>>
  // Reads the zone and its records again.
  reload: () => void
}

// What the review shows after an answer: the words of the server and the
// change that they name, or the line of no answer.
export type ReviewShown = { problem: Problem | null; edit: string | null; unknown: boolean }

const NOTHING: ReviewShown = { problem: null, edit: null, unknown: false }

// The save of the records draft: one request with the key of the draft and
// the version of the records in If-Match (ADR-038). The rules of each answer
// are in lib/zones/records-outcome.ts, and this hook only wires them.
export function useRecordsSave({ id, name, etag, draft, setDraft, reload }: Options) {
  const { t } = useTranslation()
  const router = useRouter()
  const alive = useUnmountSignal()
  const [open, setOpenState] = useState(false)
  const [saving, setSaving] = useState(false)
  const inFlight = useRef(false)
  const [shown, setShown] = useState<ReviewShown>(NOTHING)
  // The records changed since their read, and the page read them again.
  const [moved, setMoved] = useState(false)
  // Null where the draft cannot save: no change, no tag, or past one request.
  const request = recordsSave(draft, etag)

  function setOpen(next: boolean) {
    if (saving) return
    if (!next) setShown(NOTHING)
    setOpenState(next)
  }

  async function save() {
    if (inFlight.current || request === null) return
    inFlight.current = true
    setSaving(true)
    setMoved(false)
    setShown(NOTHING)
    setDraft(request.draft)
    const outcome = await sendKeyed((guard) => changeRecords(id, request.body, guard), request.etag, request.key, {
      signal: alive(),
    })
    inFlight.current = false
    setSaving(false)
    const pending = recordsPendingAfter(outcome, request.draft.pending)
    const step = recordsStep(outcome, name, request.origins)
    if (step.kind === "aborted") return
    if (step.kind === "saved") {
      const message = t(step.phrase.key, step.phrase.values)
      if (step.tone === "info") info(message)
      else saved(message, undefined, step.description ? t(step.description.key, step.description.values) : undefined)
      setDraft(emptyDraft())
      setOpenState(false)
      reload()
      return
    }
    setDraft((current) => ({ ...current, pending }))
    if (step.kind === "review") return setShown({ problem: step.problem, edit: step.edit, unknown: step.unknown })
    setOpenState(false)
    switch (step.kind) {
      case "moved":
        setMoved(true)
        reload()
        break
      case "gone":
        notify([step.notice], t)
        router.push("/zones/")
        break
      case "toast":
        notify([step.notice], t)
        if (step.reload !== null) reload()
        break
    }
  }

  return { open, setOpen, saving, shown, moved, canSave: request !== null, save }
}
