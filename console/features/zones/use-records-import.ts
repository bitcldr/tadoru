import { useMutation } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { RecordsImported } from "@/lib/api/zones"
import type { SentOutcome } from "@/lib/drafts/save"
import { failedPhrase, info, notify, saved } from "@/lib/feedback/toast"
import type { Phrase } from "@/lib/phrase"
import { recordsImport } from "@/features/zones/reads"
import {
  importIdentity,
  importPhrase,
  importSend,
  importsAfter,
  type ImportStep,
  importStep,
  type PendingImports,
} from "@/features/zones/records-import"

type Options = {
  id: string
  // The name of the zone without its final dot, for the toasts.
  name: string
  // The serial of the read of the zone. A new send keeps it, for the toast of
  // a serial that stays.
  serial: number | null | undefined
  // A landed import reads the records from the first page, so the page drops
  // its line about a move of the records.
  onRecordsReset: () => void
}

// One send of the form: the text, the box, the name of the file and the tag
// of the read of the records.
export type ImportAsk = { text: string; replace: boolean; file: string; tag: string }

// "Import records from a file" of the page of one zone (ADR-075). The page
// keeps the pending imports, one for each file and box, not the drawer, so a
// close of the drawer after no answer keeps the key, the first tag and the
// first serial of each (importSend). A pending import holds a digest of the
// text, so no text of a file stays. `busy` is true from the click to the
// outcome, so the menu item is off and no answer comes to a form that is
// gone. The hook gives
// the toasts of each step that closes the drawer, and gives the other steps
// to the form. The back gesture of a phone can close the drawer during the
// send, so the step reads whether it is open at the outcome.
export function useRecordsImport({ id, name, serial, onRecordsReset }: Options) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const alive = useUnmountSignal()
  const { mutateAsync, reset } = useMutation(recordsImport(id))
  const pending = useRef<PendingImports>([])
  const [open, setOpenState] = useState(false)
  const [busy, setBusy] = useState(false)
  const opened = useRef(false)
  const inFlight = useRef(false)

  function setOpen(next: boolean) {
    opened.current = next
    setOpenState(next)
  }

  function words(phrase: Phrase) {
    return t(phrase.key, phrase.values)
  }

  function show(step: ImportStep, ask: ImportAsk, before: number | null) {
    switch (step.kind) {
      case "saved": {
        const toast = importPhrase(step.answer, name, ask.file, ask.replace, before)
        const lines = toast.lines.map(words).join(" ")
        if (toast.tone === "info") info(words(toast.title), lines || undefined)
        else saved(words(toast.title), undefined, lines || undefined)
        setOpen(false)
        break
      }
      case "toast":
        notify([step.notice], t)
        setOpen(false)
        break
      case "gone":
        notify([step.notice], t)
        setOpen(false)
        void navigate({ to: "/zones/", ignoreBlocker: true })
        break
      default:
        break
    }
  }

  // Sends the import, and gives the step that the form shows, or null where
  // an import is in flight already.
  async function send(ask: ImportAsk): Promise<ImportStep | null> {
    if (inFlight.current) return null
    inFlight.current = true
    setBusy(true)
    try {
      const identity = await importIdentity(ask.text, ask.replace)
      const sent = importSend(pending.current, identity, ask.tag, serial ?? null)
      pending.current = importsAfter(pending.current, sent, { kind: "aborted" })
      let outcome: SentOutcome<RecordsImported> = { kind: "aborted" }
      await mutateAsync({
        text: ask.text,
        replace: ask.replace,
        etag: sent.etag,
        key: sent.key,
        signal: alive(),
        settle: (got) => {
          outcome = got
          // A zone that is gone reads nothing, because the page goes back to
          // the list.
          return got.kind === "saved" || got.kind === "aborted" || got.problem.status !== 404
        },
      })
      // The variables of the mutation hold the text of the file.
      reset()
      pending.current = importsAfter(pending.current, sent, outcome)
      if (outcome.kind !== "aborted") onRecordsReset()
      const step = importStep(outcome, name, opened.current)
      show(step, ask, sent.serial)
      return step
    } catch {
      // Only a defect of the browser gets here, such as a digest that it
      // cannot make. The import did not send, so the toast says so.
      failedPhrase(t("zones.importRecords.failedStart"))
      return null
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }

  return { open, setOpen, sending: busy, send }
}
