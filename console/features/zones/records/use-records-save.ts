import { useMutation } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { RecordLine } from "@/lib/api/zones"
import { info, notify, saved } from "@/lib/feedback/toast"
import type { NoteFields } from "@/features/zones/records/notes"
import { recordsChange } from "@/features/zones/reads"
import { emptySets, type RecordsDraft, type RecordsRead, saveBlock } from "@/features/zones/records/records-draft"
import {
  afterSave,
  discard as discardState,
  withDraft,
  withShownRead,
  withRowEdit,
  withRowNotesEdit,
  initialRecords,
  type RecordsEffect,
  startSave,
  unknownShown,
  withReview,
} from "@/features/zones/records/records-save"

type Options = {
  id: string
  // The name of the zone without its final dot, for the toasts.
  name: string
  // The ETag of the first page of the records, for If-Match, from the read
  // that the page shows.
  etag: string | undefined
  // The lines of that read, and whether it holds every line of the zone, or
  // null before the records read. The page makes a new object for each new
  // read only.
  read: RecordsRead | null
  // Reads the zone and its records again, after "Discard" of a save with no
  // known outcome. A save asks its mutation to read them again.
  reload: () => void
}

// The records draft of the page of a zone and its save: one request with the
// key of the draft and the version of the records in If-Match. The
// rules are the pure functions of features/zones/records-save.ts. This hook keeps
// their state and runs their effects. The save is the mutation of
// recordsChange, which reads the zone and its records again where the outcome
// asks for it, and the draft stays.
export function useRecordsSave({ id, name, etag, read, reload }: Options) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const alive = useUnmountSignal()
  const [state, setState] = useState(initialRecords)
  const { mutate: send, isPending: saving } = useMutation(recordsChange(id))
  const inFlight = useRef(false)
  // A new read goes into the state in the render that shows it, before React
  // draws, so the tag of If-Match and the draft come from the same read.
  if (withShownRead(state, read) !== state) setState((current) => withShownRead(current, read))

  // The toasts and the move of an outcome. The read again is the mutation's.
  function run(effect: RecordsEffect) {
    const { toast, notice } = effect
    if (toast?.kind === "info") info(t(toast.phrase.key, toast.phrase.values))
    if (toast?.kind === "saved") {
      const description = toast.description ? t(toast.description.key, toast.description.values) : undefined
      saved(t(toast.phrase.key, toast.phrase.values), undefined, description)
    }
    if (notice) notify([notice], t)
    if (effect.leave) void navigate({ to: "/zones/", ignoreBlocker: true })
  }

  function save() {
    const start = inFlight.current ? null : startSave(state, etag)
    if (start === null) return
    inFlight.current = true
    setState(start.state)
    const { body, etag: tag, key } = start.save
    send({
      body,
      etag: tag,
      key,
      signal: alive(),
      settle: (outcome) => {
        inFlight.current = false
        const next = afterSave(start.state, start.save, outcome, name)
        setState(next.state)
        run(next.effect)
        return next.effect.reload && !next.effect.leave
      },
    })
  }

  return {
    draft: state.draft,
    setDraft: (change: (draft: RecordsDraft) => RecordsDraft) => setState((current) => withDraft(current, change)),
    open: state.open,
    setOpen: (open: boolean) => (saving ? undefined : setState((current) => withReview(current, open))),
    shown: state.shown,
    moved: state.moved,
    unknown: unknownShown(state),
    dropped: state.dropped,
    // The latest read, for the records that a replace removes.
    read: state.read,
    // The Edit dialog of a row, with the off state of the latest read.
    rowEdit: (row: RecordLine, data: string, ttl: string, notes: NoteFields | null) =>
      setState((current) => withRowEdit(current, row, data, ttl, notes)),
    // "Edit comment" of a row: its notes alone.
    rowNotes: (row: RecordLine, notes: NoteFields) => setState((current) => withRowNotesEdit(current, row, notes)),
    block: saveBlock(state.draft, etag, state.read),
    emptySets: emptySets(state.draft, state.read),
    saving,
    save,
    discard: () => {
      const next = discardState(state)
      setState(next.state)
      if (next.reload) reload()
    },
  }
}
