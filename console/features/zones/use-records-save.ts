"use client"

import { useNavigate } from "@tanstack/react-router"
import { useCallback, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { changeRecords, type RecordLine } from "@/lib/api/zones"
import { info, notify, saved } from "@/lib/feedback/toast"
import { sendKeyed } from "@/lib/drafts/save"
import { emptySets, type RecordsDraft, type RecordsRead, saveBlock } from "@/features/zones/records-draft"
import {
  afterSave,
  discard as discardState,
  withRead,
  withRowEdit,
  initialRecords,
  type RecordsEffect,
  startSave,
  unknownShown,
  withReview,
} from "@/features/zones/records-save"

type Options = {
  id: string
  // The name of the zone without its final dot, for the toasts.
  name: string
  // The ETag of the first page of the records, for If-Match.
  etag: string | undefined
  // Reads the zone and its records again.
  reload: () => void
}

// The records draft of the page of a zone and its save: one request with the
// key of the draft and the version of the records in If-Match (ADR-038). The
// rules are the pure functions of features/zones/records-save.ts. This hook keeps
// their state and runs their effects.
export function useRecordsSave({ id, name, etag, reload }: Options) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const alive = useUnmountSignal()
  const [state, setState] = useState(initialRecords)
  const [saving, setSaving] = useState(false)
  const inFlight = useRef(false)
  // Stable, because the table calls it from an effect after each read.
  const readRecords = useCallback((read: RecordsRead) => setState((current) => withRead(current, read)), [])

  function run(effect: RecordsEffect) {
    const { toast, notice } = effect
    if (toast?.kind === "info") info(t(toast.phrase.key, toast.phrase.values))
    if (toast?.kind === "saved") {
      const description = toast.description ? t(toast.description.key, toast.description.values) : undefined
      saved(t(toast.phrase.key, toast.phrase.values), undefined, description)
    }
    if (notice) notify([notice], t)
    if (effect.leave) void navigate({ to: "/zones/", ignoreBlocker: true })
    else if (effect.reload) reload()
  }

  async function save() {
    const start = inFlight.current ? null : startSave(state, etag)
    if (start === null) return
    inFlight.current = true
    setSaving(true)
    setState(start.state)
    const outcome = await sendKeyed(
      (guard) => changeRecords(id, start.save.body, guard),
      start.save.etag,
      start.save.key,
      { signal: alive() },
    )
    inFlight.current = false
    setSaving(false)
    const next = afterSave(start.state, start.save, outcome, name)
    setState(next.state)
    run(next.effect)
  }

  return {
    draft: state.draft,
    setDraft: (change: (draft: RecordsDraft) => RecordsDraft) =>
      setState((current) => ({ ...current, draft: change(current.draft) })),
    open: state.open,
    setOpen: (open: boolean) => (saving ? undefined : setState((current) => withReview(current, open))),
    shown: state.shown,
    moved: state.moved,
    unknown: unknownShown(state),
    dropped: state.dropped,
    // A read of the records gives the lines that are off.
    readRecords,
    // The Edit dialog of a row, with the off state of the latest read.
    rowEdit: (row: RecordLine, data: string, ttl: string) =>
      setState((current) => withRowEdit(current, row, data, ttl)),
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
