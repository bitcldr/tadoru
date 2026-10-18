"use client"

import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnsaved } from "@/contexts/unsaved"
import { useRead } from "@/hooks/use-read"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Result } from "@/lib/api/client"
import type { Problem } from "@/lib/api/problem"
import { readRevisions, type Revision } from "@/lib/api/revisions"
import {
  changeNodeSettings,
  changeServerSettings,
  readNodeSettings,
  readServerSettings,
  type Settings,
} from "@/lib/api/settings"
import { failed, info, saved, type ToastAction } from "@/lib/feedback/toast"
import type { Phrase } from "@/lib/phrase"
import type { Panel } from "@/lib/polling/panel"
import { headerPhrase } from "@/lib/revisions/view"
import {
  type Conflict,
  conflictsAfterRead,
  editConflict,
  type Choice,
  pickValue,
  waiting,
} from "@/lib/settings/conflicts"
import { bodyOf, changesOf, type Changes, type Draft, editDraft, newDraft, revisionOf } from "@/lib/settings/draft"
import type { SettingsFile } from "@/lib/settings/fields"
import { afterRead, canSave, changeCount, savedPhrase, stillStoredPhrase } from "@/lib/settings/form"
import { keyFor, pendingAfter } from "@/lib/settings/key"
import { type ChangeSettings, type SaveOutcome, saveSettings } from "@/lib/settings/save"
import type { Answer, Input } from "@/lib/settings/values"

type Read = (signal: AbortSignal) => Promise<Result<Settings<Answer>>>

const READS: Record<SettingsFile, Read> = {
  server: readServerSettings,
  node: readNodeSettings,
}

const CHANGES: Record<SettingsFile, ChangeSettings> = {
  server: changeServerSettings,
  node: changeNodeSettings,
}

// The refusal of the last save. field is the key of the setting that the
// server named, or null for a problem with no field, such as
// already-refused. The form shows it under its field, or above the form.
export type Refusal = { field: string | null; problem: Problem }

export type SettingsForm = {
  // The last read, for the loading state and the error state. A failed read
  // keeps the data that the panel had, with its problem.
  panel: Panel<Settings<Answer>>
  reading: boolean
  readAgain: () => void
  // The line of the running revision: "Running revision 43, by dana: set
  // max_retries to 4 in server.toml". Null before the first read.
  header: Phrase | null
  // The draft of the form, or null before the first read.
  draft: Draft | null
  // The changes and the field errors of the draft.
  changes: Changes
  // Each edit, also one that does not parse yet.
  count: number
  // The settings that both sides changed to different values, each with the
  // pick of the user.
  conflicts: readonly Conflict[]
  // The conflicts of the last merge. The form opens the tab of the first one
  // and gives it the focus.
  merged: readonly string[]
  // The keys of the conflicts that wait for a pick. The save waits for them.
  waiting: string[]
  edit: (key: string, input: Input) => void
  pick: (key: string, pick: Choice) => void
  discard: () => void
  // True while "Save changes" runs.
  saving: boolean
  // Sends the changes, and gives the outcome. The page gives the action of
  // the toast after a save, "Show in History", because lib/ cannot use the
  // router.
  save: (show: (revision: number) => ToastAction) => Promise<SaveOutcome["kind"] | null>
  refusal: Refusal | null
  // The last save gave no outcome, and its key waits on the draft.
  unknown: boolean
}

const NO_CHANGES: Changes = { changes: [], errors: {} }

// The state of one settings form: the read with useRead, the draft, and the
// count of changes. Each read runs afterRead, so "Read again" keeps the
// edits on top of the new read and shows the toast of the merge when the
// revision changed. The form tells useUnsaved the count, so the shell asks
// before it leaves a page with changes.
export function useSettingsForm(file: SettingsFile): SettingsForm {
  const { t } = useTranslation()
  const [draft, setDraft] = useState<Draft | null>(null)
  const [conflicts, setConflicts] = useState<readonly Conflict[]>([])
  const [merged, setMerged] = useState<readonly string[]>([])
  const [saving, setSaving] = useState(false)
  const [refusal, setRefusal] = useState<Refusal | null>(null)
  const [unknown, setUnknown] = useState(false)
  // The rows of GET /api/revisions, for the who and the summary of the
  // header. A failed read keeps the rows before, and the header then gives
  // the revision alone.
  const [revisions, setRevisions] = useState<readonly Revision[]>([])
  const life = useUnmountSignal()

  // The read runs afterRead when its answer comes, so it reads the draft
  // and the words at that time.
  const latest = useRef({ draft, conflicts, t })
  useEffect(() => {
    latest.current = { draft, conflicts, t }
  }, [draft, conflicts, t])

  const read = useCallback(
    async (signal: AbortSignal) => {
      // The revisions come on their own, so a slow list never holds up the
      // form.
      void readRevisions(signal).then((history) => {
        if (history.ok && !signal.aborted) setRevisions(history.data)
      })
      const result = await READS[file](signal)
      if (result.ok && !signal.aborted) {
        const next = afterRead(latest.current.draft, result.data.settings, result.data.etag)
        const kept = conflictsAfterRead(latest.current.conflicts, next.conflicts, next.draft)
        latest.current = { ...latest.current, draft: next.draft, conflicts: kept }
        setDraft(next.draft)
        setConflicts(kept)
        setMerged(next.conflicts)
        if (next.toast) {
          const say = latest.current.t
          const { message, description } = next.toast
          info(say(message.key, message.values), description ? say(description.key, description.values) : undefined)
        }
      }
      return result
    },
    [file],
  )
  const { panel, reading, readAgain } = useRead(read)

  const changes = useMemo(() => (draft ? changesOf(draft) : NO_CHANGES), [draft])
  const count = draft ? changeCount(draft) : 0
  const revision = revisionOf(draft?.etag)
  const header = useMemo(() => (revision === null ? null : headerPhrase(revision, revisions)), [revision, revisions])
  const waitingKeys = useMemo(() => waiting(conflicts), [conflicts])
  useUnsaved(count)

  // Sets the draft now for a read that starts before the next render.
  const put = useCallback((next: Draft) => {
    latest.current = { ...latest.current, draft: next }
    setDraft(next)
  }, [])

  // Sets the conflicts now, for a pick that comes before the next render.
  const putConflicts = useCallback((next: readonly Conflict[]) => {
    latest.current = { ...latest.current, conflicts: next }
    setConflicts(next)
  }, [])

  // An edit of the field that the server refused clears the refusal. An
  // edit of a field in conflict is the value of the user, and counts as a
  // pick of it.
  const edit = useCallback(
    (key: string, input: Input) => {
      setDraft((old) => (old ? editDraft(old, key, input) : old))
      setRefusal((old) => (old?.field === key ? null : old))
      putConflicts(editConflict(latest.current.conflicts, key, input))
    },
    [putConflicts],
  )

  // The pick of a value for a setting in conflict.
  const pick = useCallback(
    (key: string, choice: Choice) => {
      const now = latest.current.draft
      if (now === null) return
      const next = pickValue(now, latest.current.conflicts, key, choice)
      put(next.draft)
      putConflicts(next.conflicts)
    },
    [put, putConflicts],
  )

  // The form goes back to the values of the server. The pending save goes
  // with the edits, and so do the refusal and the line of no answer.
  const discard = useCallback(() => {
    setDraft((old) => (old ? newDraft(old.base, old.etag) : old))
    putConflicts([])
    setMerged([])
    setRefusal(null)
    setUnknown(false)
  }, [putConflicts])

  // The save of the form (ADR-023). The key stays on the draft until the
  // outcome is known or the body changes: a save after no answer sends the
  // same key, so the change never applies twice.
  const save = useCallback(
    async (show: (revision: number) => ToastAction): Promise<SaveOutcome["kind"] | null> => {
      const start = latest.current.draft
      // A read with no revision cannot save, and neither can a field error
      // or a conflict that waits for a pick.
      if (start === null || start.etag === undefined || !canSave(start, changesOf(start))) return null
      if (waiting(latest.current.conflicts).length > 0) return null
      const body = bodyOf(changesOf(start).changes)
      const pending = { key: keyFor(start, body), body }
      put({ ...start, pending })
      setSaving(true)
      setRefusal(null)
      const outcome = await saveSettings(CHANGES[file], body, start.etag, pending.key, { signal: life() })
      if (outcome.kind === "aborted") return outcome.kind
      setSaving(false)
      const say = latest.current.t
      const now = latest.current.draft ?? start
      put({ ...now, pending: pendingAfter(outcome, pending) })
      switch (outcome.kind) {
        case "saved": {
          // The server stays the source of truth: the draft starts empty,
          // and the form reads the file again.
          put(newDraft(now.base, now.etag))
          putConflicts([])
          setMerged([])
          setUnknown(false)
          const phrase = savedPhrase(outcome.revision)
          saved(say(phrase.key, phrase.values), show(outcome.revision))
          for (const entry of outcome.stillStored) {
            const words = stillStoredPhrase(entry)
            info(say(words.key, words.values))
          }
          readAgain()
          break
        }
        case "refused":
          setUnknown(false)
          setRefusal({ field: outcome.field?.key ?? null, problem: outcome.problem })
          break
        case "conflict":
          // The read runs the merge, and its toast says that another change
          // came first.
          setUnknown(false)
          readAgain()
          break
        case "unknown":
          setUnknown(true)
          failed(outcome.problem, say)
          break
        case "failed":
          failed(outcome.problem, say)
          break
      }
      return outcome.kind
    },
    [file, life, put, putConflicts, readAgain],
  )

  return {
    panel,
    reading,
    readAgain,
    header,
    draft,
    changes,
    count,
    conflicts,
    merged,
    waiting: waitingKeys,
    edit,
    pick,
    discard,
    saving,
    save,
    refusal,
    unknown: unknown && draft !== null && draft.pending !== null,
  }
}
