"use client"

import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnsaved } from "@/contexts/unsaved"
import { useRead } from "@/hooks/use-read"
import type { Result } from "@/lib/api/client"
import { readNodeSettings, readServerSettings, type Settings } from "@/lib/api/settings"
import { info } from "@/lib/feedback/toast"
import type { Panel } from "@/lib/polling/panel"
import { changesOf, type Changes, type Draft, editDraft, newDraft } from "@/lib/settings/draft"
import type { SettingsFile } from "@/lib/settings/fields"
import { afterRead, changeCount } from "@/lib/settings/form"
import type { Answer, Input } from "@/lib/settings/values"

type Read = (signal: AbortSignal) => Promise<Result<Settings<Answer>>>

const READS: Record<SettingsFile, Read> = {
  server: readServerSettings,
  node: readNodeSettings,
}

export type SettingsForm = {
  // The last read, for the loading state and the error state. A failed read
  // keeps the data that the panel had, with its problem.
  panel: Panel<Settings<Answer>>
  reading: boolean
  readAgain: () => void
  // The draft of the form, or null before the first read.
  draft: Draft | null
  // The changes and the field errors of the draft.
  changes: Changes
  // Each edit, also one that does not parse yet.
  count: number
  // The settings that both sides changed to different values.
  conflicts: string[]
  edit: (key: string, input: Input) => void
  discard: () => void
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
  const [conflicts, setConflicts] = useState<string[]>([])

  // The read runs afterRead when its answer comes, so it reads the draft
  // and the words at that time.
  const latest = useRef({ draft, t })
  useEffect(() => {
    latest.current = { draft, t }
  }, [draft, t])

  const read = useCallback(
    async (signal: AbortSignal) => {
      const result = await READS[file](signal)
      if (result.ok && !signal.aborted) {
        const next = afterRead(latest.current.draft, result.data.settings, result.data.etag)
        latest.current = { ...latest.current, draft: next.draft }
        setDraft(next.draft)
        setConflicts(next.conflicts)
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
  useUnsaved(count)

  const edit = useCallback((key: string, input: Input) => {
    setDraft((old) => (old ? editDraft(old, key, input) : old))
  }, [])

  // The form goes back to the values of the server. The pending save goes
  // with the edits.
  const discard = useCallback(() => {
    setDraft((old) => (old ? newDraft(old.base, old.etag) : old))
    setConflicts([])
  }, [])

  return { panel, reading, readAgain, draft, changes, count, conflicts, edit, discard }
}
