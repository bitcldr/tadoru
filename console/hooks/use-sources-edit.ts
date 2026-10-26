"use client"

import { useCallback, useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnsaved } from "@/contexts/unsaved"
import { useRead } from "@/hooks/use-read"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { changeBlocking, checkBlocking, readBlocking } from "@/lib/api/settings"
import {
  addSource,
  afterCheckClosed,
  afterSourcesSave,
  checkAfterRead,
  discardSources,
  editSource,
  initialSources,
  moveSource,
  pickList,
  readCounts,
  removeSource,
  type SourcesState,
  sourceChanges,
  sourcesCheckOf,
  startSourcesCheck,
  startSourcesSave,
  undoRemove,
  withFileRead,
} from "@/lib/blocklists/edits"
import { notify, type ToastAction } from "@/lib/feedback/toast"
import { type Check, checkSignal } from "@/lib/settings/check"
import type { Entry } from "@/lib/settings/list-changes"
import { keyMaker } from "@/lib/settings/list-changes"
import { sendGuarded } from "@/lib/settings/save"

// The draft of the sources of blocking.toml and its save (ADR-040). The rules
// are the pure functions of lib/blocklists/edits.ts. This hook keeps their
// state, reads the file, and runs their effects: the toasts and the read
// again. `afterSave` reads the state of the sources again too. A read that
// started before a save or a pick drops its answer, so an old read never
// swaps the tag and the base under a shown answer (ADR-036.9).
export function useSourcesEdit(afterSave: () => void) {
  const { t } = useTranslation()
  const alive = useUnmountSignal()
  const [state, setState] = useState<SourcesState>(initialSources)
  const [saving, setSaving] = useState(false)
  // The dry run of the open review, and the key of the entry that a refusal
  // names. Null where the review is closed or the server has no dry run.
  const [check, setCheckState] = useState<{ check: Check; key: string | null } | null>(null)
  const checking = useRef<AbortController | null>(null)
  const shownCheck = useRef(check)
  const setCheck = (value: { check: Check; key: string | null } | null) => {
    shownCheck.current = value
    setCheckState(value)
  }
  // The review is open, so a read that lands runs the check again.
  const reviewing = useRef(false)
  // Each save and each pick moves it, and a read that started before drops
  // its answer.
  const epoch = useRef(0)

  // The keys of the draft, for the whole life of the page.
  const next = useRef(keyMaker("source")).current
  // The state when a read or a save answers, before the next render.
  const latest = useRef(state)
  const put = useCallback((value: SourcesState) => {
    latest.current = value
    setState(value)
  }, [])

  const again = useRef<() => void>(() => undefined)
  const end = useRef<() => void>(() => undefined)
  const read = useCallback(
    async (signal: AbortSignal) => {
      const started = epoch.current
      const result = await readBlocking(signal)
      if (result.ok && !signal.aborted && readCounts(started, epoch.current)) {
        const sources = (result.data.settings.source ?? []) as Entry[]
        const after = withFileRead(latest.current, sources, result.data.etag, next)
        put(after.state)
        notify(after.notices, t)
        if (checkAfterRead(reviewing.current, after.state)) again.current()
        else if (reviewing.current) end.current()
      }
      return result
    },
    [next, put, t],
  )
  const { panel, reading, readAgain } = useRead(read)
  const count = sourceChanges(state).length
  useUnsaved(count)

  const change = (step: (current: SourcesState) => SourcesState) => put(step(latest.current))

  // The dry run, as the review opens (ADR-036). A closed review stops it and
  // drops its answer.
  async function runCheck(): Promise<void> {
    checking.current?.abort()
    reviewing.current = true
    const start = startSourcesCheck(latest.current)
    if (start === null) {
      setCheck(null)
      return
    }
    put(start.state)
    const controller = new AbortController()
    checking.current = controller
    setCheck({ check: { kind: "checking" }, key: null })
    const result = await checkBlocking(start.body, {
      ifMatch: start.etag,
      idempotencyKey: start.key,
      signal: checkSignal([alive(), controller.signal]),
    })
    if (controller.signal.aborted) return
    const answer = sourcesCheckOf(start, result)
    setCheck(answer.check === null ? null : { check: answer.check, key: answer.key })
  }
  useEffect(() => {
    again.current = () => void runCheck()
    end.current = endCheck
  })
  // The review closed. A refusal of the check that names an entry goes to
  // the row of that entry (ADR-040.6). It gives the key of that row, or null.
  function closeCheck(): string | null {
    checking.current?.abort()
    checking.current = null
    reviewing.current = false
    const shown = shownCheck.current
    put(afterCheckClosed(latest.current, shown))
    setCheck(null)
    return shown?.check.kind === "refused" ? shown.key : null
  }
  // The run of the check ends with the save, and the page keeps the words
  // of the save.
  function endCheck(): void {
    checking.current?.abort()
    checking.current = null
    setCheck(null)
  }

  // Gives true where the review can close: the save worked, or it failed
  // with a toast. A save that cannot start ends the run of the check.
  async function save(show: (revision: number) => ToastAction): Promise<boolean> {
    const start = saving ? null : startSourcesSave(latest.current)
    if (start === null) {
      endCheck()
      return false
    }
    epoch.current += 1
    put(start.state)
    endCheck()
    setSaving(true)
    const outcome = await sendGuarded((guard) => changeBlocking(start.body, guard), start.etag, start.key, {
      signal: alive(),
    })
    if (outcome.kind === "aborted") return false
    setSaving(false)
    const after = afterSourcesSave(start.state, start, outcome)
    put(after.state)
    notify(after.notices, t, show)
    if (after.reload) {
      readAgain()
      afterSave()
    }
    const done = after.state.refusal === null && !after.state.unknown && !after.state.stale
    if (done) reviewing.current = false
    return done
  }

  return {
    state,
    panel,
    reading,
    readAgain,
    count,
    saving,
    save,
    check,
    runCheck,
    closeCheck,

    add: (entry: Entry) => change((current) => addSource(current, entry, next)),
    edit: (key: string, entry: Entry) => change((current) => editSource(current, key, entry)),
    remove: (key: string) => change((current) => removeSource(current, key)),
    undo: (key: string) => change((current) => undoRemove(current, key)),
    move: (key: string, step: -1 | 1) => change((current) => moveSource(current, key, step)),
    pick: (choice: "mine" | "theirs") => {
      epoch.current += 1
      change((current) => pickList(current, choice, next))
    },
    discard: () => change(discardSources),
  }
}
