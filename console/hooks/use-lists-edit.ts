"use client"

import { useCallback, useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnsaved } from "@/contexts/unsaved"
import { useRead } from "@/hooks/use-read"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { changeBlocking, checkBlocking, readBlocking } from "@/lib/api/settings"
import { notify, type ToastAction } from "@/lib/feedback/toast"
import { type Check, checkSignal } from "@/lib/settings/check"
import type { Entry } from "@/lib/settings/list-changes"
import { keyMaker } from "@/lib/settings/list-changes"
import {
  addEntry,
  afterCheckClosed,
  afterListsSave,
  changeCount,
  checkAfterRead,
  discardLists,
  editEntry,
  initialLists,
  type ListSpec,
  type ListsState,
  listsCheckOf,
  moveEntry,
  pickList,
  readCounts,
  removeEntry,
  startListsCheck,
  startListsSave,
  undoRemove,
  withListsRead,
} from "@/lib/settings/lists-draft"
import { sendGuarded } from "@/lib/settings/save"

// The draft of lists of tables of blocking.toml and its save (ADR-040), such
// as the sources or the names of the Rules page. `specs` is the same for the
// whole life of the page. The rules are the pure functions of
// lib/settings/lists-draft.ts. This hook keeps their state, reads the file,
// and runs their effects: the toasts and the read again. `afterSave` runs
// where a save reads the file again, such as a read of the state of the
// sources. A read that started before a save or a pick drops its answer, so
// an old read never swaps the tag and the base under a shown answer
// (ADR-036.9).
export function useListsEdit(specs: readonly ListSpec[], keys: string, afterSave: () => void = () => undefined) {
  const { t } = useTranslation()
  const alive = useUnmountSignal()
  const [state, setState] = useState<ListsState>(() => initialLists(specs))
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
  const next = useRef(keyMaker(keys)).current
  // The state when a read or a save answers, before the next render.
  const latest = useRef(state)
  const put = useCallback((value: ListsState) => {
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
        const settings = result.data.settings as Record<string, unknown>
        const read = Object.fromEntries(
          latest.current.specs.map((spec) => [spec.name, (settings[spec.name] ?? []) as Entry[]]),
        )
        const after = withListsRead(latest.current, read, result.data.etag, next)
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
  const count = changeCount(state)
  useUnsaved(count)

  const change = (step: (current: ListsState) => ListsState) => put(step(latest.current))

  // The dry run, as the review opens (ADR-036). A closed review stops it and
  // drops its answer.
  async function runCheck(): Promise<void> {
    checking.current?.abort()
    reviewing.current = true
    const start = startListsCheck(latest.current)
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
    const answer = listsCheckOf(start, result)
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
    const start = saving ? null : startListsSave(latest.current)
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
    const after = afterListsSave(start.state, start, outcome)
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

    add: (list: string, entry: Entry) => change((current) => addEntry(current, list, entry, next)),
    edit: (list: string, key: string, entry: Entry) => change((current) => editEntry(current, list, key, entry)),
    remove: (list: string, key: string) => change((current) => removeEntry(current, list, key)),
    undo: (list: string, key: string) => change((current) => undoRemove(current, list, key)),
    move: (list: string, key: string, step: -1 | 1) => change((current) => moveEntry(current, list, key, step)),
    pick: (list: string, choice: "mine" | "theirs") => {
      epoch.current += 1
      change((current) => pickList(current, list, choice, next))
    },
    discard: () => change(discardLists),
  }
}
