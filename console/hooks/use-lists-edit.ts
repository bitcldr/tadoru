import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useCallback, useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnsaved } from "@/contexts/unsaved"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { notify, type ToastAction } from "@/lib/feedback/toast"
import { type Check, checkSignal } from "@/lib/drafts/check"
import type { Entry } from "@/lib/drafts/list-changes"
import { keyMaker } from "@/lib/drafts/list-changes"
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
  removeEntry,
  startListsCheck,
  startListsSave,
  undoRemove,
  withListsRead,
} from "@/lib/drafts/lists-draft"
import { dropListsRead, type Landing, landsRead, listsOfRead } from "@/lib/drafts/lists-read"
import { type ListsFile, listsCheck, listsSave } from "@/lib/drafts/lists-save"
import type { SaveOutcome } from "@/lib/drafts/save"
import { panelOf } from "@/lib/polling/panel"

// The draft of lists of tables of a file and its save (ADR-040, ADR-062), such
// as the sources or the names of the Rules page in blocking.toml, or the
// devices and the groups of clients.toml. `specs` and `file` are the same for
// the whole life of the page. The rules are the pure functions of
// lib/drafts/lists-draft.ts. This hook keeps their state, watches the query
// of the file, and runs their effects: the toasts, the save and the dry run
// as mutations. A saved save marks the file and what depends on it stale
// (listsSave), so the page reads them again. A read that started before a
// save or a pick drops its answer, so an old read never swaps the tag and the
// base under a shown answer (ADR-036.9).
export function useListsEdit(specs: readonly ListSpec[], keys: string, file: ListsFile) {
  const { t } = useTranslation()
  const alive = useUnmountSignal()
  const [state, setState] = useState<ListsState>(() => initialLists(specs, file.file))
  const saver = useMutation(listsSave(file))
  const { mutateAsync: sendSave } = saver
  const { mutateAsync: sendCheck } = useMutation(listsCheck(file))
  const saving = saver.isPending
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
  const client = useQueryClient()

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
  const query = useQuery(file.query())
  const reading = query.isFetching
  const { refetch } = query
  const readAgain = useCallback(() => void refetch(), [refetch])
  const read = query.data
  const updatedAt = query.dataUpdatedAt
  // An answer in the cache from another page, such as the Rules page before
  // the Blocklists page, is no read of this page. It shows nothing, and the
  // page shows its loading state until its own read comes.
  const fresh = query.isFetchedAfterMount
  const panel = panelOf(fresh ? { data: read, error: query.error } : { data: undefined, error: null })

  // Each new answer of this page lands on the draft once, by landsRead: the
  // first read, "Read again", the read after a save, and a change that marks
  // the key stale. An answer that the cache held at a save or a pick never
  // lands, and an answer waits while a save runs.
  const landing = useRef<Omit<Landing, "saving">>({ landed: 0, droppedAt: 0 })
  useEffect(() => {
    const result = { data: read, dataUpdatedAt: updatedAt, isFetchedAfterMount: fresh }
    if (read === undefined || !landsRead({ ...landing.current, saving }, result)) return
    landing.current = { ...landing.current, landed: updatedAt }
    const now = latest.current
    const after = withListsRead(now, listsOfRead(now.specs, file.lists(read.settings)), read.etag, next)
    put(after.state)
    notify(after.notices, t)
    if (checkAfterRead(reviewing.current, after.state)) again.current()
    else if (reviewing.current) end.current()
  }, [read, updatedAt, fresh, saving, next, put, t, file])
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
    const result = await sendCheck({
      body: start.body,
      guard: { ifMatch: start.etag, idempotencyKey: start.key, signal: checkSignal([alive(), controller.signal]) },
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
    landing.current = { ...landing.current, droppedAt: dropListsRead(client, file.file) }
    put(start.state)
    endCheck()
    let done = false
    // The outcome goes into the draft before the mutation marks the file
    // stale, so the read again lands on the draft of the save. A closed page
    // gives aborted, and changes nothing.
    const settle = (outcome: SaveOutcome) => {
      if (outcome.kind === "aborted") return
      const after = afterListsSave(start.state, start, outcome)
      put(after.state)
      notify(after.notices, t, show)
      done = after.state.refusal === null && !after.state.unknown && !after.state.stale
      if (done) reviewing.current = false
    }
    await sendSave({ body: start.body, etag: start.etag, key: start.key, signal: alive(), settle })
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
      landing.current = { ...landing.current, droppedAt: dropListsRead(client, file.file) }
      change((current) => pickList(current, list, choice, next))
    },
    discard: () => change(discardLists),
  }
}
