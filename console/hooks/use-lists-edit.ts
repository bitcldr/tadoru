import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useCallback, useEffect, useReducer, useRef } from "react"
import { useTranslation } from "react-i18next"

import { useUnsaved } from "@/contexts/unsaved"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { notify, type ToastAction } from "@/lib/feedback/toast"
import { checkSignal } from "@/lib/drafts/check"
import type { Entry } from "@/lib/drafts/list-changes"
import { changeCount, checkAfterRead, type ListSpec, startListsCheck, startListsSave } from "@/lib/drafts/lists-draft"
import { dropListsRead, type Landing, landsRead, listsOfRead } from "@/lib/drafts/lists-read"
import { type ListsFile, listsCheck, listsSave } from "@/lib/drafts/lists-save"
import { initialEdit, type ListsAction, type ListsStep, listsStep, nextLists, saveDone } from "@/lib/drafts/lists-steps"
import type { SaveOutcome } from "@/lib/drafts/save"
import { panelOf } from "@/lib/polling/panel"

// The draft of lists of tables of a file and its save (ADR-040, ADR-062), such
// as the sources or the names of the Rules page in blocking.toml, or the
// devices and the groups of clients.toml. `specs`, `keys` and `file` are the
// same for the whole life of the page. The steps are listsStep of
// lib/drafts/lists-steps.ts, over the pure functions of
// lib/drafts/lists-draft.ts. This hook keeps their state with useReducer,
// watches the query of the file, and runs their effects: the toasts, the save
// and the dry run as mutations. A saved save marks the file and what depends
// on it stale (listsSave), so the page reads them again. A read that started
// before a save or a pick drops its answer, so an old read never swaps the tag
// and the base under a shown answer (ADR-036.9).
export function useListsEdit(specs: readonly ListSpec[], keys: string, file: ListsFile) {
  const { t } = useTranslation()
  const alive = useUnmountSignal()
  const [edit, dispatch] = useReducer(nextLists, keys, (prefix) => initialEdit(specs, file.file, prefix))
  // The state for a read, a check or a save that answers before the next
  // render. Each step goes to this ref and to React. The step is pure, so
  // both hold the same state.
  const latest = useRef(edit)
  const step = useCallback((action: ListsAction): ListsStep => {
    const done = listsStep(latest.current, action)
    latest.current = done.edit
    dispatch(action)
    return done
  }, [])
  const { draft: state, check } = edit
  const saver = useMutation(listsSave(file))
  const { mutateAsync: sendSave } = saver
  const { mutateAsync: sendCheck } = useMutation(listsCheck(file))
  const saving = saver.isPending
  // Stops the request of the check that runs.
  const checking = useRef<AbortController | null>(null)
  const client = useQueryClient()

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

  // The dry run, as the review opens (ADR-036). A closed review stops it and
  // drops its answer.
  const runCheck = useCallback(async (): Promise<void> => {
    checking.current?.abort()
    const start = startListsCheck(latest.current.draft)
    step({ kind: "check", start })
    if (start === null) return
    const controller = new AbortController()
    checking.current = controller
    const result = await sendCheck({
      body: start.body,
      guard: { ifMatch: start.etag, idempotencyKey: start.key, signal: checkSignal([alive(), controller.signal]) },
    })
    if (controller.signal.aborted) return
    step({ kind: "checked", start, result })
  }, [alive, sendCheck, step])

  // The run of the check ends with the save, and the page keeps the words
  // of the save.
  const endCheck = useCallback((): void => {
    checking.current?.abort()
    checking.current = null
    step({ kind: "end" })
  }, [step])

  // Each new answer of this page lands on the draft once, by landsRead: the
  // first read, "Read again", the read after a save, and a change that marks
  // the key stale. An answer that the cache held at a save or a pick never
  // lands, and an answer waits while a save runs.
  const landing = useRef<Omit<Landing, "saving">>({ landed: 0, droppedAt: 0 })
  useEffect(() => {
    const result = { data: read, dataUpdatedAt: updatedAt, isFetchedAfterMount: fresh }
    if (read === undefined || !landsRead({ ...landing.current, saving }, result)) return
    landing.current = { ...landing.current, landed: updatedAt }
    const lists = listsOfRead(latest.current.draft.specs, file.lists(read.settings))
    const done = step({ kind: "read", lists, etag: read.etag })
    notify(done.notices, t)
    const { reviewing, draft } = done.edit
    if (checkAfterRead(reviewing, draft)) void runCheck()
    else if (reviewing) endCheck()
  }, [read, updatedAt, fresh, saving, step, runCheck, endCheck, t, file])
  const count = changeCount(state)
  useUnsaved(count)

  // An edit of the user gives the page nothing back.
  const change = (action: ListsAction): void => void step(action)

  // The review closed. A refusal of the check that names an entry goes to
  // the row of that entry (ADR-040.6). It gives the key of that row, or null.
  function closeCheck(): string | null {
    checking.current?.abort()
    checking.current = null
    const shown = latest.current.check
    step({ kind: "close" })
    return shown?.check.kind === "refused" ? shown.key : null
  }

  // Gives true where the review can close: the save worked, or it failed
  // with a toast. A save that cannot start ends the run of the check.
  async function save(show: (revision: number) => ToastAction): Promise<boolean> {
    const start = saving ? null : startListsSave(latest.current.draft)
    if (start === null) {
      endCheck()
      return false
    }
    landing.current = { ...landing.current, droppedAt: dropListsRead(client, file.file) }
    step({ kind: "save", start })
    endCheck()
    let done = false
    // The outcome goes into the draft before the mutation marks the file
    // stale, so the read again lands on the draft of the save. A closed page
    // gives aborted, and changes nothing.
    const settle = (outcome: SaveOutcome) => {
      if (outcome.kind === "aborted") return
      const after = step({ kind: "settle", start, outcome })
      notify(after.notices, t, show)
      done = saveDone(after.edit.draft)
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

    add: (list: string, entry: Entry) => change({ kind: "add", list, entry }),
    edit: (list: string, key: string, entry: Entry) => change({ kind: "edit", list, key, entry }),
    remove: (list: string, key: string) => change({ kind: "remove", list, key }),
    undo: (list: string, key: string) => change({ kind: "undo", list, key }),
    move: (list: string, key: string, by: -1 | 1) => change({ kind: "move", list, key, step: by }),
    pick: (list: string, choice: "mine" | "theirs") => {
      landing.current = { ...landing.current, droppedAt: dropListsRead(client, file.file) }
      change({ kind: "pick", list, choice })
    },
    discard: () => change({ kind: "discard" }),
  }
}
