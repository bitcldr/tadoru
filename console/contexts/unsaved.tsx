import { useBlocker } from "@tanstack/react-router"
import { createContext, use, useCallback, useEffect, useId, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { asksBeforeMove, asksBeforeUnload, type Place, samePlace } from "@/lib/leave-guard"

// The words of the question, as two keys of common.json, where a change is not a draft, such as a
// secret that the server shows once. Without them, the question counts the changes.
export type LeaveWords = { title: string; text: string }

type Unsaved = {
  // A form tells the count of its changes, and the words of its question. 0 means no changes. `id` names the
  // form, so one that closes takes only its own changes away.
  report: (id: string, count: number, words?: LeaveWords) => void
  // Runs go at once with no changes. With changes, it asks first, and runs
  // go only after "Leave". It is for an action that is no move of the
  // router, such as "Log out".
  leave: (go: () => void) => void
}

const UnsavedContext = createContext<Unsaved | null>(null)

// The leave guard. It knows whether the page holds changes that are not
// saved. It sits in the dashboard layout, around the sidebar and the page.
// With changes, each move of the router to another path asks first: a link,
// a push of code, and the Back and Forward buttons of the browser. "Log out"
// asks through leave. The browser asks before a reload or a close. A move
// that code starts with nothing left to save passes ignoreBlocker to
// useNavigate of the router.
export function UnsavedProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const { t } = useTranslation()
  const [count, setCount] = useState(0)
  const [words, setWords] = useState<LeaveWords | null>(null)
  // The blocker reads the count when a move starts, not when it was made.
  const countRef = useRef(0)
  // What runs after "Leave" for leave, or null while it does not ask.
  const [pending, setPending] = useState<{ go: () => void } | null>(null)

  // The "proceed" of an open question that Back, Forward or a jump in the
  // history started, or null.
  const openHistoryMove = useRef<(() => void) | null>(null)

  // Stable, so the router keeps one blocker and does not add it again on
  // each render.
  const shouldBlockFn = useCallback(({ current, next, action }: { current: Place; next: Place; action: string }) => {
    // The question of a Back is open, and the user went Forward to the page
    // that shows. The address is the page again, so the first move ends with
    // no move, and the history stays in step with the page.
    const open = openHistoryMove.current
    if (open !== null && action !== "PUSH" && action !== "REPLACE" && samePlace(current, next)) {
      open()
      return false
    }
    return asksBeforeMove(countRef.current, current, next)
  }, [])
  const enableBeforeUnload = useCallback(() => asksBeforeUnload(countRef.current), [])
  const blocker = useBlocker({ shouldBlockFn, enableBeforeUnload, withResolver: true })
  const blocked = blocker.status === "blocked"

  useEffect(() => {
    const history = blocker.status === "blocked" && blocker.action !== "PUSH" && blocker.action !== "REPLACE"
    openHistoryMove.current = history ? blocker.proceed : null
  }, [blocker])

  // The forms of the page that hold a change.
  const reports = useRef(new Map<string, { count: number; words: LeaveWords | null }>())
  const report = useCallback((id: string, next: number, nextWords?: LeaveWords) => {
    if (next === 0) reports.current.delete(id)
    else reports.current.set(id, { count: next, words: nextWords ?? null })
    const all = [...reports.current.values()]
    countRef.current = all.reduce((sum, { count: each }) => sum + each, 0)
    setCount(countRef.current)
    // The words of one form do not speak for another, so more than one gives the count alone.
    // A question that is open keeps its words where its reason goes, such as with an answer of the server.
    if (all.length > 0) setWords(all.length === 1 ? (all[0]?.words ?? null) : null)
  }, [])

  const leave = useCallback((go: () => void) => {
    if (countRef.current === 0) go()
    else setPending({ go })
  }, [])

  const value = useMemo(() => ({ report, leave }), [report, leave])

  function close() {
    setPending(null)
    // Ask closes the question before it runs onConfirm. So "Cancel" waits for
    // the end of this task: after "Leave", the move already went ahead, and
    // reset does nothing.
    if (blocked) queueMicrotask(blocker.reset)
  }

  // "Leave". A log out that asked first wins over a Back that came while
  // its question was open: the log out runs, and the Back does not move.
  function confirm() {
    if (pending !== null) {
      pending.go()
      if (blocked) blocker.reset()
    } else if (blocked) blocker.proceed()
  }

  return (
    <UnsavedContext value={value}>
      {children}
      <Ask
        open={blocked || pending !== null}
        onOpenChange={(open) => {
          if (!open) close()
        }}
        question={t(words?.title ?? "unsaved.title")}
        description={words ? t(words.text) : t("unsaved.description", { count })}
        action={t("unsaved.leave")}
        onConfirm={confirm}
      />
    </UnsavedContext>
  )
}

function useUnsavedContext(): Unsaved {
  const value = use(UnsavedContext)
  if (!value) throw new Error("useUnsaved needs UnsavedProvider")
  return value
}

// A form calls this with the count of its changes, and the words of its
// question where they are not the usual ones. The count goes back to 0 when
// the form closes. More than one form of a page can hold changes at once.
export function useUnsaved(count: number, words?: LeaveWords): void {
  const { report } = useUnsavedContext()
  const id = useId()
  const title = words?.title
  const text = words?.text
  useEffect(() => {
    report(id, count, title !== undefined && text !== undefined ? { title, text } : undefined)
    return () => report(id, 0)
  }, [report, id, count, title, text])
}

// "Log out" asks with this before it ends the session, because a log out is
// no move of the router.
export function useLeaveGuard(): Pick<Unsaved, "leave"> {
  const { leave } = useUnsavedContext()
  return { leave }
}
