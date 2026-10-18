"use client"

import { useRouter } from "next/navigation"
import { createContext, use, useCallback, useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"

type Unsaved = {
  // A form tells the count of its changes. 0 means no changes.
  report: (count: number) => void
  // Runs go at once with no changes. With changes, it asks first, and runs
  // go only after "Leave".
  leave: (go: () => void) => void
  // The onNavigate of a Link to href. With changes, it stops the move and
  // asks first. onGo runs only when the move goes ahead, at once or after
  // "Leave", such as the close of the sidebar on a phone.
  guardLink: (href: string, onGo?: () => void) => (event: { preventDefault: () => void }) => void
}

const UnsavedContext = createContext<Unsaved | null>(null)

// The leave guard. It knows whether the page holds changes that are not
// saved. It sits in the dashboard layout, around the sidebar and the page.
// The links of the shell and "Log out" ask before they leave a page with
// changes, and the browser asks before a reload or a close. The Back button
// of the browser does not ask, because the App Router gives no hook for it.
export function UnsavedProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const { t } = useTranslation()
  const router = useRouter()
  const [count, setCount] = useState(0)
  // The handlers of the links read the count when they run, not when they
  // were made.
  const countRef = useRef(0)
  // What runs after "Leave", or null while nothing asks.
  const [pending, setPending] = useState<{ go: () => void } | null>(null)

  const report = useCallback((next: number) => {
    countRef.current = next
    setCount(next)
  }, [])

  const leave = useCallback((go: () => void) => {
    if (countRef.current === 0) go()
    else setPending({ go })
  }, [])

  const guardLink = useCallback(
    (href: string, onGo?: () => void) => (event: { preventDefault: () => void }) => {
      if (countRef.current === 0) {
        onGo?.()
        return
      }
      event.preventDefault()
      setPending({
        go: () => {
          onGo?.()
          router.push(href)
        },
      })
    },
    [router],
  )

  // The browser shows its own words before a reload or a close. A page
  // cannot change them.
  useEffect(() => {
    if (count === 0) return
    function onBeforeUnload(event: BeforeUnloadEvent) {
      event.preventDefault()
    }
    window.addEventListener("beforeunload", onBeforeUnload)
    return () => window.removeEventListener("beforeunload", onBeforeUnload)
  }, [count])

  const value = useMemo(() => ({ report, leave, guardLink }), [report, leave, guardLink])

  return (
    <UnsavedContext value={value}>
      {children}
      <Ask
        open={pending !== null}
        onOpenChange={(open) => {
          if (!open) setPending(null)
        }}
        question={t("unsaved.title")}
        description={t("unsaved.description", { count })}
        action={t("unsaved.leave")}
        onConfirm={() => pending?.go()}
      />
    </UnsavedContext>
  )
}

function useUnsavedContext(): Unsaved {
  const value = use(UnsavedContext)
  if (!value) throw new Error("useUnsaved needs UnsavedProvider")
  return value
}

// A form calls this with the count of its changes. The count goes back to 0
// when the form closes.
export function useUnsaved(count: number): void {
  const { report } = useUnsavedContext()
  useEffect(() => {
    report(count)
    return () => report(0)
  }, [report, count])
}

// The shell asks with this before it leaves a page: leave for a button such
// as "Log out", guardLink for the onNavigate of a Link.
export function useLeaveGuard(): Pick<Unsaved, "leave" | "guardLink"> {
  const { leave, guardLink } = useUnsavedContext()
  return { leave, guardLink }
}
