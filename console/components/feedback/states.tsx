"use client"

import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import type { Problem } from "@/lib/api/problem"
import { problemMessage } from "@/lib/feedback/problem-message"

// The loading state: gray rows in the shape of the content. A page gives
// the number of rows and their height in its own class names.
export function Loading({ rows = 3, className = "h-8" }: { rows?: number; className?: string }) {
  const { t } = useTranslation()
  return (
    <div role="status" aria-live="polite" className="flex flex-col gap-2">
      <span className="sr-only">{t("feedback.loading")}</span>
      {Array.from({ length: rows }, (_, index) => (
        <Skeleton key={index} className={className} />
      ))}
    </div>
  )
}

type EmptyProps = {
  // What goes there: "No blocklists yet."
  title: string
  description?: string
  // The action that adds the first item, such as a button or a link.
  action?: React.ReactNode
}

// The empty state says what goes there, and offers the action that adds it.
export function Empty({ title, description, action }: EmptyProps) {
  return (
    <div className="flex flex-col items-start gap-3 rounded-lg border border-dashed p-6">
      <p className="font-medium">{title}</p>
      {description ? <p className="text-muted-foreground max-w-prose text-sm">{description}</p> : null}
      {action}
    </div>
  )
}

type FailureProps = {
  problem: Problem
  onRetry?: () => void
  // A read runs, so "Try again" waits for it.
  busy?: boolean
}

// The error state says what happened, in the words of the problem, and
// offers to try again.
export function Failure({ problem, onRetry, busy = false }: FailureProps) {
  const { t } = useTranslation()
  const { title, detail } = problemMessage(problem, t)
  return (
    <div role="alert" className="border-crimson/40 flex flex-col items-start gap-3 rounded-lg border p-6">
      <p className="text-crimson font-medium">{title}</p>
      {detail ? <p className="text-muted-foreground max-w-prose text-sm break-words">{detail}</p> : null}
      {onRetry ? (
        <Button variant="outline" disabled={busy} onClick={onRetry}>
          {t("feedback.tryAgain")}
        </Button>
      ) : null}
    </div>
  )
}

// "Try again" of a panel: what it runs, and whether a read runs now. While a
// read runs, the button waits for it, because a click would do nothing.
export type Retry = { onRetry: () => void; busy: boolean }

// The error state of a small panel, such as one card of a page: the title
// of the problem in one line, and a small button that tries again.
export function PanelFailure({ problem, onRetry, busy }: Retry & { problem: Problem }) {
  const { t } = useTranslation()
  return (
    <div role="alert" className="flex flex-col items-start gap-2">
      <p className="text-crimson text-sm">{problemMessage(problem, t).title}</p>
      <Button variant="outline" size="sm" disabled={busy} onClick={onRetry}>
        {t("feedback.tryAgain")}
      </Button>
    </div>
  )
}
