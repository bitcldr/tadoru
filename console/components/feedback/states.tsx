import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import type { Problem } from "@/lib/api/problem"
import { grantPhrases, problemMessage } from "@/lib/feedback/problem-message"
import type { Panel } from "@/lib/polling/panel"
import { cn } from "@/lib/utils"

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
      <p className="font-semibold">{title}</p>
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
      <p className={detail ? "text-crimson font-semibold" : "text-crimson"}>{title}</p>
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

type PanelSectionProps = {
  // The words of the title, or a part that holds them, such as a CodeTip.
  title: React.ReactNode
  // Content beside the title, such as the legend of a chart.
  aside?: React.ReactNode
  // The gap between the title and the content.
  className?: string
  // The id of a panel that a link can open. The panel is then a region named by its title, which
  // takes the focus from code alone, so Tab never stops on it.
  id?: string
  children: React.ReactNode
}

// The frame of one panel of a page: a box with its title.
export function PanelSection({ title, aside, className, id, children }: PanelSectionProps) {
  const titleId = id === undefined ? undefined : `${id}-title`
  const heading = (
    <h2 id={titleId} className="font-semibold">
      {title}
    </h2>
  )
  return (
    <section
      id={id}
      aria-labelledby={titleId}
      tabIndex={id === undefined ? undefined : -1}
      className={cn("flex min-w-0 flex-col rounded-lg border p-4", className)}
    >
      {aside ? (
        <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
          {heading}
          {aside}
        </div>
      ) : (
        heading
      )}
      {children}
    </section>
  )
}

type PanelStateProps<T> = {
  panel: Panel<T>
  retry: Retry
  // The gray bars before the first read, in the shape of the content.
  loadingRows?: number
  loadingClass: string
  // Whether the data holds nothing to draw, and the line that says so.
  empty?: { when: (data: T) => boolean; text: string }
  // The content, drawn once the panel has data.
  children: (data: T) => React.ReactNode
}

// The states of a panel that polls. Before the first read, it shows gray
// bars. If the first read failed, it names the problem and offers to try
// again. A later failure keeps the last data, and the poll bar names it.
export function PanelState<T>({ panel, retry, loadingRows = 1, loadingClass, empty, children }: PanelStateProps<T>) {
  if (panel.data === null) {
    return panel.problem ? (
      <PanelFailure problem={panel.problem} {...retry} />
    ) : (
      <Loading rows={loadingRows} className={loadingClass} />
    )
  }
  if (empty?.when(panel.data)) return <p className="text-muted-foreground text-sm">{empty.text}</p>
  return children(panel.data)
}

// A read that failed after an earlier one worked: the data stays, and this
// line names the problem above it.
export function StaleProblem({ problem }: { problem: Problem | null }) {
  const { t } = useTranslation()
  if (!problem) return null
  return (
    <p role="alert" className="text-crimson text-sm">
      {problemMessage(problem, t).title}
    </p>
  )
}

// A refusal of the server in its own words: the title, and the detail under
// it. A dialog shows it at its top, and a settings form above its tabs. An
// id makes it a target of the focus. `live` false drops the alert role, for
// lines that come and go while the user types, so a screen reader does not
// read them out each time.
export function ProblemLines({ problem, id, live = true }: { problem: Problem | null; id?: string; live?: boolean }) {
  const { t } = useTranslation()
  if (problem === null) return null
  const { title, detail } = problemMessage(problem, t)
  // A needs-admin names each list whose reach only an admin gives.
  const grants = grantPhrases(problem)
  return (
    <div
      id={id}
      tabIndex={id === undefined ? undefined : -1}
      role={live ? "alert" : undefined}
      className="flex flex-col gap-1 text-sm outline-none"
    >
      <p className={detail || grants.length > 0 ? "text-crimson font-semibold" : "text-crimson"}>{title}</p>
      {detail ? <p className="text-muted-foreground break-words">{detail}</p> : null}
      {grants.length > 0 ? (
        <ul className="flex list-disc flex-col gap-0.5 pl-5 break-words">
          {grants.map((grant) => (
            <li key={`${grant.values.id}-${grant.key}`}>{t(grant.key, grant.values)}</li>
          ))}
        </ul>
      ) : null}
    </div>
  )
}
