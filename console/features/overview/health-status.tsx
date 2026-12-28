import {
  RiCheckboxCircleLine,
  RiCloseCircleLine,
  RiErrorWarningLine,
  RiQuestionLine,
  type RemixiconComponentType,
} from "@remixicon/react"
import { useEffect, useId, useRef } from "react"
import { useTranslation } from "react-i18next"

import { PanelFailure, type Retry } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { Button } from "@/components/ui/button"
import { Popover, PopoverContent, PopoverHeader, PopoverTitle, PopoverTrigger } from "@/components/ui/popover"
import { Skeleton } from "@/components/ui/skeleton"
import { useBlocking } from "@/contexts/blocking"
import { useSession } from "@/contexts/session"
import { useNow } from "@/hooks/use-now"
import {
  type HealthLevel,
  healthLevel,
  type HealthProblem,
  type HealthRead,
  healthSummary,
  lineProblems,
  listedProblems,
  needsClock,
  problemHelp,
  problemLink,
} from "@/features/overview/health"
import { runningPhrase } from "@/features/overview/info"
import { UpdatePart } from "@/features/overview/update-part"
import { failureLines } from "@/lib/blocking/unreached"
import { can } from "@/lib/session/rights"
import { isAdmin, type Session } from "@/lib/session/store"
import type { Translate } from "@/lib/feedback/problem-message"
import type { Panel } from "@/lib/polling/panel"
import { cn } from "@/lib/utils"

// The icon and the color of each level. The icons differ in shape too, so
// the color is never alone.
const LOOK: Record<HealthLevel, { icon: RemixiconComponentType; color: string }> = {
  normal: { icon: RiCheckboxCircleLine, color: "text-pine" },
  degraded: { icon: RiErrorWarningLine, color: "text-ochre" },
  failing: { icon: RiCloseCircleLine, color: "text-crimson" },
}

type HealthStatusProps = {
  panel: Panel<HealthRead>
  retry: Retry
}

// The page holds whether the popup is open, because "Details" of the box opens it too.
type PopupState = { open: boolean; onOpenChange: (open: boolean) => void }

// One icon beside the title of the overview says the health of the server.
// Its popup says "All systems normal", or names each problem with
// a link to the page that fixes it, and says since when the server runs.
// While the update check is on, it also says what the check found. The
// problem of blocking comes from the switch in the top bar, so a change shows
// at once. While a timed off runs, the icon renders again each
// second, so the problem goes away at its end. Before the first read of the
// switch, the timed off of the health answer stands in. The live region stays
// in place, so a screen reader hears a first read that fails.
export function HealthStatus({ panel, retry, open, onOpenChange }: HealthStatusProps & PopupState) {
  const { t } = useTranslation()
  const { problems, session } = useProblems(panel)
  if (panel.data === null && panel.problem === null) {
    return (
      <span className="flex size-8 items-center justify-center">
        <Skeleton className="size-5 rounded-full" />
        <LiveLine text={t("overview.health.loading")} />
      </span>
    )
  }
  // One StatusPopup for both cases, so a "Try again" that works keeps the
  // popup open with the answer in it.
  const popup: Omit<StatusPopupProps, "open" | "onOpenChange"> =
    panel.data === null
      ? {
          icon: RiQuestionLine,
          color: "text-crimson",
          title: t("overview.health.unknown"),
          failed: true,
          children: panel.problem ? <PanelFailure problem={panel.problem} {...retry} /> : null,
        }
      : knownPopup(panel.data, problems, session, t)
  return (
    <span className="flex items-center">
      <StatusPopup {...popup} open={open} onOpenChange={onOpenChange} />
      <LiveLine text={popup.failed ? popup.title : ""} />
    </span>
  )
}

// A line that a screen reader hears when it changes, such as a first read
// that fails.
function LiveLine({ text }: { text: string }) {
  return (
    <span role="status" className="sr-only">
      {text}
    </span>
  )
}

// The popup of a health answer: the level, the problems, what the update check found while it is
// on, and the start.
function knownPopup(
  read: HealthRead,
  problems: readonly HealthProblem[],
  session: Session | null,
  t: Translate,
): Omit<StatusPopupProps, "open" | "onOpenChange"> {
  const look = LOOK[healthLevel(problems)]
  const summary = healthSummary(problems)
  const running = read.info ? runningPhrase(read.info, read.readAt) : null
  return {
    icon: look.icon,
    color: look.color,
    title: t(summary.key, summary.values),
    failed: false,
    children: (
      <>
        {problems.length > 0 ? (
          <ul className="flex flex-col gap-2">
            {problems.map((problem, index) => {
              const help = problemHelp(problem, session)
              return (
                <li key={`${problem.key}-${index}`} className="break-words">
                  <ProblemText problem={problem} session={session} />
                  {problem.detail ? <ServerWords text={problem.detail} /> : null}
                  {problem.lists ? <EmptyLists lists={problem.lists} session={session} /> : null}
                  {problem.why ? (
                    <span className="text-muted-foreground block">{t(problem.why.key, problem.why.values)}</span>
                  ) : null}
                  <span className="text-muted-foreground block">{t(help.key, help.values)}</span>
                  {problem.steps ? (
                    <ol className="text-muted-foreground mt-1 flex list-decimal flex-col gap-1 pl-5">
                      {problem.steps.map((step) => (
                        <li key={step.key}>{t(step.key, step.values)}</li>
                      ))}
                    </ol>
                  ) : null}
                </li>
              )
            })}
          </ul>
        ) : null}
        {read.info ? <UpdatePart info={read.info} /> : null}
        {running ? <p className="text-muted-foreground tabular-nums">{t(running.key, running.values)}</p> : null}
      </>
    ),
  }
}

// The words of the server, such as why a certificate failed, with a line at their left, so they stand
// apart from the line of help of the console under them.
function ServerWords({ text }: { text: string }) {
  return <span className="text-muted-foreground mt-0.5 block border-l-2 pl-2">{text}</span>
}

// The blocklists that serve nothing, each by its id in the mono face, with why in the words of the
// console, as the row of the Blocklists page says it. An admin also reads the text of the server, with
// the address. A list that no pass has read yet, or that the server read and that holds no rule to
// serve, has its id alone. The Blocklists page says which.
function EmptyLists({ lists, session }: { lists: NonNullable<HealthProblem["lists"]>; session: Session | null }) {
  const { t } = useTranslation()
  return (
    <ul className="mt-1 flex flex-col gap-1">
      {lists.map((list) => (
        <li key={list.id} className="break-words">
          <span className="block font-mono">{list.id}</span>
          {failureLines(list, isAdmin(session)).map((line, index) =>
            typeof line === "string" ? (
              <ServerWords key={index} text={line} />
            ) : (
              <span key={index} className="text-muted-foreground block">
                {t(line.key, line.values)}
              </span>
            ),
          )}
        </li>
      ))}
    </ul>
  )
}

// The query string of the link: the setting or the tab that the page opens.
function linkSearch({ setting, tab }: HealthProblem) {
  if (setting !== undefined) return { setting }
  return tab === undefined ? undefined : { tab }
}

// The words of a problem, as the link to the page that fixes it where the account can open one.
function ProblemText({ problem, session }: { problem: HealthProblem; session: Session | null }) {
  const { t } = useTranslation()
  const text = t(problem.key, problem.values)
  const href = problemLink(problem, session)
  const look = "underline underline-offset-4"
  if (problem.zone !== undefined && (session === null || can(session, "zones", "view"))) {
    return (
      <NavLink to="/zones/$id/" params={{ id: problem.zone }} className={look}>
        {text}
      </NavLink>
    )
  }
  if (href === undefined) return text
  return (
    <NavLink to={href} search={linkSearch(problem)} className={look}>
      {text}
    </NavLink>
  )
}

// The box over the cards while the server has a problem: the summary in words, and a line for each
// problem with its link. "Details" opens the popup of the icon, which says what each one means and what to
// do. With no problem there is no box, so a normal day shows only the icon.
export function HealthProblems({ panel, retry, onDetails }: HealthStatusProps & { onDetails: () => void }) {
  const { t } = useTranslation()
  const titleId = useId()
  const { problems, session } = useProblems(panel)
  if (panel.data === null) {
    return panel.problem === null ? null : (
      <section aria-labelledby={titleId} className="border-crimson/40 flex flex-col gap-2 rounded-lg border p-4">
        <h2 id={titleId} className="text-crimson font-semibold">
          {t("overview.health.unknown")}
        </h2>
        <PanelFailure problem={panel.problem} {...retry} />
      </section>
    )
  }
  if (problems.length === 0) return null
  const failing = healthLevel(problems) === "failing"
  const summary = healthSummary(problems)
  const { shown, more } = listedProblems(problems)
  return (
    <section
      aria-labelledby={titleId}
      className={cn("flex flex-col gap-3 rounded-lg border p-4", failing ? "border-crimson/40" : "border-ochre/40")}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id={titleId} className="font-semibold">
          <span className={failing ? "text-crimson" : "text-ochre"}>{t(summary.key, summary.values)}</span>
        </h2>
        <Button variant="outline" size="sm" onClick={onDetails}>
          {more > 0 ? t("overview.health.showAll", { total: problems.length }) : t("overview.health.details")}
        </Button>
      </div>
      <ul className="flex flex-col gap-1.5 text-sm">
        {shown.map((problem, index) => {
          const { icon: Icon, color } = LOOK[problem.level]
          return (
            <li key={`${problem.key}-${index}`} className="flex items-start gap-2 wrap-anywhere">
              <Icon aria-hidden="true" className={cn("mt-0.5 size-4 shrink-0", color)} />
              <span className="min-w-0">
                <ProblemText problem={problem} session={session} />
              </span>
            </li>
          )
        })}
      </ul>
    </section>
  )
}

// The problems of the health answer now. While a timed off of blocking runs, it renders again each second,
// so the problem goes at its end.
function useProblems(panel: Panel<HealthRead>): { problems: HealthProblem[]; session: Session | null } {
  const { current, answeredAt } = useBlocking()
  const session = useSession()
  const clock = Math.max(useNow(needsClock(panel.data, current)), answeredAt)
  return { problems: panel.data === null ? [] : lineProblems(panel.data, clock, current), session }
}

type StatusPopupProps = {
  icon: RemixiconComponentType
  color: string
  // The summary: the title of the popup, and a part of the name of the icon.
  title: string
  // True while the first read failed. The popup then holds "Try again".
  failed: boolean
  children: React.ReactNode
} & PopupState

// The icon is a button. A pointer that rests on it opens the popup, as a
// hover card does, and a tap, a click, Enter or Space opens it too. A hover
// card alone does not open on a tap, and its links are out of reach of the
// keyboard, so a popover that opens on hover takes its place, as CodeTip
// does. The popup is never wider than the screen, so it fits at 360 px.
// After a "Try again" that works, the button goes, so the focus goes to the
// title of the popup and is not lost. A popup taller than the screen, such as
// one with many problems on a phone, scrolls inside.
function StatusPopup({ icon: Icon, color, title, failed, children, open, onOpenChange }: StatusPopupProps) {
  const { t } = useTranslation()
  const titleRef = useRef<HTMLHeadingElement>(null)
  const wasFailed = useRef(failed)
  useEffect(() => {
    if (wasFailed.current && !failed && open) titleRef.current?.focus()
    wasFailed.current = failed
  }, [failed, open])
  return (
    <Popover open={open} onOpenChange={onOpenChange}>
      <PopoverTrigger
        openOnHover
        delay={300}
        render={<Button variant="ghost" size="icon" aria-label={t("overview.health.label", { summary: title })} />}
      >
        <Icon aria-hidden="true" className={cn("size-5", color)} />
      </PopoverTrigger>
      <PopoverContent
        align="start"
        className="max-h-(--available-height) w-80 max-w-(--available-width) gap-3 overflow-y-auto p-3"
      >
        <PopoverHeader className="flex-row items-center gap-2">
          <Icon aria-hidden="true" className={cn("size-4 shrink-0", color)} />
          <PopoverTitle ref={titleRef} tabIndex={-1} className="font-semibold outline-none">
            {title}
          </PopoverTitle>
        </PopoverHeader>
        {children}
      </PopoverContent>
    </Popover>
  )
}
