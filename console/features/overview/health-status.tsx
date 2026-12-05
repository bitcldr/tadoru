import {
  RiCheckboxCircleLine,
  RiCloseCircleLine,
  RiErrorWarningLine,
  RiQuestionLine,
  type RemixiconComponentType,
} from "@remixicon/react"
import { useEffect, useRef, useState } from "react"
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
  type HealthRead,
  healthSummary,
  lineProblems,
  needsClock,
  problemHelp,
  problemLink,
} from "@/features/overview/health"
import { runningPhrase } from "@/features/overview/info"
import { UpdatePart } from "@/features/overview/update-part"
import type { Switch } from "@/lib/blocking/switch"
import type { Role } from "@/lib/session/store"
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

// One icon beside the title of the overview says the health of the server.
// Its popup says "All systems normal", or names each problem with
// a link to the page that fixes it, and says since when the server runs.
// While the update check is on, it also says what the check found. The
// problem of blocking comes from the switch in the top bar, so a change shows
// at once. While a timed off runs, the icon renders again each
// second, so the problem goes away at its end. Before the first read of the
// switch, the timed off of the health answer stands in. The live region stays
// in place, so a screen reader hears a first read that fails.
export function HealthStatus({ panel, retry }: HealthStatusProps) {
  const { t } = useTranslation()
  const { current, answeredAt } = useBlocking()
  const role = useSession()?.identity.role ?? null
  const clock = Math.max(useNow(needsClock(panel.data, current)), answeredAt)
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
  const popup: StatusPopupProps =
    panel.data === null
      ? {
          icon: RiQuestionLine,
          color: "text-crimson",
          title: t("overview.health.unknown"),
          failed: true,
          children: panel.problem ? <PanelFailure problem={panel.problem} {...retry} /> : null,
        }
      : knownPopup(panel.data, clock, current, role, t)
  return (
    <span className="flex items-center">
      <StatusPopup {...popup} />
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
  clock: number,
  current: Switch | null,
  role: Role | null,
  t: Translate,
): StatusPopupProps {
  const problems = lineProblems(read, clock, current)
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
              const href = problemLink(problem, role)
              return (
                <li key={`${problem.key}-${index}`} className="break-words">
                  {href ? (
                    <NavLink
                      to={href}
                      search={problem.setting === undefined ? undefined : { setting: problem.setting }}
                      className="underline underline-offset-4"
                    >
                      {t(problem.key, problem.values)}
                    </NavLink>
                  ) : (
                    t(problem.key, problem.values)
                  )}
                  {/* The words of the server, such as why a certificate failed, with a line at their
                    left, so they stand apart from the line of help of the console under them. */}
                  {problem.detail ? (
                    <span className="text-muted-foreground mt-0.5 block border-l-2 pl-2">{problem.detail}</span>
                  ) : null}
                  <span className="text-muted-foreground block">
                    {t(problemHelp(problem).key, problemHelp(problem).values)}
                  </span>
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

type StatusPopupProps = {
  icon: RemixiconComponentType
  color: string
  // The summary: the title of the popup, and a part of the name of the icon.
  title: string
  // True while the first read failed. The popup then holds "Try again".
  failed: boolean
  children: React.ReactNode
}

// The icon is a button. A pointer that rests on it opens the popup, as a
// hover card does, and a tap, a click, Enter or Space opens it too. A hover
// card alone does not open on a tap, and its links are out of reach of the
// keyboard, so a popover that opens on hover takes its place, as CodeTip
// does. The popup is never wider than the screen, so it fits at 360 px.
// After a "Try again" that works, the button goes, so the focus goes to the
// title of the popup and is not lost. A popup taller than the screen, such as
// one with many problems on a phone, scrolls inside.
function StatusPopup({ icon: Icon, color, title, failed, children }: StatusPopupProps) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const titleRef = useRef<HTMLHeadingElement>(null)
  const wasFailed = useRef(failed)
  useEffect(() => {
    if (wasFailed.current && !failed && open) titleRef.current?.focus()
    wasFailed.current = failed
  }, [failed, open])
  return (
    <Popover open={open} onOpenChange={setOpen}>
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
