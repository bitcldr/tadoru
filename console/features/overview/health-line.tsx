"use client"

import { RiCheckboxCircleLine, RiCloseCircleLine, RiErrorWarningLine } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import { Failure, Loading, type Retry } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { useBlocking } from "@/contexts/blocking"
import { useNow } from "@/hooks/use-now"
import { type HealthLevel, healthLevel, type HealthRead, lineProblems, needsClock } from "@/features/overview/health"
import { runningPhrase } from "@/features/overview/info"
import type { Panel } from "@/lib/polling/panel"
import { cn } from "@/lib/utils"

// The color and the icon of each level. The icon differs in shape too, so
// the color is never alone, and the words name each problem.
const LOOK: Record<HealthLevel, { icon: typeof RiCheckboxCircleLine; text: string; border: string }> = {
  normal: { icon: RiCheckboxCircleLine, text: "text-pine", border: "border-pine/40" },
  degraded: { icon: RiErrorWarningLine, text: "text-ochre", border: "border-ochre/50" },
  failing: { icon: RiCloseCircleLine, text: "text-crimson", border: "border-crimson/50" },
}

type HealthLineProps = {
  panel: Panel<HealthRead>
  retry: Retry
}

// One line above the cards (ADR-014). It says "All systems normal", or it
// names each problem with a link to the page that fixes it. The problem of
// blocking comes from the switch in the top bar, so a change shows at once
// (ADR-020). While a timed off runs, the line renders again each second, so
// the problem goes away at its end. Before the first read of the switch, the
// timed off of the health answer stands in. A small line under the problems
// says which version runs, and since when.
export function HealthLine({ panel, retry }: HealthLineProps) {
  const { t } = useTranslation()
  const { current, answeredAt } = useBlocking()
  const clock = Math.max(useNow(needsClock(panel.data, current)), answeredAt)
  if (panel.data === null) {
    return panel.problem ? <Failure problem={panel.problem} {...retry} /> : <Loading rows={1} className="h-14" />
  }
  const problems = lineProblems(panel.data, clock, current)
  const look = LOOK[healthLevel(problems)]
  const Icon = look.icon
  const running = panel.data.info ? runningPhrase(panel.data.info, panel.data.readAt) : null

  return (
    <section className={cn("flex items-start gap-3 rounded-lg border p-4", look.border)}>
      <Icon aria-hidden="true" className={cn("mt-0.5 size-5 shrink-0", look.text)} />
      <div className="flex min-w-0 flex-col gap-2">
        {problems.length === 0 ? (
          <p className="font-medium">{t("overview.health.normal")}</p>
        ) : (
          <ul className="flex flex-col gap-1">
            {problems.map((problem, index) => (
              <li key={`${problem.key}-${index}`} className="break-words">
                {problem.href ? (
                  <NavLink to={problem.href} className="underline underline-offset-4">
                    {t(problem.key, problem.values)}
                  </NavLink>
                ) : (
                  t(problem.key, problem.values)
                )}
                {/* The words of the server, such as why a certificate failed. */}
                {problem.detail ? <span className="text-muted-foreground block text-sm">{problem.detail}</span> : null}
              </li>
            ))}
          </ul>
        )}
        {running ? <p className="text-muted-foreground text-sm">{t(running.key, running.values)}</p> : null}
      </div>
    </section>
  )
}
