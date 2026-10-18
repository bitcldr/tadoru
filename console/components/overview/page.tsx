"use client"

import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { Suspense, useCallback, useState } from "react"
import { useTranslation } from "react-i18next"

import { Loading } from "@/components/feedback/states"
import { Cards, type ReadRules } from "@/components/overview/cards"
import { HealthLine } from "@/components/overview/health-line"
import { QueriesChart } from "@/components/overview/queries-chart"
import { WaitingPanel } from "@/components/overview/waiting-panel"
import { PollBar } from "@/components/polling/poll-bar"
import { buttonVariants } from "@/components/ui/button"
import { usePolling } from "@/hooks/use-polling"
import { readBlocklists } from "@/lib/api/blocklists"
import { readHealth } from "@/lib/api/health"
import { type Hour, readHourly } from "@/lib/api/stats"
import { rulesCard } from "@/lib/overview/cards"
import { healthProblems, type HealthProblem } from "@/lib/overview/health"
import { OVERVIEW_RANGES, type OverviewRange, parseRange, rangeOf } from "@/lib/overview/range"
import { hourlySeries, type SeriesPoint } from "@/lib/overview/series"
import { EMPTY_PANEL, nextPanel, type Panel, pollFailure } from "@/lib/polling/panel"

// The overview: the range control, the poll bar, the health line, the cards
// and the chart. The design is in docs/02-monitor/02-overview.md.
export function Overview() {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <h1 className="text-2xl font-semibold">{t("nav.overview")}</h1>
      {/* The static export needs a Suspense boundary around useSearchParams. */}
      <Suspense fallback={<Loading rows={3} className="h-14" />}>
        <RangedOverview />
      </Suspense>
    </div>
  )
}

// Reads the range from `?range=`. A new range mounts a new poll, so the read
// of the old range stops, and its answer never fills the new one.
function RangedOverview() {
  const range = parseRange(useSearchParams().get("range"))
  return (
    <>
      <RangeControl current={range} />
      <OverviewPanels key={range} range={range} />
    </>
  )
}

function RangeControl({ current }: { current: OverviewRange }) {
  const { t } = useTranslation()
  return (
    <div role="group" aria-label={t("overview.range.label")} className="flex flex-wrap gap-1">
      {OVERVIEW_RANGES.map((range) => (
        <Link
          key={range}
          href={{ pathname: "/", query: { range } }}
          aria-current={range === current ? "true" : undefined}
          className={buttonVariants({ variant: range === current ? "secondary" : "ghost", size: "sm" })}
        >
          {t(`overview.range.${range}`)}
        </Link>
      ))}
    </div>
  )
}

// One poll cycle reads every route of the panels in parallel. Each route
// fills its own panel, so a failed route fails only its panel.
function OverviewPanels({ range }: { range: OverviewRange }) {
  const [health, setHealth] = useState<Panel<HealthProblem[]>>(EMPTY_PANEL)
  const [hours, setHours] = useState<Panel<Hour[]>>(EMPTY_PANEL)
  const [series, setSeries] = useState<Panel<SeriesPoint[]>>(EMPTY_PANEL)
  const [rules, setRules] = useState<Panel<ReadRules>>(EMPTY_PANEL)

  const read = useCallback(
    async (signal: AbortSignal) => {
      const now = Date.now()
      const span = rangeOf(range, now)
      const [healthResult, hoursResult, sourcesResult] = await Promise.all([
        readHealth(signal),
        readHourly(span, signal),
        readBlocklists(signal),
      ])
      // A stopped read gives a problem of its own. The page has closed or
      // moved to another range, so the answer is dropped.
      if (signal.aborted) return
      setHealth((panel) =>
        nextPanel(panel, healthResult.ok ? { ok: true, data: healthProblems(healthResult.data, now) } : healthResult),
      )
      setHours((panel) => nextPanel(panel, hoursResult))
      setSeries((panel) =>
        nextPanel(
          panel,
          hoursResult.ok ? { ok: true, data: hourlySeries(hoursResult.data, span.from, span.to) } : hoursResult,
        ),
      )
      const card = rulesCard(sourcesResult)
      setRules((panel) =>
        nextPanel(panel, card.kind === "failed" ? { ok: false, problem: card.problem } : { ok: true, data: card }),
      )
    },
    [range],
  )
  const polling = usePolling(read)
  const { t } = useTranslation()

  return (
    <>
      <PollBar polling={polling} failure={pollFailure([health, hours, rules])} />
      <HealthLine panel={health} onRetry={polling.readNow} />
      <Cards hours={hours} rules={rules} />
      <QueriesChart panel={series} range={range} />
      <WaitingPanel title={t("overview.devices")} probe="devicesPerHour" />
    </>
  )
}
