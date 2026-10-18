"use client"

import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { Suspense, useCallback, useState } from "react"
import { useTranslation } from "react-i18next"

import { Loading, type Retry } from "@/components/feedback/states"
import { Cards } from "@/components/overview/cards"
import { Donut } from "@/components/overview/donut"
import { HealthLine } from "@/components/overview/health-line"
import { QueriesChart } from "@/components/overview/queries-chart"
import { TopTable } from "@/components/overview/top-table"
import { WaitingPanel } from "@/components/overview/waiting-panel"
import { PollBar } from "@/components/polling/poll-bar"
import { buttonVariants } from "@/components/ui/button"
import { useApi } from "@/contexts/api"
import { usePolling } from "@/hooks/use-polling"
import { readBlocklists } from "@/lib/api/blocklists"
import { probeView } from "@/lib/api/capabilities"
import { readHealth } from "@/lib/api/health"
import { type Hour, readHourly, readTop } from "@/lib/api/stats"
import { rulesCard } from "@/lib/overview/cards"
import { answeredParts, type DonutPart } from "@/lib/overview/donuts"
import { healthProblems, type HealthProblem } from "@/lib/overview/health"
import { OVERVIEW_RANGES, type OverviewRange, parseRange, rangeOf } from "@/lib/overview/range"
import { hourlySeries, type SeriesKey, type SeriesPoint } from "@/lib/overview/series"
import { type TopRow, topRows } from "@/lib/overview/top"
import { PANEL_PROBES } from "@/lib/overview/waiting"
import { EMPTY_PANEL, nextPanel, type Panel, pollFailure } from "@/lib/polling/panel"

// The rows that a top list shows. The server sends no more than this.
const TOP_LIMIT = 10

// The overview: the range control, the poll bar, the health line, the cards,
// the chart, the top lists and the donuts. The design is in
// docs/02-monitor/02-overview.md.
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
  const [rules, setRules] = useState<Panel<number | "none">>(EMPTY_PANEL)
  const [topNames, setTopNames] = useState<Panel<TopRow[]>>(EMPTY_PANEL)
  const [topDevices, setTopDevices] = useState<Panel<TopRow[]>>(EMPTY_PANEL)
  const [answered, setAnswered] = useState<Panel<DonutPart<SeriesKey>[]>>(EMPTY_PANEL)

  const read = useCallback(
    async (signal: AbortSignal) => {
      const now = Date.now()
      const span = rangeOf(range, now)
      const [healthResult, hoursResult, sourcesResult, namesResult, devicesResult] = await Promise.all([
        readHealth(signal),
        readHourly(span, signal),
        readBlocklists(signal),
        readTop({ list: "names", ...span, limit: TOP_LIMIT }, signal),
        readTop({ list: "devices", ...span, limit: TOP_LIMIT }, signal),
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
      setAnswered((panel) =>
        nextPanel(panel, hoursResult.ok ? { ok: true, data: answeredParts(hoursResult.data) } : hoursResult),
      )
      setTopNames((panel) =>
        nextPanel(panel, namesResult.ok ? { ok: true, data: topRows(namesResult.data) } : namesResult),
      )
      setTopDevices((panel) =>
        nextPanel(panel, devicesResult.ok ? { ok: true, data: topRows(devicesResult.data) } : devicesResult),
      )
      setRules((panel) => nextPanel(panel, rulesCard(sourcesResult)))
    },
    [range],
  )
  const polling = usePolling(read)
  const retry: Retry = { onRetry: polling.readNow, busy: polling.reading }
  const { t } = useTranslation()
  // The server cannot split "How answered" into its sources yet. The line
  // that says so goes once the server has the field.
  const partsWait = probeView(useApi(), PANEL_PROBES.answerParts) === "waiting"

  return (
    <>
      <PollBar polling={polling} failure={pollFailure([health, hours, rules, topNames, topDevices])} />
      <HealthLine panel={health} retry={retry} />
      <Cards hours={hours} rules={rules} range={range} retry={retry} />
      <QueriesChart panel={series} range={range} retry={retry} />
      <WaitingPanel title={t("overview.devices")} probe="devicesPerHour" />
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <TopTable title={t("overview.top.names")} list="names" panel={topNames} range={range} retry={retry} />
        <WaitingPanel title={t("overview.top.blocked")} probe="topBlocked" />
        <TopTable title={t("overview.top.devices")} list="devices" panel={topDevices} range={range} retry={retry} />
      </div>
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <Donut
          title={t("overview.donut.answered")}
          panel={answered}
          note={partsWait ? t("overview.donut.waitingParts") : undefined}
          retry={retry}
        />
        <WaitingPanel title={t("overview.qtypes")} probe="recordTypes" />
        <WaitingPanel title={t("overview.transports")} probe="transports" />
      </div>
    </>
  )
}
