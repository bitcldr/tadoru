"use client"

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
import { RangeControl } from "@/components/polling/range-control"
import { useApi } from "@/contexts/api"
import { usePolling } from "@/hooks/use-polling"
import { readBlocklists } from "@/lib/api/blocklists"
import { probeView } from "@/lib/api/capabilities"
import { readHealth } from "@/lib/api/health"
import { readInfo } from "@/lib/api/info"
import { type Hour, readHourly, readTop } from "@/lib/api/stats"
import { rulesCard } from "@/lib/overview/cards"
import { answeredParts, type DonutPart } from "@/lib/overview/donuts"
import type { HealthRead } from "@/lib/overview/health"
import { OVERVIEW_RANGES, type OverviewRange, parseRange, rangeOf } from "@/lib/overview/range"
import { hourlySeries, type SeriesKey, type SeriesPoint } from "@/lib/overview/series"
import { type TopRow, topRows } from "@/lib/overview/top"
import { PANEL_PROBES } from "@/lib/overview/waiting"
import { EMPTY_PANEL, mapOutcome, nextPanel, type Panel, pollFailure } from "@/lib/polling/panel"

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
// of the old range stops, and its answer never fills the new one. The range
// control goes to the panels, so it shares one row with the poll bar.
function RangedOverview() {
  const { t } = useTranslation()
  const range = parseRange(useSearchParams().get("range"))
  const control = (
    <RangeControl
      label={t("overview.range.label")}
      ranges={OVERVIEW_RANGES}
      current={range}
      href={(each) => ({ pathname: "/", query: { range: each } })}
      text={(each) => t(`overview.range.${each}`)}
    />
  )
  return <OverviewPanels key={range} range={range} control={control} />
}

// One poll cycle reads every route of the panels in parallel. Each route
// fills its own panel, so a failed route fails only its panel.
function OverviewPanels({ range, control }: { range: OverviewRange; control: React.ReactNode }) {
  const [health, setHealth] = useState<Panel<HealthRead>>(EMPTY_PANEL)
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
      const [healthResult, infoResult, hoursResult, sourcesResult, namesResult, devicesResult] = await Promise.all([
        readHealth(signal),
        readInfo(signal),
        readHourly(span, signal),
        readBlocklists(signal),
        readTop({ list: "names", ...span, limit: TOP_LIMIT }, signal),
        readTop({ list: "devices", ...span, limit: TOP_LIMIT }, signal),
      ])
      // A stopped read gives a problem of its own. The page has closed or
      // moved to another range, so the answer is dropped.
      if (signal.aborted) return
      // The panel keeps the answer, not the problems. The health line builds
      // them at each render, with the switch of the top bar (ADR-020). A
      // failed read of the info keeps the info of the read before, so a
      // short failure does not hide a restart that still waits.
      setHealth((panel) =>
        nextPanel(
          panel,
          mapOutcome(healthResult, (health) => ({
            health,
            readAt: now,
            info: infoResult.ok ? infoResult.data : (panel.data?.info ?? null),
          })),
        ),
      )
      setHours((panel) => nextPanel(panel, hoursResult))
      setSeries((panel) =>
        nextPanel(
          panel,
          mapOutcome(hoursResult, (data) => hourlySeries(data, span.from, span.to)),
        ),
      )
      setAnswered((panel) => nextPanel(panel, mapOutcome(hoursResult, answeredParts)))
      setTopNames((panel) => nextPanel(panel, mapOutcome(namesResult, topRows)))
      setTopDevices((panel) => nextPanel(panel, mapOutcome(devicesResult, topRows)))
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
      {/* One row on a wide screen: the range at the left, the poll bar at
          the right. On a narrow screen, the poll bar goes under the range. */}
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        {control}
        <PollBar polling={polling} failure={pollFailure([health, hours, rules, topNames, topDevices])} />
      </div>
      <HealthLine panel={health} retry={retry} />
      <Cards hours={hours} rules={rules} range={range} retry={retry} />
      <QueriesChart panel={series} range={range} retry={retry} />
      <WaitingPanel title={t("overview.devices")} panel="devicesPerHour" />
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <TopTable title={t("overview.top.names")} list="names" panel={topNames} range={range} retry={retry} />
        <WaitingPanel title={t("overview.top.blocked")} panel="topBlocked" />
        <TopTable title={t("overview.top.devices")} list="devices" panel={topDevices} range={range} retry={retry} />
      </div>
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <Donut
          title={t("overview.donut.answered")}
          panel={answered}
          note={partsWait ? t("overview.donut.waitingParts") : undefined}
          retry={retry}
        />
        <WaitingPanel title={t("overview.qtypes")} panel="recordTypes" />
        <WaitingPanel title={t("overview.transports")} panel="transports" />
      </div>
    </>
  )
}
