import { useQuery } from "@tanstack/react-query"
import { useSearch } from "@tanstack/react-router"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { type Retry } from "@/components/feedback/states"
import { Cards } from "@/features/overview/cards"
import { DevicesChart } from "@/features/overview/devices-chart"
import { Donut } from "@/features/overview/donut"
import { HealthStatus } from "@/features/overview/health-status"
import { QueriesChart } from "@/features/overview/queries-chart"
import { BlockedTable, TopTable } from "@/features/overview/top-table"
import { WaitingPanel } from "@/features/overview/waiting-panel"
import { NavLink } from "@/components/nav/link"
import { PollBar } from "@/components/polling/poll-bar"
import { useApi } from "@/contexts/api"
import { RangeControl } from "@/components/polling/range-control"
import { usePolling } from "@/hooks/use-polling"
import { sourcesQuery } from "@/lib/api/blocklists"
import { devicesQuery } from "@/lib/api/devices"
import { healthQuery } from "@/lib/api/health"
import { infoQuery } from "@/lib/api/info"
import { probeView } from "@/lib/api/capabilities"
import { keys } from "@/lib/api/keys"
import { latencyPanel, rulesCard } from "@/features/overview/card-data"
import { deviceNames } from "@/features/overview/device-names"
import { deviceSeries } from "@/features/overview/device-series"
import {
  CODES_DONUT,
  codesDonut,
  howAnswered,
  SOURCE_LOOKS,
  TRANSPORT_DONUT,
  transportsDonut,
  TYPES_DONUT,
  typesDonut,
} from "@/features/overview/donuts"
import type { HealthRead } from "@/features/overview/health"
import { blockedListNotes, listNotes } from "@/features/overview/names-reach"
import {
  hourlyQuery,
  latencyQuery,
  topBlockedQuery,
  type TopBlockedRead,
  topQuery,
  type TopRead,
} from "@/features/overview/reads"
import { logHref } from "@/lib/polling/log-filters"
import { OVERVIEW_RANGES, overviewHref, type OverviewRange, parseRange } from "@/lib/polling/overview-range"
import { chartBehind, hourlySeries } from "@/features/overview/series"
import { PANEL_PROBES, panelReady } from "@/features/overview/waiting"
import { blockedRows, topRows } from "@/lib/top-rows"
import { type Panel, panelOf, pollFailure } from "@/lib/polling/panel"

// The overview: the title with the status icon, the range control, the poll
// bar, the cards, the chart, the top lists and the four donuts, two to a row
// on a wide screen. The design is in
// docs/02-monitor/02-overview.md.
export function Overview() {
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <RangedOverview />
    </div>
  )
}

// Reads the range from `?range=`. A new range mounts a new poll, and the
// queries of the range have the range in their key, so the answer of the old
// range never fills the new one. The range
// control goes to the panels, so it shares one row with the poll bar.
function RangedOverview() {
  const { t } = useTranslation()
  const range = parseRange(useSearch({ from: "/dashboard/" }).range)
  const control = (
    <RangeControl
      label={t("overview.range.label")}
      ranges={OVERVIEW_RANGES}
      current={range}
      target={overviewHref}
      text={(each) => t(`overview.range.${each}`)}
    />
  )
  return <OverviewPanels key={range} range={range} control={control} />
}

// The rows of a top list, from the ranks of its answer, and the read for the
// note of its reach. The function is the same at each render, so `select`
// runs again only for a new answer.
const viewOf = (read: TopRead) => ({ rows: topRows(read.ranks), read })
const blockedViewOf = (read: TopBlockedRead) => ({ rows: blockedRows(read.names), read })

// Each route is a query, and each poll reads them all again in parallel.
// Each query fills its own panel, so a failed route fails only its panel.
// The rows of the top lists come from `select`, so they change only with a
// new answer. The top blocked names wait for the route of their panel, and a
// poll does not read a query that waits. The devices of clients.toml name
// the addresses of the top devices once their read arrives. Their read has no
// panel, so a failure fails no panel. A failed first read leaves the
// addresses, and a later failed read keeps the names of the last read.
function OverviewPanels({ range, control }: { range: OverviewRange; control: React.ReactNode }) {
  const healthRead = useQuery(healthQuery())
  const info = useQuery(infoQuery())
  const hourly = useQuery(hourlyQuery(range))
  const sources = useQuery(sourcesQuery())
  const names = useQuery({ ...topQuery("names", range), select: viewOf })
  const devices = useQuery({ ...topQuery("devices", range), select: viewOf })
  const policy = useQuery(devicesQuery()).data
  const named = useMemo(() => (policy ? deviceNames(policy) : null), [policy])
  const api = useApi()
  const blocked = useQuery({
    ...topBlockedQuery(range),
    enabled: panelReady(api, "topBlocked"),
    select: blockedViewOf,
  })
  const latencyRead = useQuery({
    ...latencyQuery(range),
    enabled: panelReady(api, "latency"),
  })
  const polling = usePolling({
    keys: [
      keys.health,
      keys.info,
      keys.hourly(range),
      keys.latency(range),
      keys.blockingSources,
      keys.top("names", range),
      keys.top("devices", range),
      keys.topBlocked(range),
      keys.settings("clients"),
    ],
  })

  // The panel keeps the answer, not the problems. The status icon builds
  // them at each render, with the switch of the top bar (ADR-020). The query
  // of the info keeps its last answer after a failed read, so a short failure
  // does not hide a restart that still waits.
  const health: Panel<HealthRead> = panelOf({
    data: healthRead.data && { health: healthRead.data, readAt: healthRead.dataUpdatedAt, info: info.data ?? null },
    error: healthRead.error,
  })
  const hoursData = hourly.data
  const hours = panelOf({ data: hoursData?.hours, error: hourly.error })
  const points = useMemo(() => hoursData && hourlySeries(hoursData.hours, hoursData.from, hoursData.to), [hoursData])
  const devicePoints = useMemo(
    () => hoursData && deviceSeries(hoursData.hours, hoursData.from, hoursData.to),
    [hoursData],
  )
  const types = useMemo(() => hoursData && typesDonut(hoursData.hours), [hoursData])
  const codes = useMemo(() => hoursData && codesDonut(hoursData.hours), [hoursData])
  const transports = useMemo(() => hoursData && transportsDonut(hoursData.hours), [hoursData])
  const latencyBehind = latencyRead.data?.behind === true
  const behind = useMemo(
    () => (hoursData ? chartBehind(hoursData.hours, hoursData.from, hoursData.to, latencyBehind) : null),
    [hoursData, latencyBehind],
  )
  const series = panelOf({ data: points, error: hourly.error })
  const activeDevices = panelOf({ data: devicePoints, error: hourly.error })
  const rules = rulesCard(sources)
  const latency = latencyPanel(
    probeView(api, PANEL_PROBES.latency),
    panelOf({ data: latencyRead.data, error: latencyRead.error }),
  )
  const topNames = panelOf({ data: names.data?.rows, error: names.error })
  const topDevices = panelOf({ data: devices.data?.rows, error: devices.error })
  const topBlocked = panelOf({ data: blocked.data?.rows, error: blocked.error })
  const retry: Retry = { onRetry: polling.readNow, busy: polling.reading }
  const { t } = useTranslation()
  // The donut of "How answered", from the probe of the sources (`howAnswered`).
  const answerView = probeView(api, PANEL_PROBES.answerParts)
  const how = useMemo(() => howAnswered(answerView, hoursData?.hours), [answerView, hoursData])
  const howNote = how.kind === "loading" || how.note === null ? undefined : t(how.note.key, how.note.values)
  // Where the line counts every failure, it links to the query log with the result Failed over
  // the same choice of range. The log can hold fewer rows, as the design says.
  const failedLink =
    how.kind === "sources" && how.failedLink ? (
      <NavLink
        {...logHref({ range, device: null, result: "failed" })}
        className="self-start text-sm underline underline-offset-4"
      >
        {t("overview.parts.showFailed")}
      </NavLink>
    ) : undefined

  return (
    <>
      {/* The status icon of the health sits beside the title (ADR-056). */}
      <div className="flex items-center gap-2">
        <h1 className="text-2xl font-semibold">{t("nav.overview")}</h1>
        <HealthStatus panel={health} retry={retry} />
      </div>
      {/* One row on a wide screen: the range at the left, the poll bar at
          the right. On a narrow screen, the poll bar goes under the range. */}
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        {control}
        <PollBar
          polling={polling}
          failure={pollFailure([health, hours, latency, rules, topNames, topDevices, topBlocked])}
        />
      </div>
      <Cards hours={hours} latency={latency} rules={rules} range={range} retry={retry} />
      <QueriesChart panel={series} range={range} behind={behind} retry={retry} />
      <WaitingPanel title={t("overview.devices")} panel="devicesPerHour">
        <DevicesChart panel={activeDevices} range={range} retry={retry} />
      </WaitingPanel>
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <TopTable
          title={t("overview.top.names")}
          list="names"
          panel={topNames}
          notes={listNotes(names.data?.read, hoursData?.hours, range)}
          range={range}
          retry={retry}
        />
        <WaitingPanel title={t("overview.top.blocked")} panel="topBlocked">
          <BlockedTable
            panel={topBlocked}
            notes={blockedListNotes(blocked.data?.read, hoursData?.hours, range)}
            retry={retry}
          />
        </WaitingPanel>
        <TopTable
          title={t("overview.top.devices")}
          list="devices"
          deviceNames={named}
          panel={topDevices}
          notes={listNotes(devices.data?.read, hoursData?.hours, range)}
          range={range}
          retry={retry}
        />
      </div>
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {how.kind === "chart" ? (
          <Donut
            title={t("overview.donut.answered")}
            panel={panelOf({ data: how.donut, error: hourly.error })}
            looks={how.looks}
            note={howNote}
            retry={retry}
          />
        ) : (
          // While the OpenAPI document loads, the donut has no data, so it shows its gray bars.
          <Donut
            title={t("overview.donut.answered")}
            panel={panelOf({
              data: how.kind === "sources" ? how.donut : undefined,
              error: how.kind === "sources" ? hourly.error : null,
            })}
            looks={SOURCE_LOOKS}
            missingKey={how.kind === "sources" ? how.missingKey : undefined}
            note={howNote}
            link={failedLink}
            retry={retry}
          />
        )}
        <WaitingPanel title={t("overview.qtypes")} panel="recordTypes">
          <Donut
            title={t("overview.qtypes")}
            panel={panelOf({ data: types, error: hourly.error })}
            {...TYPES_DONUT}
            retry={retry}
          />
        </WaitingPanel>
        <WaitingPanel title={t("overview.rcodes")} panel="responseCodes">
          <Donut
            title={t("overview.rcodes")}
            panel={panelOf({ data: codes, error: hourly.error })}
            {...CODES_DONUT}
            retry={retry}
          />
        </WaitingPanel>
        <WaitingPanel title={t("overview.transports")} panel="transports">
          <Donut
            title={t("overview.transports")}
            panel={panelOf({ data: transports, error: hourly.error })}
            {...TRANSPORT_DONUT}
            retry={retry}
          />
        </WaitingPanel>
      </div>
    </>
  )
}
