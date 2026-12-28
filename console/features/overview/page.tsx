import { useQuery } from "@tanstack/react-query"
import { useSearch } from "@tanstack/react-router"
import { useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { Page, PageHeader } from "@/components/shell/page-header"
import { type Retry } from "@/components/feedback/states"
import { Cards } from "@/features/overview/cards"
import { DevicesChart } from "@/features/overview/devices-chart"
import { Donut } from "@/features/overview/donut"
import { FewCodes } from "@/features/overview/few-codes"
import { HealthProblems, HealthStatus } from "@/features/overview/health-status"
import { NextSteps } from "@/features/overview/next-steps"
import { QueriesChart } from "@/features/overview/queries-chart"
import { BlockedTable, TopTable } from "@/features/overview/top-table"
import { UpstreamsTable } from "@/features/overview/upstreams-table"
import { NavLink } from "@/components/nav/link"
import { PollBar } from "@/components/polling/poll-bar"
import { RangeControl } from "@/components/polling/range-control"
import { useSession } from "@/contexts/session"
import { useInfo } from "@/hooks/use-info"
import { usePolling } from "@/hooks/use-polling"
import { sourcesQuery } from "@/lib/api/blocklists"
import { devicesQuery } from "@/lib/api/devices"
import { healthQuery } from "@/lib/api/health"
import { zonesQuery } from "@/lib/api/zones"
import { NO_HEALTH_PROBLEM_TYPE } from "@/lib/api/problem"
import { keys } from "@/lib/api/keys"
import { latencyPanel, rulesCard } from "@/features/overview/card-data"
import { deviceNames } from "@/features/overview/device-names"
import { deviceSeries } from "@/features/overview/device-series"
import {
  CODES_DONUT,
  codesDonut,
  howAnswered,
  SOURCES_DONUT,
  TRANSPORT_DONUT,
  transportsDonut,
  TYPES_DONUT,
  typesDonut,
} from "@/features/overview/donuts"
import type { HealthRead } from "@/features/overview/health"
import { blockedListNotes, listNotes, listSample } from "@/features/overview/names-reach"
import {
  hourlyQuery,
  latencyQuery,
  topBlockedQuery,
  type TopBlockedRead,
  topQuery,
  type TopRead,
  upstreamsQuery,
} from "@/features/overview/reads"
import { logHref } from "@/lib/polling/log-filters"
import { OVERVIEW_RANGES, overviewHref, type OverviewRange, parseRange } from "@/lib/polling/overview-range"
import { chartBehind, hasQueries, hourlySeries } from "@/features/overview/series"
import { upstreamsPanel } from "@/features/overview/upstream-rows"
import { can } from "@/lib/session/rights"
import { fewCodes } from "@/lib/session/store"
import { blockedRows, topRows } from "@/lib/top-rows"
import { type Panel, panelOf, pollFailure } from "@/lib/polling/panel"

// The overview: the title with the status icon, the range control, the poll
// bar, the cards, the charts, the upstream servers, the top lists and the
// four donuts, two to a row on a wide screen. A part that the account cannot
// read is not there, and its read does not go out.
export function Overview() {
  return (
    <Page>
      <RangedOverview />
    </Page>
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
// new answer. The devices of clients.toml name
// the addresses of the top devices once their read arrives. Their read has no
// panel, so a failure fails no panel. A failed first read leaves the
// addresses, and a later failed read keeps the names of the last read.
// The health and the info need the right to view the node, the blocklists the one of blocking, and the
// names of the devices the one of the devices. All other reads need the one of the query log.
function OverviewPanels({ range, control }: { range: OverviewRange; control: React.ReactNode }) {
  const session = useSession()
  const node = can(session, "node", "view")
  const queries = can(session, "queries", "view")
  const blocking = can(session, "blocking", "view")
  const healthRead = useQuery({ ...healthQuery(), enabled: node })
  // Only the list of the zones says if a name that gives no answer has a zone that is turned off.
  const withheld = (healthRead.data?.withheld_names ?? []).length > 0
  const zonesRead = useQuery({ ...zonesQuery(), enabled: node && withheld && can(session, "zones", "view") })
  const info = useInfo()
  const hourly = useQuery({ ...hourlyQuery(range), enabled: queries })
  const sources = useQuery({ ...sourcesQuery(), enabled: blocking })
  const names = useQuery({ ...topQuery("names", range), enabled: queries, select: viewOf })
  const devices = useQuery({ ...topQuery("devices", range), enabled: queries, select: viewOf })
  const policy = useQuery({ ...devicesQuery(), enabled: queries && can(session, "clients", "view") }).data
  const named = useMemo(() => (policy ? deviceNames(policy) : null), [policy])
  const blocked = useQuery({ ...topBlockedQuery(range), enabled: queries, select: blockedViewOf })
  const latencyRead = useQuery({ ...latencyQuery(range), enabled: queries })
  const upstreamsRead = useQuery({ ...upstreamsQuery(), enabled: queries })
  const polling = usePolling({
    keys: [
      keys.health,
      keys.zones,
      keys.info,
      keys.hourly(range),
      keys.latency(range),
      keys.blockingSources,
      keys.top("names", range),
      keys.top("devices", range),
      keys.topBlocked(range),
      keys.upstreams,
      keys.settings("clients"),
    ],
  })

  // The panel keeps the answer, not the problems. The status icon builds
  // them at each render, with the switch of the top bar. The query
  // of the info keeps its last answer after a failed read, so a short failure
  // does not hide a restart that still waits.
  // An account that lost the right to read the health keeps no report of before, which says nothing
  // about the server of now.
  const noReport = healthRead.error?.type === NO_HEALTH_PROBLEM_TYPE
  const health: Panel<HealthRead> = panelOf({
    data: noReport
      ? undefined
      : healthRead.data && {
          health: healthRead.data,
          readAt: healthRead.dataUpdatedAt,
          info: info.data ?? null,
          // A list from before a failed read can be old, so it says nothing.
          zones: zonesRead.error ? null : (zonesRead.data?.data ?? null),
        },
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
  const latency = latencyPanel(panelOf({ data: latencyRead.data, error: latencyRead.error }))
  const { data: report, error: upstreamsError, dataUpdatedAt: reportAt } = upstreamsRead
  const upstreams = useMemo(
    () => upstreamsPanel(panelOf({ data: report, error: upstreamsError }), reportAt),
    [report, upstreamsError, reportAt],
  )
  const topNames = panelOf({ data: names.data?.rows, error: names.error })
  const topDevices = panelOf({ data: devices.data?.rows, error: devices.error })
  const topBlocked = panelOf({ data: blocked.data?.rows, error: blocked.error })
  // The panels that the page shows. A read whose right went away keeps its last failure, and says nothing here.
  const shown: Panel<unknown>[] = [
    ...(node ? [health] : []),
    ...(queries ? [hours, latency, upstreams, topNames, topDevices, topBlocked] : []),
    ...(blocking ? [rules] : []),
  ]
  const retry: Retry = { onRetry: polling.readNow, busy: polling.reading }
  const { t } = useTranslation()
  const [detailsOpen, setDetailsOpen] = useState(false)
  // The donut of "How answered", by source (`howAnswered`).
  const how = useMemo(() => howAnswered(hoursData?.hours), [hoursData])
  const howNote = how.note === null ? undefined : t(how.note.key, how.note.values)
  // Where the line counts every failure, it links to the query log with the result Failed over
  // the same choice of range. The log can hold fewer rows than the line counts.
  const failedLink = how.failedLink ? (
    <NavLink
      {...logHref({ range, device: null, result: "failed" })}
      className="self-start text-sm underline underline-offset-4"
    >
      {t("overview.parts.showFailed")}
    </NavLink>
  ) : undefined

  return (
    <>
      {/* The status icon of the health sits beside the title. */}
      <PageHeader
        title={t("nav.overview")}
        mark={
          node ? (
            <HealthStatus panel={health} retry={retry} open={detailsOpen} onOpenChange={setDetailsOpen} />
          ) : undefined
        }
        about={t("overview.intro")}
      />
      {node ? <HealthProblems panel={health} retry={retry} onDetails={() => setDetailsOpen(true)} /> : null}
      <FewCodes left={fewCodes(session)} />
      {queries && points && !hasQueries(points) ? <NextSteps noLists={sources.data?.length === 0} /> : null}
      {/* One row on a wide screen: the range at the left, the poll bar at
          the right. On a narrow screen, the poll bar goes under the range. */}
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        {queries ? control : null}
        <PollBar polling={polling} failure={pollFailure(shown)} />
      </div>
      <Cards
        hours={queries ? hours : null}
        latency={queries ? latency : null}
        rules={blocking ? rules : null}
        range={range}
        retry={retry}
      />
      {queries ? (
        <>
          <QueriesChart panel={series} range={range} behind={behind} retry={retry} />
          <DevicesChart panel={activeDevices} range={range} retry={retry} />
          <UpstreamsTable panel={upstreams} retry={retry} />
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
            <TopTable
              title={t("overview.top.names")}
              list="names"
              panel={topNames}
              notes={listNotes(names.data?.read, hoursData?.hours, range)}
              sample={listSample(names.data?.read)}
              range={range}
              retry={retry}
            />
            <BlockedTable
              panel={topBlocked}
              notes={blockedListNotes(blocked.data?.read, hoursData?.hours, range)}
              sample={listSample(blocked.data?.read)}
              retry={retry}
            />
            <TopTable
              title={t("overview.top.devices")}
              list="devices"
              deviceNames={named}
              panel={topDevices}
              notes={listNotes(devices.data?.read, hoursData?.hours, range)}
              sample={listSample(devices.data?.read)}
              range={range}
              retry={retry}
            />
          </div>
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
            <Donut
              title={t("overview.donut.answered")}
              panel={panelOf({ data: how.donut, error: hourly.error })}
              {...SOURCES_DONUT}
              note={howNote}
              link={failedLink}
              retry={retry}
            />
            <Donut
              title={t("overview.qtypes")}
              panel={panelOf({ data: types, error: hourly.error })}
              {...TYPES_DONUT}
              retry={retry}
            />
            <Donut
              title={t("overview.rcodes")}
              panel={panelOf({ data: codes, error: hourly.error })}
              {...CODES_DONUT}
              retry={retry}
            />
            <Donut
              title={t("overview.transports")}
              panel={panelOf({ data: transports, error: hourly.error })}
              {...TRANSPORT_DONUT}
              retry={retry}
            />
          </div>
        </>
      ) : null}
    </>
  )
}
