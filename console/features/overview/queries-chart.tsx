import { Trans, useTranslation } from "react-i18next"
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts"

import { PanelSection, PanelState, type Retry } from "@/components/feedback/states"
import { hourTime } from "@/features/overview/card-data"
import { formatCount, formatHourOfDate } from "@/lib/format"
import type { OverviewRange } from "@/lib/polling/overview-range"
import {
  type ChartBehind,
  hasQueries,
  queriesSummary,
  SERIES,
  type SeriesPoint,
  timeAxis,
  Y_AXIS_WIDTH,
} from "@/features/overview/series"
import type { Panel } from "@/lib/polling/panel"

type QueriesChartProps = {
  panel: Panel<SeriesPoint[]>
  range: OverviewRange
  // Whether the counts can be a few minutes behind the query log, and from which hour, or null.
  behind: ChartBehind | null
  // Reads again after a failed first read.
  retry: Retry
}

// "Queries per hour, by answer": stacked bars with one axis, and a legend
// with words, so a color is never alone. Recharts writes style attributes,
// which the content security policy refuses in the HTML (ADR-017). So the
// chart draws only in the browser, after its data arrives. The prerendered
// page holds the gray bars of the loading state. The chart has the title of
// its panel as its name, and a line for a screen reader sums it up. A gray
// note under the bars, or under the line of an empty range, says that the
// counts can be a few minutes behind the query log, and names the hour from
// which they can be where the hours say so. Its time does not wrap.
export function QueriesChart({ panel, range, behind, retry }: QueriesChartProps) {
  const { t } = useTranslation()
  const title = t("overview.chart.title")
  return (
    <PanelSection title={title} aside={<Legend />} className="gap-3">
      <PanelState
        panel={panel}
        retry={retry}
        loadingClass="h-64"
        empty={{ when: (points) => !hasQueries(points), text: t("overview.noQueries") }}
      >
        {(points) => (
          <>
            <p className="sr-only">
              {queriesSummary(points, range)
                .map((phrase) => t(phrase.key, phrase.values))
                .join(" ")}
            </p>
            <Bars points={points} range={range} title={title} />
          </>
        )}
      </PanelState>
      {panel.data !== null && behind !== null ? <BehindNote behind={behind} range={range} /> : null}
    </PanelSection>
  )
}

function BehindNote({ behind, range }: { behind: ChartBehind; range: OverviewRange }) {
  const { t } = useTranslation()
  if (behind.kind === "newest")
    return <p className="text-muted-foreground text-sm">{t("overview.chart.behindNewest")}</p>
  return (
    <p className="text-muted-foreground text-sm tabular-nums">
      <Trans
        i18nKey="overview.chart.behind"
        values={{ time: hourTime(behind.hour, range) }}
        components={{ time: <span className="whitespace-nowrap" /> }}
      />
    </p>
  )
}

function Legend() {
  const { t } = useTranslation()
  return (
    <ul className="text-muted-foreground flex flex-wrap gap-x-4 gap-y-1 text-sm">
      {SERIES.map(({ key, label, swatch }) => (
        <li key={key} className="flex items-center gap-1.5">
          <span aria-hidden="true" className={`size-3 rounded-sm ${swatch}`} />
          {t(label)}
        </li>
      ))}
    </ul>
  )
}

function Bars({ points, range, title }: { points: SeriesPoint[]; range: OverviewRange; title: string }) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  // A thin line of the page color between the parts of a bar. With hundreds
  // of bars, the line would hide the bars, so a long range has none.
  const gap = points.length <= 48 ? 1 : 0
  const muted = { fill: "var(--muted-foreground)", fontSize: 12 }
  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={points} title={title} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} barCategoryGap={1}>
          <CartesianGrid vertical={false} stroke="var(--border)" />
          <XAxis {...timeAxis(points, range, lang)} />
          <YAxis
            width={Y_AXIS_WIDTH}
            allowDecimals={false}
            tickFormatter={(value: number) => formatCount(value, lang)}
            tick={muted}
            tickLine={false}
            axisLine={false}
          />
          <Tooltip
            cursor={{ fill: "var(--muted)" }}
            isAnimationActive={false}
            content={({ active, payload }) => (
              <Tip active={active} point={payload?.[0]?.payload as SeriesPoint | undefined} />
            )}
          />
          {SERIES.map(({ key, label, color }) => (
            <Bar
              key={key}
              dataKey={key}
              name={t(label)}
              stackId="queries"
              fill={color}
              stroke="var(--background)"
              strokeWidth={gap}
              isAnimationActive={false}
            />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}

// The tip of one bar: the hour, the queries, and each part from the top of
// the bar down, with its swatch and words. The queries are the count of the
// server, as on the cards. The server can count one query in two parts, such
// as a cached failure, and Answered never goes below 0, so the parts can add
// up to more.
function Tip({ active, point }: { active: boolean; point: SeriesPoint | undefined }) {
  const { t, i18n } = useTranslation()
  if (!active || !point) return null
  const lang = i18n.language
  return (
    <div className="bg-popover text-popover-foreground flex flex-col gap-1 rounded-md border p-2 text-sm shadow-md">
      <p className="font-semibold tabular-nums">{formatHourOfDate(point.hour)}</p>
      <p className="flex justify-between gap-4">
        <span>{t("overview.cards.queries")}</span>
        <span className="tabular-nums">{formatCount(point.queries, lang)}</span>
      </p>
      <ul className="flex flex-col gap-0.5">
        {SERIES.toReversed().map(({ key, label, swatch }) => (
          <li key={key} className="text-muted-foreground flex items-center gap-1.5">
            <span aria-hidden="true" className={`size-2.5 rounded-sm ${swatch}`} />
            <span className="flex-1">{t(label)}</span>
            <span className="text-foreground ml-4 tabular-nums">{formatCount(point[key], lang)}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}
