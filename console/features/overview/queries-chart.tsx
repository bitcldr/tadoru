import { useTranslation } from "react-i18next"
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts"

import { PanelSection, PanelState, type Retry } from "@/components/feedback/states"
import { formatCount, formatDay, formatHour, formatHourOfDate } from "@/lib/format"
import type { OverviewRange } from "@/lib/polling/overview-range"
import { axisTicks, hasQueries, SERIES, type SeriesPoint } from "@/features/overview/series"
import type { Panel } from "@/lib/polling/panel"

type QueriesChartProps = {
  panel: Panel<SeriesPoint[]>
  range: OverviewRange
  // Reads again after a failed first read.
  retry: Retry
}

// "Queries per hour, by answer": stacked bars with one axis, and a legend
// with words, so a color is never alone. Recharts writes style attributes,
// which the content security policy refuses in the HTML (ADR-017). So the
// chart draws only in the browser, after its data arrives. The prerendered
// page holds the gray bars of the loading state.
export function QueriesChart({ panel, range, retry }: QueriesChartProps) {
  const { t } = useTranslation()
  return (
    <PanelSection title={t("overview.chart.title")} aside={<Legend />} className="gap-3">
      <PanelState
        panel={panel}
        retry={retry}
        loadingClass="h-64"
        empty={{ when: (points) => !hasQueries(points), text: t("overview.noQueries") }}
      >
        {(points) => <Bars points={points} range={range} />}
      </PanelState>
    </PanelSection>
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

function Bars({ points, range }: { points: SeriesPoint[]; range: OverviewRange }) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const tick = range === "24h" ? formatHour : (at: number) => formatDay(at, lang)
  // A thin line of the page color between the parts of a bar. With hundreds
  // of bars, the line would hide the bars, so a long range has none.
  const gap = points.length <= 48 ? 1 : 0
  const muted = { fill: "var(--muted-foreground)", fontSize: 12 }
  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={points} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} barCategoryGap={1}>
          <CartesianGrid vertical={false} stroke="var(--border)" />
          <XAxis
            dataKey="hour"
            ticks={axisTicks(points, range)}
            tickFormatter={tick}
            tick={muted}
            tickLine={false}
            axisLine={{ stroke: "var(--border)" }}
            interval="preserveStartEnd"
            minTickGap={16}
          />
          <YAxis
            width="auto"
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
      <p className="font-medium tabular-nums">{formatHourOfDate(point.hour)}</p>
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
