import { useTranslation } from "react-i18next"
import { Bar, BarChart, CartesianGrid, ReferenceArea, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts"

import { PanelSection, PanelState, type Retry } from "@/components/feedback/states"
import {
  type DevicePoint,
  devicesEmpty,
  devicesNote,
  devicesSampleNote,
  devicesSummary,
  pointAt,
  uncountedSpans,
} from "@/features/overview/device-series"
import { timeAxis, Y_AXIS_WIDTH } from "@/features/overview/series"
import { formatCount, formatHourOfDate } from "@/lib/format"
import type { OverviewRange } from "@/lib/polling/overview-range"
import type { Panel } from "@/lib/polling/panel"

type DevicesChartProps = {
  panel: Panel<DevicePoint[]>
  range: OverviewRange
  // Reads again after a failed first read.
  retry: Retry
}

// "Active devices per hour": one bar per hour, under the chart of queries, with its time axis and
// the width of its axis of counts, so the hours line up. It is a chart of its own, because two
// scales on one chart mislead. A faint band marks the hours that were not counted, and the legend
// names both. The chart draws only in the browser, after its data arrives, as the chart of queries.
export function DevicesChart({ panel, range, retry }: DevicesChartProps) {
  const { t } = useTranslation()
  const title = t("overview.devices")
  // The line in place of the chart, where no hour has a count to draw.
  const line = panel.data ? devicesEmpty(panel.data) : null
  const uncounted = panel.data !== null && devicesNote(panel.data) !== null
  return (
    <PanelSection title={title} aside={<Legend uncounted={uncounted} />} className="gap-3">
      <PanelState
        panel={panel}
        retry={retry}
        loadingClass="h-40"
        empty={{ when: () => line !== null, text: line ? t(line.key, line.values) : "" }}
      >
        {(points) => {
          const notes = [devicesNote(points), devicesSampleNote(points)].filter((note) => note !== null)
          return (
            <>
              <p className="sr-only">
                {devicesSummary(points, range)
                  .map((phrase) => t(phrase.key, phrase.values))
                  .join(" ")}
              </p>
              <Bars points={points} range={range} title={title} />
              {notes.map((note) => (
                <p key={note.key} className="text-muted-foreground text-sm">
                  {t(note.key, note.values)}
                </p>
              ))}
            </>
          )
        }}
      </PanelState>
    </PanelSection>
  )
}

// The legend: the swatch of the bars, and the swatch of the band where hours were not counted.
function Legend({ uncounted }: { uncounted: boolean }) {
  const { t } = useTranslation()
  return (
    <ul className="text-muted-foreground flex flex-wrap gap-x-4 gap-y-1 text-sm">
      <li className="flex items-center gap-1.5">
        <span aria-hidden="true" className="bg-series-devices size-3 rounded-sm" />
        {t("overview.devicesCount")}
      </li>
      {uncounted ? (
        <li className="flex items-center gap-1.5">
          <span aria-hidden="true" className="bg-muted size-3 rounded-sm border" />
          {t("overview.devicesUnknown")}
        </li>
      ) : null}
    </ul>
  )
}

function Bars({ points, range, title }: { points: DevicePoint[]; range: OverviewRange; title: string }) {
  const { i18n } = useTranslation()
  const lang = i18n.language
  return (
    <div className="h-40 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={points} title={title} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} barCategoryGap={1}>
          <CartesianGrid vertical={false} stroke="var(--border)" />
          <XAxis {...timeAxis(points, range, lang)} />
          <YAxis
            width={Y_AXIS_WIDTH}
            allowDecimals={false}
            tickFormatter={(value: number) => formatCount(value, lang)}
            tick={{ fill: "var(--muted-foreground)", fontSize: 12 }}
            tickLine={false}
            axisLine={false}
          />
          {uncountedSpans(points).map((span) => (
            <ReferenceArea key={span.from} x1={span.from} x2={span.to} fill="var(--muted)" fillOpacity={1} />
          ))}
          {/* Recharts drops an entry with a null value by default, and then hides the tip. The tip
              takes its point from the label, so an hour that was not counted has its tip too. */}
          <Tooltip
            cursor={{ fill: "var(--muted)" }}
            isAnimationActive={false}
            filterNull={false}
            content={({ active, label }) => <Tip active={active} point={pointAt(points, label)} />}
          />
          <Bar dataKey="devices" fill="var(--series-devices)" isAnimationActive={false} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}

// The tip of one hour: the hour, and its devices, or "Not counted" for an hour whose count is not
// known.
function Tip({ active, point }: { active: boolean; point: DevicePoint | undefined }) {
  const { t, i18n } = useTranslation()
  if (!active || !point) return null
  return (
    <div className="bg-popover text-popover-foreground flex flex-col gap-1 rounded-md border p-2 text-sm shadow-md">
      <p className="font-semibold tabular-nums">{formatHourOfDate(point.hour)}</p>
      <p className="flex justify-between gap-4">
        <span>{t("overview.devicesCount")}</span>
        <span className="tabular-nums">
          {point.devices === null ? t("overview.devicesUnknown") : formatCount(point.devices, i18n.language)}
        </span>
      </p>
      {point.sampled ? <p className="text-muted-foreground">{t("overview.sample.devicesTip")}</p> : null}
    </div>
  )
}
