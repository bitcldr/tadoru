"use client"

import { useTranslation } from "react-i18next"
import { Pie, PieChart } from "recharts"

import { Loading, PanelFailure, type Retry } from "@/components/feedback/states"
import { SWATCH } from "@/components/overview/queries-chart"
import { formatCount, formatShare } from "@/lib/format"
import type { DonutPart } from "@/lib/overview/donuts"
import { SERIES, type SeriesKey } from "@/lib/overview/series"
import type { Panel } from "@/lib/polling/panel"

type DonutProps = {
  title: string
  // The parts are parts of the chart, so each takes the words and the color
  // of its part (ADR-018).
  panel: Panel<DonutPart<SeriesKey>[]>
  // A line under the legend, such as the parts that wait for the server.
  note?: React.ReactNode
  // Reads again after a failed first read.
  retry: Retry
}

// The words and the color of each part of the chart.
const LOOK = Object.fromEntries(SERIES.map((series) => [series.key, series])) as Record<
  SeriesKey,
  (typeof SERIES)[number]
>

// A donut of the parts of the chart. The legend gives the words, the number
// and the percent of each part, so a color is never alone. Recharts writes
// style attributes, which the content security policy refuses in the HTML
// (ADR-017). So the ring draws only in the browser, after its data arrives.
export function Donut({ title, panel, note, retry }: DonutProps) {
  const { t } = useTranslation()
  let body: React.ReactNode
  if (panel.data === null) {
    body = panel.problem ? <PanelFailure problem={panel.problem} {...retry} /> : <Loading rows={1} className="h-32" />
  } else if (panel.data.length === 0) {
    body = <p className="text-muted-foreground text-sm">{t("overview.cards.noQueries")}</p>
  } else {
    body = <Ring parts={panel.data} />
  }
  return (
    <section className="flex min-w-0 flex-col gap-3 rounded-lg border p-4">
      <h2 className="font-medium">{title}</h2>
      {body}
      {note ? <p className="text-muted-foreground text-sm">{note}</p> : null}
    </section>
  )
}

function Ring({ parts }: { parts: DonutPart<SeriesKey>[] }) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const data = parts.map((part) => ({ ...part, fill: LOOK[part.key].color }))
  return (
    <div className="flex flex-wrap items-center gap-4">
      {/* The legend names every part, so the ring itself is hidden from a screen reader. */}
      <div aria-hidden="true" className="size-32 shrink-0">
        <PieChart width={128} height={128}>
          <Pie
            data={data}
            dataKey="count"
            nameKey="key"
            innerRadius={38}
            outerRadius={62}
            startAngle={90}
            endAngle={-270}
            stroke="var(--background)"
            strokeWidth={1}
            isAnimationActive={false}
          />
        </PieChart>
      </div>
      <ul className="flex min-w-48 flex-1 flex-col gap-1 text-sm">
        {parts.map((part) => (
          <li key={part.key} className="flex items-center gap-1.5">
            <span aria-hidden="true" className={`size-3 shrink-0 rounded-sm ${SWATCH[part.key]}`} />
            <span className="flex-1">{t(LOOK[part.key].label)}</span>
            <span className="tabular-nums">{formatCount(part.count, lang)}</span>
            <span className="text-muted-foreground w-14 text-right tabular-nums">
              {formatShare(part.percent, 100, lang)}
            </span>
          </li>
        ))}
      </ul>
    </div>
  )
}
