"use client"

import { useTranslation } from "react-i18next"
import { Pie, PieChart } from "recharts"

import { Loading } from "@/components/feedback/states"
import { problemMessage } from "@/lib/feedback/problem-message"
import { formatCount, formatShare } from "@/lib/format"
import type { DonutPart } from "@/lib/overview/donuts"
import type { Panel } from "@/lib/polling/panel"

// The color of one part: `fill` for the ring, and `swatch`, a class name
// written in full, for the legend.
export type DonutColor = { fill: string; swatch: string }

type DonutProps = {
  title: string
  panel: Panel<DonutPart[]>
  // The color of each part, by the key of its words.
  colors: Readonly<Record<string, DonutColor>>
  // A line under the legend, such as the parts that wait for the server.
  note?: React.ReactNode
}

// A donut of at most 6 parts. The legend gives the words, the number and the
// percent of each part, so a color is never alone. Recharts writes style
// attributes, which the content security policy refuses in the HTML
// (ADR-017). So the ring draws only in the browser, after its data arrives.
export function Donut({ title, panel, colors, note }: DonutProps) {
  const { t } = useTranslation()
  let body: React.ReactNode
  if (panel.data === null) {
    body = panel.problem ? (
      <p role="alert" className="text-crimson text-sm">
        {problemMessage(panel.problem, t).title}
      </p>
    ) : (
      <Loading rows={1} className="h-32" />
    )
  } else if (panel.data.length === 0) {
    body = <p className="text-muted-foreground text-sm">{t("overview.cards.noQueries")}</p>
  } else {
    body = <Ring parts={panel.data} colors={colors} />
  }
  return (
    <section className="flex min-w-0 flex-col gap-3 rounded-lg border p-4">
      <h2 className="font-medium">{title}</h2>
      {body}
      {note ? <p className="text-muted-foreground text-sm">{note}</p> : null}
    </section>
  )
}

function Ring({ parts, colors }: { parts: DonutPart[]; colors: DonutProps["colors"] }) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const data = parts.map((part) => ({ ...part, fill: colors[part.key]?.fill ?? "var(--muted-foreground)" }))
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
            <span aria-hidden="true" className={`size-3 shrink-0 rounded-sm ${colors[part.key]?.swatch ?? ""}`} />
            <span className="flex-1">{t(part.key)}</span>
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
