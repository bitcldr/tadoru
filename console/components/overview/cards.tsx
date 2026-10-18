"use client"

import { useTranslation } from "react-i18next"

import { Loading, PanelFailure, type Retry } from "@/components/feedback/states"
import type { Hour } from "@/lib/api/stats"
import { formatCount, formatDuration, formatHour, formatHourOfDate, formatShare } from "@/lib/format"
import { overviewCards } from "@/lib/overview/cards"
import type { OverviewRange } from "@/lib/overview/range"
import type { Panel } from "@/lib/polling/panel"

type CardsProps = {
  hours: Panel<Hour[]>
  // The sum of the rules on lists, or "none" for a server that keeps no lists.
  rules: Panel<number | "none">
  range: OverviewRange
  // Reads again after a failed first read.
  retry: Retry
}

// The five cards of the range. Four come from the hours and one from the
// blocklists, so each read gives its cards their loading and error state.
export function Cards({ hours, rules, range, retry }: CardsProps) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const cards = hours.data === null ? null : overviewCards(hours.data)

  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
      <Card title={t("overview.cards.queries")} panel={hours} retry={retry}>
        {cards ? <Figure>{formatCount(cards.queries, lang)}</Figure> : null}
      </Card>
      <Card title={t("overview.cards.blocked")} panel={hours} retry={retry}>
        {cards ? (
          <div className="flex flex-wrap items-baseline gap-x-2">
            <Figure>{formatCount(cards.blocked, lang)}</Figure>
            <span className="text-muted-foreground tabular-nums">
              {formatShare(cards.blocked, cards.queries, lang)}
            </span>
          </div>
        ) : null}
      </Card>
      <Card title={t("overview.cards.cached")} panel={hours} retry={retry}>
        {cards ? <Figure>{formatShare(cards.cached, cards.queries, lang)}</Figure> : null}
      </Card>
      <Card title={t("overview.cards.rules")} panel={rules} retry={retry}>
        {typeof rules.data === "number" ? <Figure>{formatCount(rules.data, lang)}</Figure> : null}
        {rules.data === "none" ? <p className="text-muted-foreground">{t("overview.cards.noLists")}</p> : null}
      </Card>
      <Card title={t("overview.cards.slowest")} panel={hours} retry={retry}>
        {cards?.slowest ? (
          <>
            <Figure>{formatDuration(cards.slowest.newest, lang)}</Figure>
            <p className="text-muted-foreground flex flex-wrap gap-x-2 text-sm">
              <span>{t("overview.cards.worstHour")}</span>
              <span className="tabular-nums">{formatDuration(cards.slowest.worst, lang)}</span>
              {/* The start of the worst hour. A longer range has more than one day, so it gives the date too. */}
              <span className="tabular-nums">
                {range === "24h" ? formatHour(cards.slowest.worstHour) : formatHourOfDate(cards.slowest.worstHour)}
              </span>
            </p>
          </>
        ) : null}
        {cards && !cards.slowest ? <p className="text-muted-foreground">{t("overview.cards.noQueries")}</p> : null}
      </Card>
    </div>
  )
}

type CardProps = {
  title: string
  panel: Panel<unknown>
  retry: Retry
  // The content, drawn once the panel has data.
  children: React.ReactNode
}

// One card. Before the first read, it shows a gray bar. If the first read
// failed, it names the problem and offers to try again. A later failure keeps the last numbers, and
// the poll bar names it.
function Card({ title, panel, retry, children }: CardProps) {
  let body = children
  if (panel.data === null) {
    body = panel.problem ? <PanelFailure problem={panel.problem} {...retry} /> : <Loading rows={1} className="h-8" />
  }
  return (
    <section className="flex min-w-0 flex-col gap-1 rounded-lg border p-4">
      <h2 className="text-muted-foreground text-sm">{title}</h2>
      {body}
    </section>
  )
}

// The main number of a card, in tabular figures.
function Figure({ children }: { children: React.ReactNode }) {
  return <span className="block text-2xl font-semibold tabular-nums">{children}</span>
}
