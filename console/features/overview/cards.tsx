import { useId } from "react"
import { Trans, useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PanelSection, PanelState, type Retry } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import type { Hour } from "@/lib/api/stats"
import { durationParts, formatCount, formatDuration, formatShare } from "@/lib/format"
import { overviewCards, slowestTimes } from "@/features/overview/card-data"
import { logHref } from "@/lib/polling/log-filters"
import type { OverviewRange } from "@/lib/polling/overview-range"
import type { Panel } from "@/lib/polling/panel"
import { cn } from "@/lib/utils"

type CardsProps = {
  hours: Panel<Hour[]>
  // The sum of the rules on lists, or "none" for a server that keeps no lists.
  rules: Panel<number | "none">
  range: OverviewRange
  retry: Retry
}

// Activity and response times share the hourly read. Blocklists have their
// own read, so a failed hourly read does not hide the current rule count.
//
// Each card has the same parts: the title, the labels, the figures, the
// notes and the link. Where the three cards sit side by side (xl), they share
// those five rows through subgrids. So a label that wraps in one card moves
// the figures of all three cards down together, the figures of all three
// share one line, and the cards have one height. Blocklists has at least the
// width of its content, so its count never breaks. The fourth row, of the notes, takes the
// rest of the height, so the links line up at the bottom.
export function Cards({ hours, rules, range, retry }: CardsProps) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const cards = hours.data === null ? null : overviewCards(hours.data)
  const slowest = cards?.slowest
  const times = slowest ? slowestTimes(slowest, range) : null
  const line = times?.line ?? null
  const hourId = useId()
  const linkClass = "self-start text-sm underline underline-offset-4"

  return (
    <div className="grid grid-cols-1 gap-3 xl:grid-cols-[minmax(0,6fr)_minmax(0,4fr)_minmax(max-content,2fr)] xl:grid-rows-[auto_auto_auto_1fr_auto] xl:gap-y-1">
      <Card
        title={t("overview.cards.activity")}
        panel={hours}
        retry={retry}
        link={
          <NavLink {...logHref({ range, device: null })} className={linkClass}>
            {t("overview.cards.openQueries")}
          </NavLink>
        }
      >
        {cards ? (
          <dl className="grid grid-cols-2 gap-x-4 gap-y-4 sm:grid-cols-3 xl:grid-rows-subgrid xl:gap-y-1">
            <Stat label={t("overview.cards.queries")} className="col-span-2 sm:col-span-1">
              <Figure>{formatCount(cards.queries, lang)}</Figure>
            </Stat>
            <Stat
              label={t("overview.cards.blocked")}
              note={t("overview.cards.share", { share: formatShare(cards.blocked, cards.queries, lang) })}
            >
              <Figure>{formatCount(cards.blocked, lang)}</Figure>
            </Stat>
            <Stat label={t("overview.cards.cached")}>
              <Figure>{formatShare(cards.cached, cards.queries, lang)}</Figure>
            </Stat>
          </dl>
        ) : null}
      </Card>
      <Card
        title={t("overview.cards.responseTime")}
        aside={
          times ? (
            <p id={hourId} className="text-muted-foreground text-sm tabular-nums">
              {t("overview.cards.latestHour", { time: times.newest })}
            </p>
          ) : null
        }
        panel={hours}
        retry={retry}
        link={
          <NavLink {...logHref({ range, device: null, sort: "duration", order: "desc" })} className={linkClass}>
            {t("overview.cards.slowQueries")}
          </NavLink>
        }
      >
        {slowest && times ? (
          <div className="flex flex-col gap-1 xl:grid xl:grid-rows-subgrid">
            <dl
              aria-describedby={hourId}
              className="grid grid-cols-3 gap-x-3 gap-y-1 xl:row-span-2 xl:grid-rows-subgrid"
            >
              <Stat label={<CodeTip info={t("overview.cards.p50Info")}>{t("overview.cards.p50")}</CodeTip>}>
                <Duration microseconds={slowest.p50} lang={lang} />
              </Stat>
              <Stat label={<CodeTip info={t("overview.cards.p95Info")}>{t("overview.cards.p95")}</CodeTip>}>
                <Duration microseconds={slowest.newest} lang={lang} />
              </Stat>
              <Stat label={<CodeTip info={t("overview.cards.p99Info")}>{t("overview.cards.p99")}</CodeTip>}>
                <Duration microseconds={slowest.p99} lang={lang} />
              </Stat>
            </dl>
            {/* The latest hour is the hour of all three figures, so it sits
                beside the title, above them. This line names the slowest hour
                of the range, or says that the latest hour is the slowest. A
                range of one hour has no such line. The time of the slowest
                hour does not wrap, so its date and its hour stay together. */}
            {line ? (
              <p className="text-muted-foreground text-sm tabular-nums">
                {line.kind === "other" ? (
                  <Trans
                    i18nKey="overview.cards.slowestHour"
                    values={{ time: line.time, duration: formatDuration(slowest.worst, lang) }}
                    components={{ time: <span className="whitespace-nowrap" /> }}
                  />
                ) : (
                  t("overview.cards.latestSlowest")
                )}
              </p>
            ) : null}
          </div>
        ) : null}
        {cards && !slowest ? <p className="text-muted-foreground text-sm">{t("overview.noQueries")}</p> : null}
      </Card>
      <Card
        title={t("overview.cards.blocklists")}
        panel={rules}
        retry={retry}
        link={
          <NavLink to="/blocklists/" className={linkClass}>
            {t("overview.cards.openBlocklists")}
          </NavLink>
        }
      >
        {typeof rules.data === "number" ? (
          <dl className="xl:grid xl:grid-rows-subgrid">
            <Stat label={t("overview.cards.rules")} note={t("overview.cards.currentRules")}>
              <Figure>{formatCount(rules.data, lang)}</Figure>
            </Stat>
          </dl>
        ) : null}
        {rules.data === "none" ? <p className="text-muted-foreground text-sm">{t("overview.cards.noLists")}</p> : null}
      </Card>
    </div>
  )
}

type CardProps = {
  title: string
  // A short line beside the title, such as the hour of the figures. It sits
  // in the row of the title, which the three cards share, so the figures of
  // all three stay on one line where it wraps under the title.
  aside?: React.ReactNode
  panel: Panel<unknown>
  retry: Retry
  link: React.ReactNode
  children: React.ReactNode
}

// One card: its title with an optional aside, then its body in the rows of
// the labels, the figures and the notes, then its link under a line. The
// body is one element, the figures or a state of the read, and it takes all
// three rows, so a state never pushes the figures of another card. The link stays available while
// the figures load or the read fails.
function Card({ title, aside, panel, retry, link, children }: CardProps) {
  return (
    <PanelSection title={title} aside={aside} className={"gap-4 xl:row-span-5 xl:grid xl:grid-rows-subgrid xl:gap-y-1"}>
      <div className="flex min-w-0 flex-col xl:row-span-3 xl:grid xl:grid-rows-subgrid xl:pt-3 xl:*:row-span-3">
        <PanelState panel={panel} retry={retry} loadingRows={2} loadingClass="h-7">
          {() => children}
        </PanelState>
      </div>
      <div className="mt-auto flex border-t pt-3 xl:mt-3">{link}</div>
    </PanelSection>
  )
}

// A label, its figure and an optional note under the figure. On xl, it
// takes the rows of the card, so its figure sits on the line of the other
// figures, and its note on the line of the other notes. The label sits at
// the bottom of its row, right above its figure, where another label wraps.
function Stat({
  label,
  note,
  className,
  children,
}: {
  label: React.ReactNode
  note?: string
  className?: string
  children: React.ReactNode
}) {
  return (
    <div
      className={cn(
        "flex min-w-0 flex-col gap-1 xl:grid xl:grid-rows-subgrid",
        note ? "xl:row-span-3" : "xl:row-span-2",
        className,
      )}
    >
      <dt className="text-muted-foreground text-sm xl:self-end">{label}</dt>
      <dd>{children}</dd>
      {note ? <dd className="text-muted-foreground text-sm tabular-nums">{note}</dd> : null}
    </div>
  )
}

// The main number of a card, in tabular figures. It never breaks, so a
// count such as 1,234,567 stays whole.
function Figure({ children }: { children: React.ReactNode }) {
  return <span className="block text-2xl font-semibold whitespace-nowrap tabular-nums">{children}</span>
}

// A time as a figure: the number in the size of a figure, and the unit
// smaller and gray beside it, on the same baseline.
function Duration({ microseconds, lang }: { microseconds: number; lang: string }) {
  const { value, unit } = durationParts(microseconds, lang)
  return (
    <Figure>
      {value} <span className="text-muted-foreground text-base font-normal">{unit}</span>
    </Figure>
  )
}
