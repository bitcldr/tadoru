import { useId } from "react"
import { Trans, useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PanelSection, PanelState, type Retry } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { RollingNumber } from "@/components/polling/rolling-number"
import type { Hour, LatencyBand } from "@/lib/api/stats"
import { formatCount, formatShare } from "@/lib/format"
import { bandParts, hourTime, type LatencyCard, overviewCards } from "@/features/overview/card-data"
import { logHref } from "@/lib/polling/log-filters"
import type { OverviewRange } from "@/lib/polling/overview-range"
import type { Panel } from "@/lib/polling/panel"
import { cn } from "@/lib/utils"

// A panel that the account cannot read is null, and its card is not there.
type CardsProps = {
  hours: Panel<Hour[]> | null
  // The response times of the whole range, from their own read.
  latency: Panel<LatencyCard> | null
  // The sum of the rules on lists, or "none" for a server that keeps no lists.
  rules: Panel<number | "none"> | null
  range: OverviewRange
  retry: Retry
}

// Activity comes from the hourly read. Response times and blocklists have
// their own reads, so a failed hourly read hides neither the times nor the
// current rule count.
//
// Each card has the same parts: the title, the labels, the figures, the
// notes and the link. Where the three cards sit side by side (xl), they share
// those five rows through subgrids. So a label that wraps in one card moves
// the figures of all three cards down together, the figures of all three
// share one line, and the cards have one height. Blocklists has at least the
// width of its content, so its count never breaks. An account that cannot read
// all three sees the others, which share the row. The fourth row, of the notes, takes the
// rest of the height, so the links line up at the bottom.
export function Cards({ hours, latency, rules, range, retry }: CardsProps) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const cards = hours === null || hours.data === null ? null : overviewCards(hours.data)
  const activityId = useId()
  const rangeId = useId()
  const linkClass = "self-start text-sm underline underline-offset-4"

  return (
    <div
      className={cn(
        "grid grid-cols-1 gap-3 xl:grid-rows-[auto_auto_auto_1fr_auto] xl:gap-y-1",
        hours && latency && rules && "xl:grid-cols-[minmax(0,6fr)_minmax(0,4fr)_minmax(max-content,2fr)]",
        hours && latency && !rules && "xl:grid-cols-[minmax(0,6fr)_minmax(0,4fr)]",
        // One card with one number keeps the width of a card.
        !hours && !latency && "sm:max-w-sm",
      )}
    >
      {hours ? (
        <Card
          title={t("overview.cards.activity")}
          aside={
            // The counts are of the range, so the card names it, as Response time
            // does. Blocklists shows a current count and names none.
            <p id={activityId} className="text-muted-foreground text-sm">
              {t(`overview.cards.last.${range}`)}
            </p>
          }
          panel={hours}
          retry={retry}
          link={
            <NavLink {...logHref({ range, device: null })} className={linkClass}>
              {t("overview.cards.openQueries")}
            </NavLink>
          }
        >
          {cards ? (
            <dl
              aria-describedby={activityId}
              className="grid grid-cols-2 gap-x-4 gap-y-4 sm:grid-cols-3 xl:grid-rows-subgrid xl:gap-y-1"
            >
              <Stat label={t("overview.cards.queries")} className="col-span-2 sm:col-span-1">
                <Figure value={formatCount(cards.queries, lang)} />
              </Stat>
              <Stat
                label={t("overview.cards.blocked")}
                note={t("overview.cards.share", { share: formatShare(cards.blocked, cards.queries, lang) })}
              >
                <Figure value={formatCount(cards.blocked, lang)} />
              </Stat>
              <Stat label={t("overview.cards.cached")}>
                <Figure value={formatShare(cards.cached, cards.queries, lang)} />
              </Stat>
            </dl>
          ) : null}
        </Card>
      ) : null}
      {latency ? (
        <Card
          title={t("overview.cards.responseTime")}
          aside={
            // The times are of the whole range, so the card names the range.
            <p id={rangeId} className="text-muted-foreground text-sm">
              {t(`overview.cards.last.${range}`)}
            </p>
          }
          panel={latency}
          retry={retry}
          link={
            <NavLink {...logHref({ range, device: null, sort: "duration", order: "desc" })} className={linkClass}>
              {t("overview.cards.slowQueries")}
            </NavLink>
          }
        >
          {latency.data ? <ResponseTimes card={latency.data} range={range} rangeId={rangeId} lang={lang} /> : null}
        </Card>
      ) : null}
      {rules ? (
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
                <Figure value={formatCount(rules.data, lang)} />
              </Stat>
            </dl>
          ) : null}
          {rules.data === "none" ? (
            <p className="text-muted-foreground text-sm">{t("overview.cards.noLists")}</p>
          ) : null}
        </Card>
      ) : null}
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
// count such as 1,234,567 stays whole. The digits that a poll changes roll
// (RollingNumber), and the tabular figures keep the width of each digit, so
// nothing beside them moves. A unit after the number stays still.
function Figure({ value, unit }: { value: string; unit?: React.ReactNode }) {
  return (
    <span className="block text-2xl font-semibold whitespace-nowrap tabular-nums">
      <RollingNumber value={value} />
      {unit}
    </span>
  )
}

// The body of the card "Response time": the three times of the range, with
// a note where the server left hours out. Each other kind of the card is one
// line.
function ResponseTimes({
  card,
  range,
  rangeId,
  lang,
}: {
  card: LatencyCard
  range: OverviewRange
  rangeId: string
  lang: string
}) {
  const { t } = useTranslation()
  if (card.kind === "empty" || card.kind === "none") {
    // An hour with no bucket before its first fold counts no query yet, so an empty card can be
    // behind too. The two lines are one element, which takes the rows of the card.
    return (
      <div className="flex flex-col gap-1">
        <p className="text-muted-foreground text-sm">
          {t(card.kind === "empty" ? "overview.noQueries" : "overview.cards.latencyNone")}
        </p>
        {card.behind ? <BehindNote /> : null}
      </div>
    )
  }
  return (
    <div className="flex flex-col gap-1 xl:grid xl:grid-rows-subgrid">
      <dl aria-describedby={rangeId} className="grid grid-cols-3 gap-x-3 gap-y-1 xl:row-span-2 xl:grid-rows-subgrid">
        <Stat label={<CodeTip info={t("overview.cards.p50Info")}>{t("overview.cards.p50")}</CodeTip>}>
          <Band band={card.p50} lang={lang} />
        </Stat>
        <Stat label={<CodeTip info={t("overview.cards.p95Info")}>{t("overview.cards.p95")}</CodeTip>}>
          <Band band={card.p95} lang={lang} />
        </Stat>
        <Stat label={<CodeTip info={t("overview.cards.p99Info")}>{t("overview.cards.p99")}</CodeTip>}>
          <Band band={card.p99} lang={lang} />
        </Stat>
      </dl>
      {/* The notes, together in the row of the notes. The time of the first
          hour with times does not wrap, so its date and its hour stay together.
          The note of an hour that is behind can show beside either. */}
      {card.note || card.behind ? (
        <div className="flex flex-col gap-1">
          {card.note?.kind === "since" ? (
            <p className="text-muted-foreground text-sm tabular-nums">
              <Trans
                i18nKey="overview.cards.latencySince"
                values={{ time: hourTime(card.note.hour, range) }}
                components={{ time: <span className="whitespace-nowrap" /> }}
              />
            </p>
          ) : null}
          {card.note?.kind === "some" ? (
            <p className="text-muted-foreground text-sm">{t("overview.cards.latencySome")}</p>
          ) : null}
          {card.behind ? <BehindNote /> : null}
        </div>
      ) : null}
    </div>
  )
}

// The gray line of response times that can be a few minutes behind the query log.
function BehindNote() {
  const { t } = useTranslation()
  return <p className="text-muted-foreground text-sm">{t("overview.cards.latencyBehind")}</p>
}

// A band of time as a figure: the edge in the size of a figure, after "<" or
// "≥", and the unit smaller and gray beside it, on the same baseline.
function Band({ band, lang }: { band: LatencyBand; lang: string }) {
  const { value, unit } = bandParts(band, lang)
  // A new unit is a new shape, such as 950 ms to 1.2 s, so the key mounts the
  // figure again, and the value swaps with no roll.
  return (
    <Figure
      key={unit}
      value={value}
      unit={
        <>
          {" "}
          <span className="text-muted-foreground text-base font-normal">{unit}</span>
        </>
      }
    />
  )
}
