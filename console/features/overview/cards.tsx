import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PanelSection, PanelState, type Retry } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import type { Hour } from "@/lib/api/stats"
import { formatCount, formatDuration, formatShare } from "@/lib/format"
import { overviewCards, slowestTimes } from "@/features/overview/card-data"
import { logHref } from "@/lib/polling/log-filters"
import type { OverviewRange } from "@/lib/polling/overview-range"
import type { Panel } from "@/lib/polling/panel"

type CardsProps = {
  hours: Panel<Hour[]>
  // The sum of the rules on lists, or "none" for a server that keeps no lists.
  rules: Panel<number | "none">
  range: OverviewRange
  retry: Retry
}

// Activity and response times share the hourly read. Blocklists have their
// own read, so a failed hourly read does not hide the current rule count.
export function Cards({ hours, rules, range, retry }: CardsProps) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const cards = hours.data === null ? null : overviewCards(hours.data)
  const slowest = cards?.slowest
  const times = slowest ? slowestTimes(slowest, range) : null
  const linkClass = "self-start text-sm underline underline-offset-4"

  return (
    <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
      <Card
        title={t("overview.cards.activity")}
        panel={hours}
        retry={retry}
        className="xl:col-span-5"
        link={
          <NavLink {...logHref({ range, device: null })} className={linkClass}>
            {t("overview.cards.openQueries")}
          </NavLink>
        }
      >
        {cards ? (
          <dl className="grid grid-cols-2 gap-x-5 gap-y-4 sm:grid-cols-3">
            <Stat label={t("overview.cards.queries")} className="col-span-2 sm:col-span-1">
              <Figure>{formatCount(cards.queries, lang)}</Figure>
            </Stat>
            <Stat label={t("overview.cards.blocked")}>
              <Figure>{formatCount(cards.blocked, lang)}</Figure>
              <p className="text-muted-foreground text-sm tabular-nums">
                {t("overview.cards.share", { share: formatShare(cards.blocked, cards.queries, lang) })}
              </p>
            </Stat>
            <Stat label={t("overview.cards.cached")}>
              <Figure>{formatShare(cards.cached, cards.queries, lang)}</Figure>
            </Stat>
          </dl>
        ) : null}
      </Card>
      <Card
        title={t("overview.cards.responseTime")}
        panel={hours}
        retry={retry}
        className="xl:col-span-5"
        link={
          <NavLink {...logHref({ range, device: null, sort: "duration", order: "desc" })} className={linkClass}>
            {t("overview.cards.slowQueries")}
          </NavLink>
        }
      >
        {slowest && times ? (
          <div className="flex flex-col gap-3">
            <p className="text-muted-foreground text-sm tabular-nums">
              {t("overview.cards.latestHour", { time: times.newest })}
            </p>
            <dl className="grid grid-cols-3 gap-x-3 gap-y-4">
              <Stat label={<CodeTip info={t("overview.cards.p50Info")}>{t("overview.cards.p50")}</CodeTip>}>
                <Figure>{formatDuration(slowest.p50, lang)}</Figure>
              </Stat>
              <Stat label={<CodeTip info={t("overview.cards.p95Info")}>{t("overview.cards.p95")}</CodeTip>}>
                <Figure>{formatDuration(slowest.newest, lang)}</Figure>
              </Stat>
              <Stat label={<CodeTip info={t("overview.cards.p99Info")}>{t("overview.cards.p99")}</CodeTip>}>
                <Figure>{formatDuration(slowest.p99, lang)}</Figure>
              </Stat>
            </dl>
            <p className="text-muted-foreground border-t pt-3 text-sm tabular-nums">
              {t("overview.cards.worstP95", { time: times.worst, duration: formatDuration(slowest.worst, lang) })}
            </p>
          </div>
        ) : null}
        {cards && !slowest ? <p className="text-muted-foreground">{t("overview.noQueries")}</p> : null}
      </Card>
      <Card
        title={t("overview.cards.blocklists")}
        panel={rules}
        retry={retry}
        className="xl:col-span-2"
        link={
          <NavLink to="/blocklists/" className={linkClass}>
            {t("overview.cards.openBlocklists")}
          </NavLink>
        }
      >
        {typeof rules.data === "number" ? (
          <dl>
            <Stat label={t("overview.cards.rules")}>
              <Figure>{formatCount(rules.data, lang)}</Figure>
              <p className="text-muted-foreground text-sm">{t("overview.cards.currentRules")}</p>
            </Stat>
          </dl>
        ) : null}
        {rules.data === "none" ? <p className="text-muted-foreground">{t("overview.cards.noLists")}</p> : null}
      </Card>
    </div>
  )
}

type CardProps = {
  title: string
  panel: Panel<unknown>
  retry: Retry
  className: string
  link: React.ReactNode
  children: React.ReactNode
}

// The link stays available while the figures load or the read fails.
function Card({ title, panel, retry, className, link, children }: CardProps) {
  return (
    <PanelSection title={title} className={`gap-4 ${className}`}>
      <PanelState panel={panel} retry={retry} loadingClass="h-20">
        {() => children}
      </PanelState>
      <div className="mt-auto flex pt-1">{link}</div>
    </PanelSection>
  )
}

function Stat({
  label,
  className,
  children,
}: {
  label: React.ReactNode
  className?: string
  children: React.ReactNode
}) {
  return (
    <div className={`min-w-0 ${className ?? ""}`}>
      <dt className="text-muted-foreground mb-1 text-sm">{label}</dt>
      <dd>{children}</dd>
    </div>
  )
}

function Figure({ children }: { children: React.ReactNode }) {
  return <span className="block text-2xl font-semibold break-words tabular-nums">{children}</span>
}
