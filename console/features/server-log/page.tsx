import { useQuery } from "@tanstack/react-query"
import { useSearch } from "@tanstack/react-router"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading } from "@/components/feedback/states"
import { EmptyPage } from "@/components/shell/empty-page"
import { useSession } from "@/contexts/session"
import { Filters } from "@/features/server-log/filters"
import { pageParts } from "@/features/server-log/lines"
import { emptyText, pageQuery, shownProblem } from "@/features/server-log/reads"
import { LineTable } from "@/features/server-log/table"
import { canOpen, SERVER_LOG_PATH } from "@/lib/navigation"
import { parseServerLog, type ServerLogFilters, type ServerLogLevel } from "@/lib/polling/server-log-filters"

// The sidebar shows the Server log to an operator and an administrator alone, because a line can
// name an account, the address of a device and the path of a file. A viewer who opens the address
// anyway sees that the page is closed, and the page reads nothing.
export function ServerLogPage() {
  const session = useSession()
  // The dashboard layout shows no page without a session. The check on null is there for the type.
  const allowed = session ? canOpen(session.identity.role, SERVER_LOG_PATH) : false
  if (!allowed) return <EmptyPage title="nav.serverLog" emptyTitle="serverLog.closed" />
  return <ServerLog />
}

// The page: the title and its intro, the filters, and the lines of the newest page. The design is
// in docs/07-parity/05-server-log.md.
function ServerLog() {
  const { t } = useTranslation()
  const filters = parseServerLog(useSearch({ from: "/dashboard/logs" }))
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <div className="flex flex-col gap-2">
        <h1 className="text-2xl font-semibold">{t("serverLog.title")}</h1>
        <p className="text-muted-foreground max-w-prose">{t("serverLog.intro")}</p>
      </div>
      <Filters filters={filters} />
      {/* New filters mount a new panel, so the read of the old filters never fills the new ones. */}
      <LogPanel key={`${filters.level} ${filters.range} ${filters.size}`} filters={filters} />
    </div>
  )
}

function LogPanel({ filters }: { filters: ServerLogFilters }) {
  const { t } = useTranslation()
  const newest = useQuery(pageQuery(filters, null))
  const data = newest.data
  let body: React.ReactNode
  if (data === undefined) {
    body = newest.error ? (
      <Failure problem={shownProblem(newest.error, t)} onRetry={() => void newest.refetch()} busy={newest.isFetching} />
    ) : (
      <Loading rows={8} className="h-9" />
    )
  } else {
    const parts = pageParts(data, true, filters.range)
    if (parts === "rows") body = <LineTable lines={data.lines} range={filters.range} />
    else if (parts === "none") body = <Empty title={t("serverLog.none")} />
    else body = <EmptyLines level={filters.level} />
  }
  return (
    <div role="region" aria-label={t("serverLog.rows")} className="flex flex-col gap-6">
      {body}
    </div>
  )
}

// The newest page with no line of the level. A quieter level can show more, except under Trace.
function EmptyLines({ level }: { level: ServerLogLevel }) {
  const { t } = useTranslation()
  const { title, description } = emptyText(level)
  return <Empty title={t(title)} description={description === null ? undefined : t(description)} />
}
