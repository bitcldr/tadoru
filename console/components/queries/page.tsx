"use client"

import { useSearchParams } from "next/navigation"
import { Suspense, useCallback, useState } from "react"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading } from "@/components/feedback/states"
import { PollBar } from "@/components/polling/poll-bar"
import { Filters } from "@/components/queries/filters"
import { QueryTable } from "@/components/queries/table"
import { usePolling } from "@/hooks/use-polling"
import { type Queries, readQueries } from "@/lib/api/queries"
import { firstPage, isAddress, type LogRange, parseFilters } from "@/lib/queries/paging"
import { EMPTY_PANEL, nextPanel, type Panel, pollFailure } from "@/lib/polling/panel"

// The query log: the filters, the poll bar, the line of dropped rows and the
// rows. The design is in docs/02-monitor/03-query-log.md.
export function QueryLog() {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <h1 className="text-2xl font-semibold">{t("nav.queries")}</h1>
      {/* The static export needs a Suspense boundary around useSearchParams. */}
      <Suspense fallback={<Loading rows={3} className="h-10" />}>
        <FilteredLog />
      </Suspense>
    </div>
  )
}

// Reads the filters from the query string. A device that is not an address
// gets no read: the device field names the error. New filters mount a new
// poll, so the read of the old filters stops, and its answer never fills the
// new ones.
function FilteredLog() {
  const filters = parseFilters(useSearchParams())
  const valid = filters.device === null || isAddress(filters.device)
  return (
    <>
      <Filters filters={filters} invalid={!valid} />
      {valid ? (
        <LogPanel key={`${filters.range} ${filters.device ?? ""}`} range={filters.range} device={filters.device} />
      ) : null}
    </>
  )
}

function LogPanel({ range, device }: { range: LogRange; device: string | null }) {
  const { t } = useTranslation()
  const [log, setLog] = useState<Panel<Queries>>(EMPTY_PANEL)

  const read = useCallback(
    async (signal: AbortSignal) => {
      const result = await readQueries(firstPage({ range, device }, Date.now()), signal)
      // A stopped read gives a problem of its own. The page has closed or
      // has new filters, so the answer is dropped.
      if (signal.aborted) return
      setLog((panel) => nextPanel(panel, result))
    },
    [range, device],
  )
  const polling = usePolling(read)

  let body: React.ReactNode
  if (log.data === null) {
    body = log.problem ? (
      <Failure problem={log.problem} onRetry={polling.readNow} />
    ) : (
      <Loading rows={8} className="h-10" />
    )
  } else {
    const dropped = log.data.dropped_in_range
    body = (
      <>
        {dropped > 0 ? (
          <p role="status" className="text-ochre text-sm font-medium">
            {t("queries.dropped", { count: dropped })}
          </p>
        ) : null}
        {log.data.rows.length === 0 ? <Empty title={t("queries.empty")} /> : <QueryTable rows={log.data.rows} />}
      </>
    )
  }

  return (
    <>
      <PollBar polling={polling} failure={pollFailure([log])} />
      {body}
    </>
  )
}
