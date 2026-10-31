import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useSearch } from "@tanstack/react-router"
import { useCallback, useRef, useState } from "react"
import { createPortal } from "react-dom"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading } from "@/components/feedback/states"
import { PollBar } from "@/components/polling/poll-bar"
import { ClearLog } from "@/features/query-log/clear-log"
import { Filters } from "@/features/query-log/filters"
import { QueryTable, ROW_HEIGHT } from "@/features/query-log/table"
import { Button } from "@/components/ui/button"
import { usePolling } from "@/hooks/use-polling"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { keys } from "@/lib/api/keys"
import type { Problem } from "@/lib/api/problem"
import type { Query } from "@/lib/api/queries"
import { failed } from "@/lib/feedback/toast"
import { pollFailure } from "@/lib/polling/panel"
import { isAddress } from "@/features/query-log/address"
import { type LogFilters, parseFilters } from "@/lib/polling/log-filters"
import { type LogState, newestRow } from "@/features/query-log/log"
import { showPending } from "@/features/query-log/paging"
import { logOf, logQuery, pollLog, readNewest, readOlder } from "@/features/query-log/reads"

// The query log: the title with Clear, the time range, one row with the
// device filter and the poll bar, the line of dropped rows and the rows. The
// design is in docs/02-monitor/03-query-log.md.
export function QueryLog() {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <div className="flex items-center justify-between gap-4">
        <h1 className="text-2xl font-semibold">{t("nav.queries")}</h1>
        <ClearLog />
      </div>
      <FilteredLog />
    </div>
  )
}

// Reads the filters from the query string. A device that is not an address
// gets no read: the device field names the error. New filters mount a new
// poll, so the read of the old filters stops, and its answer never fills the
// new ones. A clear resets the rows, so the page reads the cleared rows.
// The poll bar belongs to the poll, but it sits at the end of the row of the
// device filter. The filters keep an empty place there, and the poll fills it
// through a portal. So a new poll does not mount the device field again, and
// the text in the field stays.
function FilteredLog() {
  const filters = parseFilters(useSearch({ from: "/dashboard/queries" }))
  const valid = filters.device === null || isAddress(filters.device)
  const [pollPlace, setPollPlace] = useState<HTMLDivElement | null>(null)
  return (
    <>
      <Filters filters={filters} invalid={!valid} pollPlace={setPollPlace} />
      {valid ? (
        <LogPanel key={`${filters.range} ${filters.device ?? ""}`} filters={filters} pollPlace={pollPlace} />
      ) : null}
    </>
  )
}

// The problem of a failed poll, with the newest row when it failed. It shows while that row is
// still the newest, so a clear or "Show the newest" drops it.
type PollProblem = { problem: Problem; newest: Query | undefined }

// The rows are the query of features/query-log/reads.ts. The poll, "Load older queries" and
// "Show the newest" merge their rows into it.
function LogPanel({ filters, pollPlace }: { filters: LogFilters; pollPlace: HTMLDivElement | null }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const query = useQuery(logQuery(filters))
  const [polled, setPolled] = useState<PollProblem | null>(null)
  const [olderBusy, setOlderBusy] = useState(false)
  const [newestBusy, setNewestBusy] = useState(false)
  const box = useRef<HTMLDivElement>(null)

  // "Load older queries" and "Show the newest" each read once, outside the
  // poll. An unmount stops them.
  const alive = useUnmountSignal()

  const toTop = () => box.current?.scrollTo({ top: 0 })

  // The poll reads the rows after the newest one. With no row yet, it reads
  // the first page. After a full poll further down, it waits for "Show the
  // newest" (pollPlan in features/query-log/log.ts). The reader is at the top
  // while less than half a row is above the view. Further down, new rows
  // wait, and the table does not move.
  const read = useCallback(
    async (signal: AbortSignal) => {
      const atTop = () => (box.current?.scrollTop ?? 0) < ROW_HEIGHT / 2
      const problem = await pollLog(client, filters, atTop, signal)
      if (signal.aborted) return
      const state = logOf(client, filters)
      setPolled(problem && { problem, newest: state && newestRow(state) })
    },
    [client, filters],
  )
  const polling = usePolling(read)

  const loadOlder = async () => {
    setOlderBusy(true)
    let problem
    try {
      problem = await readOlder(client, filters, alive())
    } finally {
      setOlderBusy(false)
    }
    if (problem) failed(problem, t)
  }

  const showWaiting = () => {
    client.setQueryData<LogState>(keys.queryPage(filters), (state) => state && { ...state, ...showPending(state) })
    toTop()
  }

  // More than a full page of new rows came in. The first page is read again,
  // and it replaces the rows. A second click waits for the first read.
  const showNewest = async () => {
    setNewestBusy(true)
    const signal = alive()
    let problem
    try {
      problem = await readNewest(client, filters, signal)
    } finally {
      setNewestBusy(false)
    }
    if (problem) failed(problem, t)
    else if (!signal.aborted) toTop()
  }

  const data = query.data ?? null
  const pollProblem = data && polled && polled.newest === newestRow(data) ? polled.problem : null
  const log = { data, problem: pollProblem ?? query.error }

  let body: React.ReactNode
  if (log.data === null) {
    body = log.problem ? (
      <Failure problem={log.problem} onRetry={polling.readNow} busy={polling.reading} />
    ) : (
      <Loading rows={8} className="h-10" />
    )
  } else {
    const { dropped, pending, full, complete } = log.data
    body = (
      <>
        {dropped > 0 ? (
          <p role="status" className="text-ochre text-sm font-medium">
            {t("queries.dropped", { count: dropped })}
          </p>
        ) : null}
        <div aria-live="polite" className="empty:hidden">
          {full ? (
            <Button variant="link" className="h-auto p-0" disabled={newestBusy} onClick={showNewest}>
              {t("queries.newRowsFull")}
            </Button>
          ) : pending.length > 0 ? (
            <Button variant="link" className="h-auto p-0" onClick={showWaiting}>
              {t("queries.newRows", { count: pending.length })}
            </Button>
          ) : null}
        </div>
        {log.data.rows.length === 0 ? (
          <Empty title={t("queries.empty")} />
        ) : (
          <QueryTable rows={log.data.rows} box={box} range={filters.range} />
        )}
        {complete || log.data.rows.length === 0 ? null : (
          <Button variant="outline" className="self-center" disabled={olderBusy} onClick={loadOlder}>
            {t("queries.older")}
          </Button>
        )}
      </>
    )
  }

  return (
    <>
      {pollPlace === null ? null : createPortal(<PollBar polling={polling} failure={pollFailure([log])} />, pollPlace)}
      {body}
    </>
  )
}
