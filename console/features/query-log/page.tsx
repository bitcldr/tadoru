import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useCallback, useRef, useState } from "react"
import { createPortal } from "react-dom"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading } from "@/components/feedback/states"
import { PollBar } from "@/components/polling/poll-bar"
import { ClearLog } from "@/features/query-log/clear-log"
import { Filters } from "@/features/query-log/filters"
import { Pager } from "@/features/query-log/pager"
import { QueryTable, ROW_HEIGHT } from "@/features/query-log/table"
import { NavLink } from "@/components/nav/link"
import { Button } from "@/components/ui/button"
import { useIsMobile } from "@/hooks/use-mobile"
import { usePolling } from "@/hooks/use-polling"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { keys } from "@/lib/api/keys"
import type { Problem } from "@/lib/api/problem"
import type { Query } from "@/lib/api/queries"
import { failed } from "@/lib/feedback/toast"
import { pollFailure } from "@/lib/polling/panel"
import { isAddress } from "@/features/query-log/address"
import {
  type LogFilters,
  logHref,
  type LogSort,
  newestFirst,
  nextSort,
  type PageSize,
  parseFilters,
} from "@/lib/polling/log-filters"
import { type LogState, newestRow, pageParts } from "@/features/query-log/log"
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
// the text in the field stays. A new sort mounts a new poll too, so the
// cursor of the old sort goes, and the page reads the first page of the new one.
// A new size mounts a new poll too. The select of the old panel goes with it,
// so the select of the new panel takes the focus when it mounts (`sizing`).
function FilteredLog() {
  const filters = parseFilters(useSearch({ from: "/dashboard/queries" }))
  const navigate = useNavigate()
  const valid = filters.device === null || isAddress(filters.device)
  const [pollPlace, setPollPlace] = useState<HTMLDivElement | null>(null)
  const [sized, setSized] = useState(false)
  const sizing: Sizing = {
    focus: sized,
    onFocused: () => setSized(false),
    onSize: (size) => {
      setSized(true)
      void navigate({ ...logHref({ ...filters, size }), resetScroll: false })
    },
  }
  const onSort = (sort: LogSort) =>
    void navigate({ ...logHref({ ...filters, ...nextSort(filters, sort) }), resetScroll: false })
  return (
    <>
      <Filters filters={filters} invalid={!valid} pollPlace={setPollPlace} />
      {valid ? (
        <LogPanel
          key={`${filters.range} ${filters.device ?? ""} ${filters.sort} ${filters.order} ${filters.size}`}
          filters={filters}
          pollPlace={pollPlace}
          onSort={onSort}
          sizing={sizing}
        />
      ) : null}
    </>
  )
}

// The problem of a failed poll, with the newest row when it failed. It shows while that row is
// still the newest, so a clear or "Show the newest" drops it.
type PollProblem = { problem: Problem; newest: Query | undefined }

// The rows are the query of features/query-log/reads.ts. The poll, "Load older queries" and
// "Show the newest" merge their rows into it.
type LogPanelProps = {
  filters: LogFilters
  pollPlace: HTMLDivElement | null
  onSort: (sort: LogSort) => void
  sizing: Sizing
}

// The choice of a size. `focus` says that the user just picked a size, so the
// select of the new panel takes the focus, and `onFocused` ends that.
type Sizing = { focus: boolean; onFocused: () => void; onSize: (size: PageSize) => void }

function LogPanel({ filters, pollPlace, onSort, sizing }: LogPanelProps) {
  const { t } = useTranslation()
  const phone = useIsMobile()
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
    const { dropped, pending, full, cursor, rows } = log.data
    const parts = pageParts(log.data)
    body = (
      <>
        {dropped > 0 ? (
          <p role="status" className="text-ochre text-sm font-medium">
            {t("queries.dropped", { count: dropped })}
          </p>
        ) : null}
        <div aria-live="polite" className="empty:hidden">
          {cursor && cursor.fresh > 0 ? (
            <Button variant="link" className="h-auto p-0" disabled={newestBusy} onClick={showNewest}>
              {t("queries.newSorted", { count: cursor.fresh })}
            </Button>
          ) : full ? (
            <Button variant="link" className="h-auto p-0" disabled={newestBusy} onClick={showNewest}>
              {t("queries.newRowsFull", { size: filters.size })}
            </Button>
          ) : pending.length > 0 ? (
            <Button variant="link" className="h-auto p-0" onClick={showWaiting}>
              {t("queries.newRows", { count: pending.length })}
            </Button>
          ) : null}
        </div>
        {/* The heads show the sort on a wide screen. A phone has no heads,
            and an empty page has no table, so a line names the sort. */}
        {!newestFirst(filters) && (phone || rows.length === 0) ? <SortLine filters={filters} /> : null}
        {/* Under a sort, a page can hold no row and still have a next one. */}
        {rows.length > 0 ? (
          <QueryTable rows={rows} box={box} range={filters.range} sort={filters} onSort={onSort} />
        ) : parts.empty ? (
          <Empty title={t("queries.empty")} />
        ) : null}
        {parts.empty ? null : (
          <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
            <Pager size={filters.size} {...sizing} />
            {parts.next ? (
              <Button variant="outline" disabled={olderBusy} onClick={loadOlder}>
                {t(cursor ? "queries.more" : "queries.older")}
              </Button>
            ) : null}
          </div>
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

// The sort of the page in words, with a link back to newest first.
function SortLine({ filters }: { filters: LogFilters }) {
  const { t } = useTranslation()
  return (
    <p className="text-muted-foreground flex flex-wrap items-baseline gap-x-3 text-sm">
      {t(`queries.sorted.${filters.sort}.${filters.order}`)}
      <NavLink
        {...logHref({ ...filters, sort: "time", order: "desc" })}
        resetScroll={false}
        className="text-primary focus-visible:outline-ring rounded-sm font-medium underline-offset-4 hover:underline focus-visible:outline-2"
      >
        {t("queries.sorted.reset")}
      </NavLink>
    </p>
  )
}
