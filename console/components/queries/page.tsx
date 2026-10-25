"use client"

import { useSearchParams } from "next/navigation"
import { Suspense, useCallback, useEffect, useRef, useState } from "react"
import { createPortal } from "react-dom"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading } from "@/components/feedback/states"
import { PollBar } from "@/components/polling/poll-bar"
import { ClearLog } from "@/components/queries/clear-log"
import { Filters } from "@/components/queries/filters"
import { QueryTable, ROW_HEIGHT } from "@/components/queries/table"
import { Button } from "@/components/ui/button"
import { usePolling } from "@/hooks/use-polling"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { type QueryFilter, readQueries } from "@/lib/api/queries"
import { failed } from "@/lib/feedback/toast"
import { EMPTY_PANEL, type Panel, pollFailure } from "@/lib/polling/panel"
import { isAddress } from "@/lib/queries/address"
import { type LogFilters, parseFilters } from "@/lib/queries/filters"
import { applyOlder, applyPoll, firstLog, type LogState, olderQuery, pollPlan } from "@/lib/queries/log"
import { firstPage, showPending } from "@/lib/queries/paging"

// The query log: the title with Clear, the time range, one row with the
// device filter and the poll bar, the line of dropped rows and the rows. The
// design is in docs/02-monitor/03-query-log.md.
export function QueryLog() {
  const { t } = useTranslation()
  // Each clear counts up, so the rows of the page are read again.
  const [clears, setClears] = useState(0)
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <div className="flex items-center justify-between gap-4">
        <h1 className="text-2xl font-semibold">{t("nav.queries")}</h1>
        <ClearLog onCleared={() => setClears((count) => count + 1)} />
      </div>
      {/* The static export needs a Suspense boundary around useSearchParams. */}
      <Suspense fallback={<Loading rows={3} className="h-10" />}>
        <FilteredLog clears={clears} />
      </Suspense>
    </div>
  )
}

// Reads the filters from the query string. A device that is not an address
// gets no read: the device field names the error. New filters mount a new
// poll, so the read of the old filters stops, and its answer never fills the
// new ones. A clear mounts a new poll too, so the page reads the cleared rows.
// The poll bar belongs to the poll, but it sits at the end of the row of the
// device filter. The filters keep an empty place there, and the poll fills it
// through a portal. So a new poll does not mount the device field again, and
// the text in the field stays.
function FilteredLog({ clears }: { clears: number }) {
  const filters = parseFilters(useSearchParams())
  const valid = filters.device === null || isAddress(filters.device)
  const [pollPlace, setPollPlace] = useState<HTMLDivElement | null>(null)
  return (
    <>
      <Filters filters={filters} invalid={!valid} pollPlace={setPollPlace} />
      {valid ? (
        <LogPanel key={`${filters.range} ${filters.device ?? ""} ${clears}`} filters={filters} pollPlace={pollPlace} />
      ) : null}
    </>
  )
}

function LogPanel({ filters, pollPlace }: { filters: LogFilters; pollPlace: HTMLDivElement | null }) {
  const { t } = useTranslation()
  const [log, setLog] = useState<Panel<LogState>>(EMPTY_PANEL)
  const [olderBusy, setOlderBusy] = useState(false)
  const [newestBusy, setNewestBusy] = useState(false)
  const box = useRef<HTMLDivElement>(null)

  // The reads below start from the rows of the last render.
  const rows = useRef<LogState | null>(null)
  useEffect(() => {
    rows.current = log.data
  }, [log.data])

  // "Load older queries" and "Show the newest" each read once, outside the
  // poll. An unmount stops them.
  const alive = useUnmountSignal()
  const readOnce = async (query: QueryFilter) => {
    const signal = alive()
    const result = await readQueries(query, signal)
    return signal.aborted ? null : result
  }

  const toTop = () => box.current?.scrollTo({ top: 0 })

  // The poll reads the rows after the newest one. With no row yet, it reads
  // the first page. After a full poll further down, it waits for "Show the
  // newest" (pollPlan in lib/queries/log.ts).
  const read = useCallback(
    async (signal: AbortSignal) => {
      const plan = pollPlan(rows.current, filters, Date.now())
      if (plan.kind === "wait") return
      const result = await readQueries(plan.kind === "first" ? plan.query : plan.step.query, signal)
      // A stopped read gives a problem of its own. The page has closed or
      // has new filters, so the answer is dropped.
      if (signal.aborted) return
      // The reader is at the top while less than half a row is above the
      // view. Further down, new rows wait, and the table does not move.
      const atTop = (box.current?.scrollTop ?? 0) < ROW_HEIGHT / 2
      setLog((panel) => applyPoll(panel, plan, result, atTop))
    },
    [filters],
  )
  const polling = usePolling(read)

  const loadOlder = async () => {
    const state = rows.current
    if (state === null) return
    const step = olderQuery(state, filters, Date.now())
    if (step === null) {
      setLog((panel) => (panel.data === null ? panel : { ...panel, data: { ...panel.data, complete: true } }))
      return
    }
    setOlderBusy(true)
    let result
    try {
      result = await readOnce(step.query)
    } finally {
      setOlderBusy(false)
    }
    // A stopped read: the page has closed.
    if (result === null) return
    if (!result.ok) {
      failed(result.problem, t)
      return
    }
    setLog((panel) => (panel.data === null ? panel : { ...panel, data: applyOlder(panel.data, step, result.data) }))
  }

  const showWaiting = () => {
    setLog((panel) => (panel.data === null ? panel : { ...panel, data: { ...panel.data, ...showPending(panel.data) } }))
    toTop()
  }

  // More than a full page of new rows came in. The first page is read again,
  // and it replaces the rows. A second click waits for the first read.
  const showNewest = async () => {
    setNewestBusy(true)
    let result
    try {
      result = await readOnce(firstPage(filters, Date.now()))
    } finally {
      setNewestBusy(false)
    }
    if (result === null) return
    if (!result.ok) {
      failed(result.problem, t)
      return
    }
    setLog({ data: firstLog(result.data), problem: null })
    toTop()
  }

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
