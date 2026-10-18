"use client"

import { useSearchParams } from "next/navigation"
import { Suspense, useCallback, useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading } from "@/components/feedback/states"
import { PollBar } from "@/components/polling/poll-bar"
import { Filters } from "@/components/queries/filters"
import { QueryTable, ROW_HEIGHT } from "@/components/queries/table"
import { Button } from "@/components/ui/button"
import { usePolling } from "@/hooks/use-polling"
import { type QueryFilter, readQueries } from "@/lib/api/queries"
import { failed } from "@/lib/feedback/toast"
import { EMPTY_PANEL, type Panel, pollFailure } from "@/lib/polling/panel"
import { isAddress } from "@/lib/queries/address"
import { type LogRange, parseFilters } from "@/lib/queries/filters"
import { applyOlder, applyPoll, firstLog, type LogState, olderQuery, pollPlan } from "@/lib/queries/log"
import { firstPage, showPending } from "@/lib/queries/paging"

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
  const clicks = useRef(new Set<AbortController>())
  useEffect(() => {
    const flights = clicks.current
    return () => flights.forEach((flight) => flight.abort())
  }, [])
  const readOnce = useCallback(async (query: QueryFilter) => {
    const flight = new AbortController()
    clicks.current.add(flight)
    try {
      const result = await readQueries(query, flight.signal)
      return flight.signal.aborted ? null : result
    } finally {
      clicks.current.delete(flight)
    }
  }, [])

  const toTop = () => box.current?.scrollTo({ top: 0 })

  // The poll reads the rows after the newest one. With no row yet, it reads
  // the first page. After a full poll further down, it waits for "Show the
  // newest" (pollPlan in lib/queries/log.ts).
  const read = useCallback(
    async (signal: AbortSignal) => {
      const plan = pollPlan(rows.current, { range, device }, Date.now())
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
    [range, device],
  )
  const polling = usePolling(read)

  const loadOlder = async () => {
    const state = rows.current
    if (state === null) return
    const step = olderQuery(state, { range, device }, Date.now())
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
      result = await readOnce(firstPage({ range, device }, Date.now()))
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
          <QueryTable rows={log.data.rows} box={box} range={range} />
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
      <PollBar polling={polling} failure={pollFailure([log])} />
      {body}
    </>
  )
}
