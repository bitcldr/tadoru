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
import { applyNewer, applyOlder, firstLog, type LogState, newerQuery, olderQuery } from "@/lib/queries/log"
import { firstPage, isAddress, type LogRange, parseFilters, showPending } from "@/lib/queries/paging"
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
  const [log, setLog] = useState<Panel<LogState>>(EMPTY_PANEL)
  const [olderBusy, setOlderBusy] = useState(false)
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
  // the first page.
  const read = useCallback(
    async (signal: AbortSignal) => {
      const filters = { range, device }
      const step = rows.current === null ? null : newerQuery(rows.current, filters, Date.now())
      const result = await readQueries(step?.query ?? firstPage(filters, Date.now()), signal)
      // A stopped read gives a problem of its own. The page has closed or
      // has new filters, so the answer is dropped.
      if (signal.aborted) return
      // The reader is at the top while less than half a row is above the
      // view. Further down, new rows wait, and the table does not move.
      const atTop = (box.current?.scrollTop ?? 0) < ROW_HEIGHT / 2
      setLog((panel) => {
        if (!result.ok) return nextPanel(panel, result)
        if (step === null || panel.data === null) return nextPanel(panel, { ok: true, data: firstLog(result.data) })
        return nextPanel(panel, { ok: true, data: applyNewer(panel.data, step, result.data, atTop) })
      })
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
    const result = await readOnce(step.query)
    if (result === null) return
    setOlderBusy(false)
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
  // and it replaces the rows.
  const showNewest = async () => {
    const result = await readOnce(firstPage({ range, device }, Date.now()))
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
      <Failure problem={log.problem} onRetry={polling.readNow} />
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
            <Button variant="link" className="h-auto p-0" onClick={showNewest}>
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
