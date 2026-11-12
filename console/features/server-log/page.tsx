import { useQueries, useQueryClient } from "@tanstack/react-query"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useCallback, useEffect, useRef, useState } from "react"
import { createPortal } from "react-dom"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading } from "@/components/feedback/states"
import { PollBar } from "@/components/polling/poll-bar"
import { Pager } from "@/components/tables/pager"
import { EmptyPage } from "@/components/shell/empty-page"
import { useSession } from "@/contexts/session"
import { usePolling } from "@/hooks/use-polling"
import { Filters } from "@/features/server-log/filters"
import {
  afterReset,
  pageParts,
  pagerOf,
  pollOutcome,
  type PollProblem,
  shownPollProblem,
} from "@/features/server-log/lines"
import {
  emptyText,
  leaveNewest,
  newestOf,
  pageQuery,
  pollServerLog,
  readNewest,
  restartServerLog,
  shownProblem,
} from "@/features/server-log/reads"
import { LineTable } from "@/features/server-log/table"
import { canOpen, SERVER_LOG_PATH } from "@/lib/navigation"
import { NEWEST, type Walk } from "@/lib/page-walk"
import { pollFailure } from "@/lib/polling/panel"
import {
  parseServerLog,
  SERVER_LOG_SIZES,
  type ServerLogFilters,
  serverLogHref,
  type ServerLogLevel,
  type ServerLogSize,
} from "@/lib/polling/server-log-filters"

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

// The page: the title and its intro, the filters, and the lines, one page at a time. The design
// is in docs/07-parity/05-server-log.md.
function ServerLog() {
  const { t } = useTranslation()
  const filters = parseServerLog(useSearch({ from: "/dashboard/logs" }))
  const navigate = useNavigate()
  const [pollPlace, setPollPlace] = useState<HTMLDivElement | null>(null)
  const [sized, setSized] = useState(false)
  const sizing: Sizing = {
    focus: sized,
    onFocused: () => setSized(false),
    onSize: (size) => {
      setSized(true)
      void navigate({ ...serverLogHref({ ...filters, size }), resetScroll: false })
    },
  }
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <div className="flex flex-col gap-2">
        <h1 className="text-2xl font-semibold">{t("serverLog.title")}</h1>
        <p className="text-muted-foreground max-w-prose">{t("serverLog.intro")}</p>
      </div>
      <Filters filters={filters} pollPlace={setPollPlace} />
      {/* New filters mount a new panel, so the read of the old filters never fills the new ones,
          and the walk, the pause and the note of a restart start again. The poll bar belongs to
          the poll, so the panel puts it in the place that the filters keep for it. */}
      <LogPanel
        key={`${filters.level} ${filters.range} ${filters.size}`}
        filters={filters}
        pollPlace={pollPlace}
        sizing={sizing}
      />
    </div>
  )
}

// The choice of a size. `focus` says that the user just picked a size, so the select of the new
// panel takes the focus, and `onFocused` ends that.
type Sizing = { focus: boolean; onFocused: () => void; onSize: (size: ServerLogSize) => void }

type LogPanelProps = { filters: ServerLogFilters; pollPlace: HTMLDivElement | null; sizing: Sizing }

// The reader sees the top of the table while less than half a row is above the view.
const HALF_ROW = 18

// The pages are the queries of features/server-log/reads.ts, one for each page of the walk
// (ADR-073). The newest page and the page that shows are enabled. The pages between them stay in
// the cache, so "Newer" shows them again with no read.
function LogPanel({ filters, pollPlace, sizing }: LogPanelProps) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const [held, setHeld] = useState<Walk>(NEWEST)
  const [restarted, setRestarted] = useState(false)
  const [polled, setPolled] = useState<PollProblem | null>(null)
  const box = useRef<HTMLDivElement>(null)
  const region = useRef<HTMLDivElement>(null)
  const cursors = [null, ...held]
  const pages = useQueries({
    queries: cursors.map((before, at) => ({
      ...pageQuery(filters, before),
      enabled: at === 0 || at === cursors.length - 1,
    })),
  })
  const newest = pages[0]
  const last = pages[pages.length - 1]
  // A page with a cursor whose answer has reset holds the newest lines of a new run, not an older
  // page (afterReset, ADR-073.4). The newest page shows at once, and the walk restarts.
  const { walk, restart } = afterReset(held, held.length > 0 ? last?.data : undefined)
  const onNewest = walk.length === 0
  const page = onNewest ? newest : last

  // The walk goes back to the newest page first, so the next render drops the page of the new
  // run. Then the pages with a cursor go with no read, and the newest page reads again.
  const restartWalk = useCallback(() => {
    setHeld(NEWEST)
    setRestarted(true)
    void restartServerLog(client, filters)
  }, [client, filters])
  // The state changes in a timer, because an effect sets no state in its own body.
  useEffect(() => {
    if (!restart) return
    const timer = setTimeout(restartWalk, 0)
    return () => clearTimeout(timer)
  }, [restart, restartWalk])

  // A move to another page starts at the top of the table, and the focus goes to the lines one
  // frame later, as the pager of the query log does. So a screen reader hears the new page.
  const shown = () => {
    box.current?.scrollTo({ top: 0 })
    setTimeout(() => region.current?.focus({ preventScroll: true }), 0)
  }
  const move = (next: Walk | null) => {
    if (next === null) return
    // "Older" from the newest page stops a read of it in flight, so the newest page keeps the
    // copy whose older the walk takes (leaveNewest).
    if (onNewest) void leaveNewest(client, filters)
    setHeld(next)
    shown()
  }
  const showNewest = () => {
    setHeld(NEWEST)
    void readNewest(client, filters).then((newRun) => {
      if (newRun) setRestarted(true)
    })
    shown()
  }

  // The poll reads the newest page again while the reader sees its top (pollPlan of
  // features/server-log/lines.ts). A count, or a new read of the newest page, can find a new run
  // of the server (pollOutcome).
  const read = useCallback(
    async (signal: AbortSignal) => {
      const atTop = (box.current?.scrollTop ?? 0) < HALF_ROW
      const outcome = pollOutcome(await pollServerLog(client, filters, { newest: onNewest, atTop }, signal))
      if (signal.aborted) return
      if (outcome.restart) {
        restartWalk()
        return
      }
      if (outcome.note) setRestarted(true)
      setPolled(outcome.problem && { problem: outcome.problem, newest: newestOf(client, filters) })
    },
    [client, filters, onNewest, restartWalk],
  )
  const polling = usePolling(read)

  const top = newest?.data
  const failure = pollFailure([{ data: top ?? null, problem: shownPollProblem(polled, top) ?? newest?.error ?? null }])
  const reading = newest?.isFetching ?? false

  let body: React.ReactNode
  const data = page?.data
  if (data === undefined) {
    body = page?.error ? (
      <Failure problem={shownProblem(page.error, t)} onRetry={() => void page.refetch()} busy={page.isFetching} />
    ) : (
      <Loading rows={8} className="h-9" />
    )
  } else {
    const parts = pageParts(data, onNewest, filters.range)
    if (parts === "rows") body = <LineTable lines={data.lines} range={filters.range} box={box} />
    else if (parts === "empty") body = <EmptyLines level={filters.level} />
    else body = <Empty title={t(PART_KEYS[parts])} />
  }
  const pager = pagerOf(walk, data)

  return (
    <>
      {pollPlace === null ? null : createPortal(<PollBar polling={polling} failure={failure} />, pollPlace)}
      {restarted ? (
        <p role="status" className="text-sm">
          {t("serverLog.restarted")}
        </p>
      ) : null}
      {/* The region of the lines takes the focus after a move to another page. */}
      <div
        ref={region}
        role="region"
        tabIndex={-1}
        aria-label={t("serverLog.rows")}
        className="focus-visible:outline-ring flex flex-col gap-6 rounded-lg outline-none focus-visible:outline-2"
      >
        {body}
      </div>
      {pager.shown ? (
        <Pager
          words={{ label: t("serverLog.pages.label"), size: t("serverLog.pages.size") }}
          sizes={SERVER_LOG_SIZES}
          size={filters.size}
          {...sizing}
          byTime
          onNewer={pager.newer === null ? null : () => move(pager.newer)}
          onOlder={pager.older === null ? null : () => move(pager.older)}
          onNewest={pager.toNewest ? showNewest : null}
          busy={reading}
        />
      ) : null}
    </>
  )
}

// The words of a page with no line, other than the newest page with no line of the level.
const PART_KEYS = { none: "serverLog.none", gone: "serverLog.gone", endRange: "serverLog.endRange" } as const

// The newest page with no line of the level. A quieter level can show more, except under Trace.
function EmptyLines({ level }: { level: ServerLogLevel }) {
  const { t } = useTranslation()
  const { title, description } = emptyText(level)
  return <Empty title={t(title)} description={description === null ? undefined : t(description)} />
}
