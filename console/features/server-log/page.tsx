import { useQueries, useQueryClient } from "@tanstack/react-query"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useCallback, useEffect, useRef, useState } from "react"
import { createPortal } from "react-dom"
import { useTranslation } from "react-i18next"

import { Page, PageHeader } from "@/components/shell/page-header"
import { Empty, Failure, Loading } from "@/components/feedback/states"
import { HelpTip } from "@/components/forms/help-tip"
import { NavLink } from "@/components/nav/link"
import { PollBar } from "@/components/polling/poll-bar"
import { Pager } from "@/components/tables/pager"
import { Button } from "@/components/ui/button"
import { EmptyPage } from "@/components/shell/empty-page"
import { useSession } from "@/contexts/session"
import { usePolling } from "@/hooks/use-polling"
import { anyFilter } from "@/features/server-log/choices"
import { ClearFilters, Filters } from "@/features/server-log/filters"
import { LinePanel } from "@/features/server-log/line-panel"
import {
  afterReset,
  freshLine,
  lastLine,
  type LogPage,
  lineTime,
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
import { LineTable, type OpenLine } from "@/features/server-log/table"
import type { LogLine } from "@/lib/api/logs"
import { canOpen, SERVER_LOG_PATH } from "@/lib/navigation"
import { NEWEST, type Walk } from "@/lib/page-walk"
import { pollFailure } from "@/lib/polling/panel"
import {
  parseServerLog,
  SERVER_LOG_SIZES,
  type ServerLogFilters,
  serverLogHref,
  textFilters,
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

// The page: the title and its intro, the filters, and the lines, one page at a time.
function ServerLog() {
  const { t } = useTranslation()
  const filters = parseServerLog(useSearch({ from: "/dashboard/logs" }))
  const navigate = useNavigate()
  const [pollPlace, setPollPlace] = useState<HTMLDivElement | null>(null)
  const [sized, setSized] = useState(false)
  const bar = useRef<HTMLDivElement>(null)
  // The open line, the time of its open, and the button of its row, which can go with a poll.
  const [opened, setOpened] = useState<{ line: LogLine; at: number } | null>(null)
  const opener = useRef<HTMLElement | null>(null)
  const onOpen = useCallback<OpenLine>((line, element) => {
    opener.current = element
    setOpened({ line, at: Date.now() })
  }, [])
  const focusBar = () => bar.current?.focus({ preventScroll: true })
  const sizing: Sizing = {
    focus: sized,
    onFocused: () => setSized(false),
    onSize: (size) => {
      setSized(true)
      void navigate({ ...serverLogHref({ ...filters, size }), resetScroll: false })
    },
  }
  return (
    <Page>
      <PageHeader title={t("serverLog.title")} mark={<About />} about={t("serverLog.intro")} />
      <Filters filters={filters} bar={bar} pollPlace={setPollPlace} />
      {/* New filters mount a new panel, so the read of the old filters never fills the new ones,
          and the walk, the pause and the note of a restart start again. The poll bar belongs to
          the poll, so the panel puts it in the place that the filters keep for it. */}
      <LogPanel
        key={JSON.stringify([filters.level, filters.range, filters.size, filters.text ?? "", filters.source ?? ""])}
        filters={filters}
        pollPlace={pollPlace}
        sizing={sizing}
        onOpen={onOpen}
        onCleared={focusBar}
      />
      {/* The panel of a line is outside the lines, so it closes with its animation when new filters
          mount new lines. The button that opened it is then gone, and the filters take the focus. */}
      <LinePanel
        line={opened?.line ?? null}
        openedAt={opened?.at ?? 0}
        onSource={
          opened !== null && opened.line.target === filters.source
            ? null
            : (source) => {
                setOpened(null)
                void navigate({ ...serverLogHref({ ...filters, source }), resetScroll: false })
              }
        }
        onClose={() => setOpened(null)}
        finalFocus={() => (opener.current?.isConnected ? opener.current : bar.current)}
      />
    </Page>
  )
}

// What the search matches, and what the server keeps, behind the button beside the title.
function About() {
  const { t } = useTranslation()
  return (
    <HelpTip label={t("serverLog.title")} help={t("serverLog.findHelp")} about={t("serverLog.about")}>
      <p>
        {t("serverLog.kept")}{" "}
        <NavLink to="/settings/node/" search={{ setting: "log_level" }} className="underline underline-offset-4">
          {t("serverLog.keptLink")}
        </NavLink>
      </p>
    </HelpTip>
  )
}

// The choice of a size. `focus` says that the user just picked a size, so the choice box of the
// new panel takes the focus, and `onFocused` ends that.
type Sizing = { focus: boolean; onFocused: () => void; onSize: (size: ServerLogSize) => void }

type LogPanelProps = {
  filters: ServerLogFilters
  pollPlace: HTMLDivElement | null
  sizing: Sizing
  onOpen: OpenLine
  // "Clear filters" of a page with no line goes with that page, so the focus moves.
  onCleared: () => void
}

// The reader sees the top of the table while less than half a row is above the view.
const HALF_ROW = 20

// The pages are the queries of features/server-log/reads.ts, one for each page of the walk.
// The newest page and the page that shows are enabled. The pages between them stay in
// the cache, so "Newer" shows them again with no read.
function LogPanel({ filters, pollPlace, sizing, onOpen, onCleared }: LogPanelProps) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const [held, setHeld] = useState<Walk>(NEWEST)
  const [restarted, setRestarted] = useState(false)
  const [polled, setPolled] = useState<PollProblem | null>(null)
  // The count of the runs of the server that the panel saw, so the rows of a new run never reuse the
  // rows of the old one, whose seqs they can share.
  const [run, setRun] = useState(0)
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
  // A page with a cursor whose answer has reset holds the newest lines of a new
  // run, not an older page (afterReset). The newest page shows at once, and the
  // walk restarts.
  const { walk, restart } = afterReset(held, held.length > 0 ? last?.data : undefined)
  const onNewest = walk.length === 0
  const page = onNewest ? newest : last

  // The walk goes back to the newest page first, so the next render drops the page of the new
  // run. Then the pages with a cursor go with no read, and the newest page reads again.
  const restartWalk = useCallback(() => {
    setHeld(NEWEST)
    setRun((was) => was + 1)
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
      if (!newRun) return
      setRestarted(true)
      setRun((was) => was + 1)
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
      if (outcome.note) {
        setRestarted(true)
        setRun((was) => was + 1)
      }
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
    // The range of a read starts at the clock of that read, so the last line takes its time.
    const end = lastLine(data, filters.range, page?.dataUpdatedAt ?? 0)
    body = (
      <>
        {/* The notes come from the newest page, which each count brings up to date, so a log that
            stops while the reader is on an older page still says so. */}
        <Notes page={top ?? data} />
        <FreshLine page={top} size={filters.size} busy={reading} onShow={showNewest} />
        {parts === "rows" ? (
          <LineTable lines={data.lines} range={filters.range} box={box} run={run} onOpen={onOpen} />
        ) : parts === "empty" ? (
          <EmptyLines filters={filters} onCleared={onCleared} />
        ) : (
          <Empty title={t(PART_KEYS[parts])} />
        )}
        {end === null ? null : (
          <p className="text-muted-foreground text-sm">
            {end.kind === "end"
              ? t("serverLog.end", { time: lineTime(end.at, filters.range).text })
              : t("serverLog.endRange")}
          </p>
        )}
      </>
    )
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

// The newest page with no line of the level, or with no line that matches the text and the
// source. A quieter level can show more, except under Trace.
function EmptyLines({ filters, onCleared }: { filters: ServerLogFilters; onCleared: () => void }) {
  const { t } = useTranslation()
  const { title, description } = emptyText(filters.level, textFilters(filters))
  return (
    <Empty
      title={t(title)}
      description={description === null ? undefined : t(description)}
      action={anyFilter(filters) ? <ClearFilters filters={filters} onCleared={onCleared} /> : undefined}
    />
  )
}

// The notes of the page that shows: the lines that never reached the ring, in ochre, and a log
// that stopped after a fault, in crimson. Each note has its words, so the color is never alone.
function Notes({ page }: { page: LogPage }) {
  const { t } = useTranslation()
  return (
    <>
      {page.lost > 0 ? (
        <p role="status" className="text-ochre text-sm">
          {t("serverLog.lost", { count: page.lost })}
        </p>
      ) : null}
      {page.stopped ? (
        <p role="status" className="text-crimson text-sm">
          {t("serverLog.stopped")}
        </p>
      ) : null}
    </>
  )
}

// The line of new lines: one button that shows the newest page. Away from the
// top of the newest page the poll counts the new lines, and the lines do not
// move.
function FreshLine({
  page,
  size,
  busy,
  onShow,
}: {
  page: LogPage | undefined
  size: number
  busy: boolean
  onShow: () => void
}) {
  const { t } = useTranslation()
  const line = page === undefined ? null : freshLine(page.fresh, size)
  // The live region stays in the page, so a screen reader hears the first count too.
  return (
    <div aria-live="polite" className="empty:hidden">
      {line === null ? null : (
        <Button variant="outline" size="sm" disabled={busy} onClick={onShow}>
          {t(line.key, line.values)}
        </Button>
      )}
    </div>
  )
}
