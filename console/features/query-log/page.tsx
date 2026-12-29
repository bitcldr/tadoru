import { useQueries, useQueryClient } from "@tanstack/react-query"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useCallback, useEffect, useId, useRef, useState } from "react"
import { createPortal } from "react-dom"
import { useTranslation } from "react-i18next"

import { Page, PageHeader } from "@/components/shell/page-header"
import { Empty, Failure, Loading } from "@/components/feedback/states"
import { PollBar } from "@/components/polling/poll-bar"
import { ClearLog } from "@/features/query-log/clear-log"
import { ClearFilters, Filters } from "@/features/query-log/filters"
import { QueryTable, ROW_HEIGHT } from "@/features/query-log/table"
import { anyFilter, type FilterHead } from "@/features/query-log/choices"
import type { HeadFocus, Refusals } from "@/features/query-log/heads"
import { NavLink } from "@/components/nav/link"
import { Pager } from "@/components/tables/pager"
import { Button } from "@/components/ui/button"
import { FieldError } from "@/components/ui/field"
import { useIsMobile } from "@/hooks/use-mobile"
import { usePolling } from "@/hooks/use-polling"
import type { Problem } from "@/lib/api/problem"
import type { Query } from "@/lib/api/queries"
import { problemText } from "@/lib/feedback/problem-message"
import { pollFailure } from "@/lib/polling/panel"
import { isAddress } from "@/lib/address-form"
import { NEWEST, newerWalk, olderWalk, type Walk } from "@/lib/page-walk"
import {
  isNamePart,
  type LogFilters,
  logHref,
  type LogSort,
  newestFirst,
  nextSort,
  PAGE_SIZES,
  type PageSize,
  parseFilters,
} from "@/lib/polling/log-filters"
import { type LogPage, pageParts } from "@/features/query-log/log"
import { afterProblem, nameRefused } from "@/features/query-log/paging"
import {
  leaveNewest,
  newestOf,
  pageQuery,
  pollLog,
  readNewest,
  restartLog,
  shownProblem,
} from "@/features/query-log/reads"

// The query log: the title with Clear, the time range with the poll bar, the
// filters, the line of dropped rows and the rows.
export function QueryLog() {
  const { t } = useTranslation()
  return (
    <Page fit>
      <PageHeader title={t("nav.queries")} about={t("queries.intro")} actions={<ClearLog />} />
      <FilteredLog />
    </Page>
  )
}

// Reads the filters from the query string. A device that is not an address,
// or a part of a name that the server does not take, gets no read: the table
// names the error in the place of the rows, under its head, where the filter
// can change.
// Each filter is in the key of the panel, so new filters mount a new poll,
// the read of the old filters stops, and its answer never fills the new ones.
// A clear resets the rows, so the page reads the cleared rows. The poll bar
// belongs to the poll, but it sits at the end of the row of the range. The
// filters keep an empty place there, and the poll fills it through a portal.
// So a new poll does not mount the bar again. A new
// sort mounts a new poll too, so the cursor of the old sort goes, and the page
// reads the first page of the new one. A new size mounts a new panel too. The
// box of the size of the old panel goes with it, so the box of the new panel
// takes the focus when it mounts (`sizing`). A pick in a head mounts a new
// panel the same way, so the head of the new panel takes the focus
// (`heads`), whether the panel reads or shows a refused text.
function FilteredLog() {
  const filters = parseFilters(useSearch({ from: "/dashboard/queries" }))
  const navigate = useNavigate()
  const deviceError = useId()
  const nameError = useId()
  const refusals: Refusals = {
    device: filters.device !== null && !isAddress(filters.device) ? deviceError : null,
  }
  const nameInvalid = filters.name !== null && !isNamePart(filters.name)
  const valid = refusals.device === null && !nameInvalid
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
  const [focusHead, setFocusHead] = useState<FilterHead | null>(null)
  const heads: HeadFocus = { head: focusHead, onFocused: () => setFocusHead(null), onMove: setFocusHead }
  const onSort = (sort: LogSort) =>
    void navigate({ ...logHref({ ...filters, ...nextSort(filters, sort) }), resetScroll: false })
  return (
    <>
      <Filters filters={filters} nameInvalid={nameInvalid} nameError={nameError} pollPlace={setPollPlace} />
      {valid ? (
        <LogPanel
          key={JSON.stringify(filters)}
          filters={filters}
          pollPlace={pollPlace}
          onSort={onSort}
          sizing={sizing}
          heads={heads}
          nameError={nameError}
        />
      ) : (
        <RefusedLog
          key={JSON.stringify(filters)}
          filters={filters}
          refusals={refusals}
          nameError={nameInvalid ? nameError : null}
          heads={heads}
          onSort={onSort}
        />
      )}
    </>
  )
}

// The table of a refused device or name: the head with its filters, and the
// error of each refused text in the place of the rows. The field of each
// error names it with aria-describedby. A move between a refused and a valid
// text gives the focus to the head too (`heads`).
function RefusedLog({
  filters,
  refusals,
  nameError,
  heads,
  onSort,
}: {
  filters: LogFilters
  refusals: Refusals
  // The id of the error of a refused name, or null where the name is not refused.
  nameError: string | null
  heads: HeadFocus
  onSort: (sort: LogSort) => void
}) {
  const { t } = useTranslation()
  const box = useRef<HTMLDivElement>(null)
  const errors = (
    <div className="flex flex-col gap-1">
      {refusals.device === null ? null : <FieldError id={refusals.device}>{t("queries.deviceInvalid")}</FieldError>}
      {nameError === null ? null : <FieldError id={nameError}>{t("queries.nameInvalid")}</FieldError>}
    </div>
  )
  return (
    <QueryTable
      rows={NO_ROWS}
      state={errors}
      box={box}
      filters={filters}
      refusals={refusals}
      focus={heads}
      onSort={onSort}
    />
  )
}

// A panel that reads has no refused text, and a state has no row.
const NO_REFUSALS: Refusals = { device: null }
const NO_ROWS: Query[] = []

// The problem of a failed count, with the newest page of its read. It shows while that page is
// the same, so a new read of the newest page, or a clear, drops it.
type PollProblem = { problem: Problem; newest: LogPage | undefined }

// The pages are the queries of features/query-log/reads.ts, one for each page of the walk.
// The newest page and the page that shows are enabled. The pages between them stay in
// the cache, so "Newer" shows them again with no read.
type LogPanelProps = {
  filters: LogFilters
  pollPlace: HTMLDivElement | null
  onSort: (sort: LogSort) => void
  sizing: Sizing
  heads: HeadFocus
  // The id that the field of the name names, for a refusal of the server.
  nameError: string
}

// The choice of a size. `focus` says that the user just picked a size, so the
// box of the size of the new panel takes the focus, and `onFocused` ends that.
type Sizing = { focus: boolean; onFocused: () => void; onSize: (size: PageSize) => void }

function LogPanel({ filters, pollPlace, onSort, sizing, heads, nameError }: LogPanelProps) {
  const { t } = useTranslation()
  const phone = useIsMobile()
  const client = useQueryClient()
  const [held, setHeld] = useState<Walk>(NEWEST)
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
  // A refused cursor of the page that shows ends the walk (afterProblem): the newest page shows
  // at once, and the log restarts.
  const { walk, restart } = afterProblem(held, held.length > 0 ? (last?.error ?? null) : null)
  const onNewest = walk.length === 0
  const page = onNewest ? newest : last

  // The walk goes back to the newest page first, so the next render drops the refused page. Then
  // the log restarts with no read of a cursor (restartLog). A refused count does the same.
  const restartWalk = useCallback(() => {
    setHeld(NEWEST)
    void restartLog(client, filters)
  }, [client, filters])
  // The state changes in a timer, because an effect sets no state in its own body.
  useEffect(() => {
    if (!restart) return
    const timer = setTimeout(restartWalk, 0)
    return () => clearTimeout(timer)
  }, [restart, restartWalk])

  // A move to another page starts at the top of the table, and the focus goes to the rows one
  // frame later, as the pager of the records of a zone does. So a screen reader hears the new page.
  const shown = () => {
    box.current?.scrollTo({ top: 0 })
    setTimeout(() => region.current?.focus({ preventScroll: true }), 0)
  }
  const move = (next: Walk | null) => {
    if (next === null) return
    if (onNewest) void leaveNewest(client, filters)
    setHeld(next)
    shown()
  }

  // The poll reads the newest page again while the reader sees its top, newest first. Anywhere
  // else it counts the new rows, and the rows do not move (pollPlan in features/query-log/log.ts).
  // The reader is at the top while less than half a row is above the view.
  const read = useCallback(
    async (signal: AbortSignal) => {
      const atTop = (box.current?.scrollTop ?? 0) < ROW_HEIGHT / 2
      const problem = await pollLog(client, filters, { newest: onNewest, atTop }, signal)
      if (signal.aborted) return
      if (problem === "refused") {
        restartWalk()
        return
      }
      setPolled(problem && { problem, newest: newestOf(client, filters) })
    },
    [client, filters, onNewest, restartWalk],
  )
  const polling = usePolling(read)

  // "Show the newest", "Sort again" and "Back to newest": the walk goes back to the newest page,
  // and that page reads again.
  const showNewest = () => {
    setHeld(NEWEST)
    void readNewest(client, filters)
    shown()
  }

  const top = newest?.data
  const pollProblem = top && polled && polled.newest === top ? polled.problem : null
  const polledProblem = pollProblem ?? newest?.error ?? null
  const failure = pollFailure([{ data: top ?? null, problem: polledProblem && shownProblem(polledProblem, t) }])
  const byTime = newestFirst(filters)
  const reading = newest?.isFetching ?? false

  // The lines over the table and the state in the place of the rows. The
  // table shows in each state, so its head with the filters is always there.
  // A refusal of the part of the name shows under the head, as the refusal
  // of the page does, and the field names it (nameRefused).
  let lines: React.ReactNode = null
  let state: React.ReactNode = null
  const data = page?.data
  const refused = data === undefined && nameRefused(filters, page?.error ?? null)
  if (data === undefined) {
    if (refused && page?.error) state = <FieldError id={nameError}>{problemText(page.error, t)}</FieldError>
    else if (page?.error)
      state = (
        <Failure problem={shownProblem(page.error, t)} onRetry={() => void page.refetch()} busy={page.isFetching} />
      )
    else state = <Loading rows={8} className="h-10" />
  } else {
    const parts = pageParts(data, onNewest)
    if (parts === "empty" && anyFilter(filters)) {
      state = <Empty title={t("queries.emptyFiltered")} action={<ClearFilters filters={filters} />} />
    } else if (parts !== "rows") {
      state = <Empty title={t(PART_KEYS[parts])} description={parts === "empty" ? t("queries.emptyHelp") : undefined} />
    }
    lines = (
      <>
        {data.dropped > 0 ? (
          <p role="status" className="text-ochre text-sm">
            {t("queries.dropped", { count: data.dropped })}
          </p>
        ) : null}
        <FreshLine page={top} filters={filters} busy={reading} onShow={showNewest} />
        {/* The heads show the sort on a wide screen. A phone has no heads,
            so a line names the sort. */}
        {!byTime && phone ? <SortLine filters={filters} /> : null}
      </>
    )
  }
  const body = (
    <>
      {lines}
      <QueryTable
        rows={data?.rows ?? NO_ROWS}
        state={state}
        box={box}
        filters={filters}
        refusals={NO_REFUSALS}
        focus={heads}
        onSort={onSort}
      />
    </>
  )
  const pager = !(onNewest && data !== undefined && pageParts(data, true) === "empty")

  return (
    <>
      {pollPlace === null ? null : createPortal(<PollBar polling={polling} failure={failure} />, pollPlace)}
      {/* The region of the rows takes the focus after a move to another page. */}
      <div
        ref={region}
        role="region"
        tabIndex={-1}
        aria-label={t("nav.queries")}
        className="fit:min-h-0 focus-visible:outline-ring flex flex-col gap-6 rounded-lg outline-none focus-visible:outline-2"
      >
        {body}
      </div>
      {pager ? (
        <Pager
          words={{ label: t("queries.pages.label"), size: t("queries.pages.size") }}
          sizes={PAGE_SIZES}
          size={filters.size}
          {...sizing}
          byTime={byTime}
          onNewer={onNewest ? null : () => move(newerWalk(walk))}
          onOlder={data?.before ? () => move(olderWalk(walk, data.before)) : null}
          onNewest={onNewest ? null : showNewest}
          busy={reading}
        />
      ) : null}
    </>
  )
}

// The words of a page with no row.
const PART_KEYS = { empty: "queries.empty", next: "queries.pages.empty", end: "queries.pages.end" } as const

// The line of new rows: one button that shows the newest page. Newest first it says "Show the
// newest", and under another sort "Sort again".
function FreshLine({
  page,
  filters,
  busy,
  onShow,
}: {
  page: LogPage | undefined
  filters: LogFilters
  busy: boolean
  onShow: () => void
}) {
  const { t } = useTranslation()
  const fresh = page?.fresh
  const kind = newestFirst(filters) ? "newest" : "sorted"
  return (
    <div aria-live="polite" className="empty:hidden">
      {fresh && fresh.count > 0 ? (
        <Button variant="link" className="h-auto p-0" disabled={busy} onClick={onShow}>
          {fresh.more
            ? t(`queries.fresh.${kind}More`, { size: filters.size })
            : t(`queries.fresh.${kind}`, { count: fresh.count })}
        </Button>
      ) : null}
    </div>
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
        className="text-primary focus-visible:outline-ring rounded-sm underline-offset-4 hover:underline focus-visible:outline-2"
      >
        {t("queries.sorted.reset")}
      </NavLink>
    </p>
  )
}
