import { useQueries, useQuery, useQueryClient } from "@tanstack/react-query"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useCallback, useEffect, useRef, useState } from "react"
import { createPortal } from "react-dom"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { Pager } from "@/components/tables/pager"
import { Button } from "@/components/ui/button"
import { anyFilter, closedTo } from "@/features/audit/choices"
import { ClearFilters, Filters } from "@/features/audit/filters"
import { type Cursor, lostCursor, namesQuery, pageKey, pageQuery, refused } from "@/features/audit/reads"
import { RowPanel } from "@/features/audit/row-panel"
import type { Names } from "@/features/audit/rows"
import { AuditTable, type OpenAuditRow } from "@/features/audit/table"
import { useSession } from "@/contexts/session"
import type { AuditRow } from "@/lib/api/audit"
import { AUDIT_SIZES, type AuditFilters, auditHref, type AuditSize, parseAudit } from "@/lib/audit-filters"
import { NEWEST, newerWalk, olderWalk, type Walk } from "@/lib/page-walk"
import { isAdmin } from "@/lib/session/store"

const NO_NAMES: Names = new Map()

// The names of the accounts by identifier. A row of a login gives the account by its identifier alone.
// Only an administrator reads the accounts, and only they get such a row.
function useNames(enabled: boolean): Names {
  const { data } = useQuery({
    ...namesQuery(),
    enabled,
    select: (accounts): Names => new Map(accounts.map(({ id, name }) => [id, name])),
  })
  return data ?? NO_NAMES
}

// The tab "Everything": the filters, and the rows of the server, one page at a time. The tab does not
// poll. `actions` is the place of the title row for "Read again".
export function Everything({ actions }: { actions: HTMLElement | null }) {
  const { t } = useTranslation()
  const admin = isAdmin(useSession())
  const filters = parseAudit(useSearch({ from: "/dashboard/settings/audit" }))
  const navigate = useNavigate()
  const names = useNames(admin)
  const field = useRef<HTMLInputElement>(null)
  const [sized, setSized] = useState(false)
  // The open row, and the button that opened it.
  const [opened, setOpened] = useState<AuditRow | null>(null)
  const opener = useRef<HTMLElement | null>(null)
  const onOpen = useCallback<OpenAuditRow>((row, element) => {
    opener.current = element
    setOpened(row)
  }, [])
  const onClose = useCallback(() => setOpened(null), [])
  const focusField = () => field.current?.focus({ preventScroll: true })
  const show = (next: AuditFilters) => void navigate({ ...auditHref(next), resetScroll: false })
  return (
    <div className="flex flex-col gap-6">
      <Filters filters={filters} names={names} admin={admin} field={field} />
      {closedTo(admin, filters) ? (
        <Empty
          title={t("audit.closed")}
          description={t("audit.closedDetail")}
          action={<ClearFilters filters={filters} onCleared={focusField} />}
        />
      ) : (
        // New filters mount a new list, so its walk starts at the newest page.
        <Rows
          key={JSON.stringify(filters)}
          filters={filters}
          names={names}
          actions={actions}
          focusSize={sized}
          onSizeFocused={() => setSized(false)}
          onSize={(size) => {
            setSized(true)
            show({ ...filters, size })
          }}
          onOpen={onOpen}
          onRefused={onClose}
          onCleared={focusField}
        />
      )}
      <RowPanel
        row={opened}
        names={names}
        filters={filters}
        admin={admin}
        onFilter={(next) => {
          setOpened(null)
          show(next)
        }}
        onClose={onClose}
        finalFocus={() => (opener.current?.isConnected ? opener.current : field.current)}
      />
    </div>
  )
}

type RowsProps = {
  filters: AuditFilters
  names: Names
  actions: HTMLElement | null
  // The user just picked a size, so the choice box of the new list takes the focus.
  focusSize: boolean
  onSizeFocused: () => void
  onSize: (size: AuditSize) => void
  onOpen: OpenAuditRow
  // The server refused the list, so an open row goes too.
  onRefused: () => void
  onCleared: () => void
}

// The pages are the queries of reads.ts, one for each page of the walk. The pages between the newest one
// and the one that shows stay in the cache, so "Newer" shows them again with no read.
function Rows({ filters, names, actions, focusSize, onSizeFocused, onSize, onOpen, onRefused, onCleared }: RowsProps) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const [walk, setWalk] = useState<Walk<Cursor>>(NEWEST)
  const [restarted, setRestarted] = useState(false)
  const region = useRef<HTMLDivElement>(null)
  const cursors = [null, ...walk]
  const pages = useQueries({
    queries: cursors.map((cursor, at) => ({
      ...pageQuery(filters, cursor),
      enabled: at === 0 || at === cursors.length - 1,
    })),
  })
  const newest = pages[0]
  const page = pages[pages.length - 1]
  const reading = newest?.isFetching ?? false
  const lost = walk.length > 0 && lostCursor(page?.error)
  // After a refusal, the rows that the account read before are not its rows any more. Each other failure
  // keeps them.
  const [refusedAt, setRefusedAt] = useState(0)
  const olderRefused = walk.length > 0 && refused(page?.error)
  const denied = olderRefused || refused(newest?.error)
  const shownOf = (read: typeof page) =>
    read === undefined || refused(read.error) || read.dataUpdatedAt < refusedAt ? undefined : read.data

  const readNewest = useCallback(() => {
    setWalk(NEWEST)
    void client.refetchQueries({ queryKey: pageKey(filters, null), exact: true })
  }, [client, filters])
  // The server cannot go on from the cursor, so the list starts again at the newest page and says so. The
  // state changes in a timer, because an effect sets no state in its own body.
  useEffect(() => {
    if (!lost) return
    const timer = setTimeout(() => {
      setRestarted(true)
      readNewest()
    }, 0)
    return () => clearTimeout(timer)
  }, [lost, readNewest])

  useEffect(() => {
    if (!denied) return
    const timer = setTimeout(() => {
      setRefusedAt(Date.now())
      setRestarted(false)
      setWalk(NEWEST)
      onRefused()
      // The refusal of an older page says nothing of the newest one, so that one reads again.
      if (olderRefused) readNewest()
    }, 0)
    return () => clearTimeout(timer)
  }, [denied, olderRefused, onRefused, readNewest])

  // The focus goes to the rows after a move, so a screen reader hears the new page, and the browser
  // scrolls to its top.
  const move = (next: Walk<Cursor> | null) => {
    if (next === null) return
    setRestarted(false)
    setWalk(next)
    setTimeout(() => region.current?.focus(), 0)
  }
  const data = shownOf(page)
  const older = olderWalk(walk, data?.older ?? null)
  const newer = newerWalk(walk)
  // The cursor of a page that reads again is from the read before. A page below it would not join the new one.
  const canGoOlder = older !== null && !reading
  const matched = pages.some((read) => (shownOf(read)?.rows.length ?? 0) > 0)

  let body: React.ReactNode
  if (data === undefined) {
    body =
      page?.error && !lost && !olderRefused ? (
        <Failure problem={page.error} onRetry={() => void page.refetch()} busy={page.isFetching} />
      ) : (
        <Loading rows={8} className="h-10" />
      )
  } else if (data.rows.length > 0) {
    body = <AuditTable rows={data.rows} names={names} onOpen={onOpen} />
  } else if (older !== null) {
    body = (
      <Empty
        title={t("audit.notYet")}
        description={t("audit.notYetDetail")}
        action={
          <Button variant="outline" size="sm" disabled={!canGoOlder} onClick={() => move(older)}>
            {t("audit.goOn")}
          </Button>
        }
      />
    )
  } else if (matched) {
    body = <Empty title={t("audit.end")} />
  } else if (anyFilter(filters)) {
    body = (
      <Empty
        title={t("audit.noMatch")}
        description={filters.who === null ? undefined : t("audit.noMatchWho")}
        action={<ClearFilters filters={filters} onCleared={onCleared} />}
      />
    )
  } else {
    body = <Empty title={t(filters.range === "all" ? "audit.empty" : "audit.emptyRange")} />
  }

  return (
    <>
      {actions === null
        ? null
        : createPortal(
            <Button
              variant="outline"
              size="sm"
              disabled={reading}
              onClick={() => {
                setRestarted(false)
                readNewest()
              }}
            >
              {t("audit.readAgain")}
            </Button>,
            actions,
          )}
      {restarted ? (
        <p role="status" className="text-sm">
          {t("audit.restarted")}
        </p>
      ) : null}
      <StaleProblem problem={newest?.isRefetchError && data !== undefined ? newest.error : null} />
      <div
        ref={region}
        role="region"
        tabIndex={-1}
        aria-label={t("audit.rows")}
        aria-busy={page?.isFetching ?? false}
        className="focus-visible:outline-ring scroll-mt-4 rounded-lg outline-none focus-visible:outline-2"
      >
        {body}
      </div>
      {data === undefined || (data.rows.length === 0 && walk.length === 0) ? null : (
        <Pager
          words={{ label: t("audit.pages.label"), size: t("audit.pages.size") }}
          sizes={AUDIT_SIZES}
          size={filters.size}
          onSize={onSize}
          focus={focusSize}
          onFocused={onSizeFocused}
          byTime
          onNewer={newer === null ? null : () => move(newer)}
          onOlder={canGoOlder ? () => move(older) : null}
          onNewest={walk.length === 0 ? null : () => move(NEWEST)}
        />
      )}
    </>
  )
}
