import { RiArrowDownLine, RiArrowUpDownLine, RiArrowUpLine } from "@remixicon/react"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useVirtualizer } from "@tanstack/react-virtual"
import { type KeyboardEvent, type MouseEvent, type ReactNode, type RefObject, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ColumnHead, type HeadFocus, PhoneHeads, type Refusals } from "@/features/query-log/heads"
import { PathPanel } from "@/features/query-log/path-panel"
import { useDomHeight } from "@/hooks/use-dom-height"
import { useIsMobile } from "@/hooks/use-mobile"
import type { Query } from "@/lib/api/queries"
import { formatDateTime, formatDuration } from "@/lib/format"
import type { LogFilters, LogRange, LogSort } from "@/lib/polling/log-filters"
import {
  deviceLabel,
  HIDDEN_KEY,
  present,
  rcodeName,
  type ResultColor,
  resultOf,
  timeOf,
  typeName,
} from "@/lib/query-rows"
import { spacerHeights } from "@/lib/virtual"

// The height of one row in pixels. The class h-10 of each row gives the same
// height, and the virtual table counts with this number.
export const ROW_HEIGHT = 40

// On a phone, a row has two lines, and the class h-14 gives this height.
const PHONE_ROW_HEIGHT = 56

const RESULT_CLASS: Readonly<Record<NonNullable<ResultColor>, string>> = {
  crimson: "text-crimson",
  ochre: "text-ochre",
  pine: "text-pine",
}

type ColumnId = "time" | "device" | "name" | "type" | "result" | "code" | "elapsed"

// The width and the alignment of each column. The table has a fixed layout,
// so the columns do not move when other rows come into view.
const COLUMN_CLASS: Readonly<Record<ColumnId, { head: string; cell: string }>> = {
  time: { head: "w-24", cell: "tabular-nums" },
  device: { head: "w-40", cell: "" },
  name: { head: "", cell: "" },
  type: { head: "w-24", cell: "font-mono" },
  result: { head: "w-36", cell: "" },
  code: { head: "w-28", cell: "font-mono" },
  elapsed: { head: "w-32 text-right", cell: "text-right tabular-nums" },
}

// The columns that the server sorts by, and the sort of each one. No other
// column sorts.
const SORT_OF: Readonly<Partial<Record<ColumnId, LogSort>>> = { time: "time", elapsed: "duration" }

type SortState = Pick<LogFilters, "sort" | "order">

// The head of a column that sorts: a button that sorts by the column, or
// turns the order round when the column already sorts. The arrow shows the
// order of the column that sorts. The head of a column on the right puts its
// arrow first, so the words line up with the numbers.
function SortButton({
  label,
  active,
  order,
  end,
  onClick,
}: {
  label: string
  active: boolean
  order: SortState["order"]
  end: boolean
  onClick: () => void
}) {
  const Arrow = !active ? RiArrowUpDownLine : order === "desc" ? RiArrowDownLine : RiArrowUpLine
  const arrow = <Arrow aria-hidden="true" className={`size-3.5 shrink-0 ${active ? "" : "opacity-40"}`} />
  return (
    <button
      type="button"
      onClick={onClick}
      className={`hover:text-foreground focus-visible:outline-ring -mx-1 inline-flex items-center gap-1 rounded-sm px-1 whitespace-nowrap focus-visible:outline-2 ${active ? "text-foreground" : ""}`}
    >
      {end ? arrow : null}
      {label}
      {end ? null : arrow}
    </button>
  )
}

// The class of the head of a column. The time of a range longer than one
// hour has the date, so its column is wider.
function headClass(id: ColumnId, range: LogRange): string {
  return id === "time" && range !== "1h" ? "w-36" : COLUMN_CLASS[id].head
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, Query>()

// The server sends no id. A row keeps the same object while the page holds
// it, so each object gets a number the first time that the table sees it.
// Each table keeps its own numbers.
function rowIds(): (row: Query) => string {
  const ids = new WeakMap<Query, string>()
  let next = 0
  return (row) => {
    let id = ids.get(row)
    if (id === undefined) {
      next += 1
      id = String(next)
      ids.set(row, id)
    }
    return id
  }
}

function TimeCell({ row, range }: { row: Query; range: LogRange }) {
  return <span title={formatDateTime(row.at)}>{timeOf(row.at, range)}</span>
}

function DeviceCell({ row }: { row: Query }) {
  const { t } = useTranslation()
  const device = deviceLabel(row)
  return device ? (
    <span className="font-mono" title={device.address ?? undefined}>
      {device.text}
    </span>
  ) : (
    <span className="text-muted-foreground">{t(HIDDEN_KEY)}</span>
  )
}

function NameCell({ row }: { row: Query }) {
  const { t } = useTranslation()
  const name = row.name
  return present(name) ? (
    <span className="font-mono" title={name}>
      {name}
    </span>
  ) : (
    <span className="text-muted-foreground">{t(HIDDEN_KEY)}</span>
  )
}

function ResultCell({ row }: { row: Query }) {
  const { t } = useTranslation()
  const result = resultOf(row)
  return <span className={result.color ? RESULT_CLASS[result.color] : undefined}>{t(result.key, result.values)}</span>
}

// The one cell of a row on a phone, in two lines: the name and the result on
// top, and the device, the type and the time below. The phone table has no
// column names, so each value of the second line has its label.
function PhoneCell({ row, range }: { row: Query; range: LogRange }) {
  const { t } = useTranslation()
  return (
    <td className="px-3">
      <div className="flex items-baseline justify-between gap-3">
        <span className="min-w-0 truncate">
          <NameCell row={row} />
        </span>
        <span className="shrink-0">
          <ResultCell row={row} />
        </span>
      </div>
      <div className="text-muted-foreground flex items-baseline gap-3 text-xs">
        <span className="min-w-0 truncate">
          {t("queries.device")} <DeviceCell row={row} />
        </span>
        <span className="shrink-0">
          {t("queries.type")} <span className="font-mono">{typeName(row.qtype)}</span>
        </span>
        <span className="ml-auto shrink-0 tabular-nums">
          {t("queries.time")} <TimeCell row={row} range={range} />
        </span>
      </div>
    </td>
  )
}

// A row that opens the path panel, in the look of a stop of the keyboard.
const ROW_CLASS =
  "hover:bg-muted/50 focus-visible:bg-muted focus-visible:outline-ring cursor-pointer border-b focus-visible:outline-2 focus-visible:-outline-offset-2"

type QueryTableProps = {
  rows: readonly Query[]
  // What shows in the place of the rows, under the head: the loading, empty
  // or error state, or the errors of a refused text. Null shows the rows.
  state: ReactNode
  // The scroll box of the table. The page reads it to know whether the reader
  // is at the top.
  box: RefObject<HTMLDivElement | null>
  // The filters of the page, for the filters in the head of the table and
  // the link "Show queries of this device", and the ids of the errors.
  filters: LogFilters
  refusals: Refusals
  // The head that takes the focus when the table mounts after a move.
  focus: HeadFocus
  // The click on the head of a column that sorts.
  onSort: (sort: LogSort) => void
}

// The rows of the query log, newest first, and the path panel of the row that
// the user opens. A click or Enter on a row opens the panel. The head with
// its filters shows in every state, so a filter that leaves no row can go
// again. A phone has no head, so the filters of the columns are a row of
// buttons over the rows.
export function QueryTable({ rows, state, box, filters, refusals, focus, onSort }: QueryTableProps) {
  const phone = useIsMobile()
  const [open, setOpen] = useState<Query | null>(null)
  // The time of the last open, so "2 minutes ago" is fresh from the first
  // frame of the panel.
  const [openedAt, setOpenedAt] = useState(0)
  const opener = useRef<HTMLElement | null>(null)
  const onOpen = (row: Query, element: HTMLElement) => {
    opener.current = element
    setOpen(row)
    setOpenedAt(Date.now())
  }
  const range = filters.range
  return (
    <>
      {phone ? <PhoneHeads filters={filters} refusals={refusals} focus={focus} /> : null}
      {phone && state !== null ? (
        state
      ) : (
        // A new layout counts new row heights, so the table mounts again.
        <RowTable
          key={phone ? "phone" : "wide"}
          rows={rows}
          state={state}
          box={box}
          phone={phone}
          filters={filters}
          refusals={refusals}
          focus={focus}
          onSort={onSort}
          onOpen={onOpen}
        />
      )}
      <PathPanel
        row={open}
        openedAt={openedAt}
        range={range}
        sort={filters}
        opener={opener}
        onClose={() => setOpen(null)}
      />
    </>
  )
}

type RowTableProps = {
  rows: readonly Query[]
  state: ReactNode
  box: RefObject<HTMLDivElement | null>
  phone: boolean
  filters: LogFilters
  refusals: Refusals
  focus: HeadFocus
  onSort: (sort: LogSort) => void
  onOpen: (row: Query, element: HTMLElement) => void
}

// The rows in a real table. Only the rows near the view are drawn. A spacer
// row above and one below them hold the height of the other rows. Names and
// addresses use the mono face. On a phone, each row shows two lines in one
// cell (PhoneCell). A state in the place of the rows fills one row under the
// head.
function RowTable({ rows, state, box, phone, filters, refusals, focus, onSort, onOpen }: RowTableProps) {
  const { t, i18n } = useTranslation()
  const { range } = filters
  const lang = i18n.language
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "time" satisfies ColumnId,
          header: t("queries.time"),
          cell: ({ row }) => <TimeCell row={row.original} range={range} />,
        }),
        helper.display({
          id: "device" satisfies ColumnId,
          header: t("queries.device"),
          cell: ({ row }) => <DeviceCell row={row.original} />,
        }),
        helper.display({
          id: "name" satisfies ColumnId,
          header: t("queries.name"),
          cell: ({ row }) => <NameCell row={row.original} />,
        }),
        helper.display({
          id: "type" satisfies ColumnId,
          header: t("queries.type"),
          cell: ({ row }) => typeName(row.original.qtype),
        }),
        helper.display({
          id: "result" satisfies ColumnId,
          header: t("queries.resultLabel"),
          cell: ({ row }) => <ResultCell row={row.original} />,
        }),
        helper.display({
          id: "code" satisfies ColumnId,
          header: t("queries.code"),
          cell: ({ row }) => rcodeName(row.original.rcode),
        }),
        helper.display({
          id: "elapsed" satisfies ColumnId,
          header: t("queries.elapsed"),
          cell: ({ row }) => formatDuration(row.original.elapsed_us, lang),
        }),
      ]),
    [t, lang, range],
  )
  const [rowId] = useState(rowIds)
  const table = useTable({ features, columns, data: rows, getRowId: rowId })
  const tableRows = table.getRowModel().rows
  const headerHeight = phone ? 0 : ROW_HEIGHT

  // TanStack Virtual gives new values at each scroll, which the react-hooks
  // lint warns about. The console builds with no React Compiler
  // (vite.config.ts), so the warning changes nothing here.
  // eslint-disable-next-line react-hooks/incompatible-library
  const virtualizer = useVirtualizer({
    count: tableRows.length,
    getScrollElement: () => box.current,
    estimateSize: () => (phone ? PHONE_ROW_HEIGHT : ROW_HEIGHT),
    // The sticky header of the wide table is one row high, above the first
    // row in the scroll box. A phone has no header.
    scrollMargin: headerHeight,
    overscan: 12,
  })
  const items = virtualizer.getVirtualItems()
  const { above, below } = spacerHeights(items, virtualizer.getTotalSize(), headerHeight)
  const aboveRef = useDomHeight(above)
  const belowRef = useDomHeight(below)
  const span = phone ? 1 : columns.length

  // A row is a stop of the keyboard. A click or Enter opens the path panel.
  const rowProps = (query: Query) => ({
    tabIndex: 0,
    onClick: (event: MouseEvent<HTMLTableRowElement>) => onOpen(query, event.currentTarget),
    onKeyDown: (event: KeyboardEvent<HTMLTableRowElement>) => {
      if (event.key !== "Enter") return
      event.preventDefault()
      onOpen(query, event.currentTarget)
    },
  })

  return (
    // The browser does not move the view when rows come in above it. The
    // page decides that, so the table never jumps under the reader.
    <div ref={box} className="max-h-[70dvh] overflow-auto rounded-lg border [overflow-anchor:none]">
      <table className={`w-full table-fixed text-sm ${phone ? "" : "min-w-4xl"}`} aria-label={t("nav.queries")}>
        {/* On a phone, each row has one cell of two lines, so the table has
            no column names. */}
        {phone ? null : (
          <thead className="bg-background text-muted-foreground sticky top-0 z-10 text-left">
            {table.getHeaderGroups().map((group) => (
              <tr key={group.id} className="h-10 border-b">
                {group.headers.map((header) => {
                  const id = header.column.id as ColumnId
                  const by = SORT_OF[id]
                  const active = by === filters.sort
                  return (
                    <th
                      key={header.id}
                      scope="col"
                      aria-sort={active ? (filters.order === "desc" ? "descending" : "ascending") : undefined}
                      className={`px-3 font-normal ${headClass(id, range)}`}
                    >
                      {by !== undefined ? (
                        <SortButton
                          label={String(header.column.columnDef.header)}
                          active={active}
                          order={filters.order}
                          end={id === "elapsed"}
                          onClick={() => onSort(by)}
                        />
                      ) : id === "time" || id === "elapsed" ? null : (
                        // The other columns have their filter in the head.
                        <ColumnHead column={id} filters={filters} refusals={refusals} focus={focus} chip={false} />
                      )}
                    </th>
                  )
                })}
              </tr>
            ))}
          </thead>
        )}
        <tbody>
          {state === null ? null : (
            <tr>
              <td colSpan={span} className="p-3">
                {state}
              </td>
            </tr>
          )}
          <tr aria-hidden="true">
            <td ref={aboveRef} colSpan={span} className="p-0" />
          </tr>
          {items.map((item) => {
            const row = tableRows[item.index]
            if (row === undefined) return null
            const query = row.original
            if (phone) {
              return (
                <tr key={row.id} className={`h-14 ${ROW_CLASS}`} {...rowProps(query)}>
                  <PhoneCell row={query} range={range} />
                </tr>
              )
            }
            return (
              <tr key={row.id} className={`h-10 ${ROW_CLASS}`} {...rowProps(query)}>
                {row.getAllCells().map((cell) => (
                  <td
                    key={cell.id}
                    className={`truncate px-3 whitespace-nowrap ${COLUMN_CLASS[cell.column.id as ColumnId].cell}`}
                  >
                    <table.FlexRender cell={cell} />
                  </td>
                ))}
              </tr>
            )
          })}
          <tr aria-hidden="true">
            <td ref={belowRef} colSpan={span} className="p-0" />
          </tr>
        </tbody>
      </table>
    </div>
  )
}
