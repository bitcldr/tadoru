"use client"

import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useVirtualizer } from "@tanstack/react-virtual"
import { type KeyboardEvent, type RefObject, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { PathPanel } from "@/components/queries/path-panel"
import { useDomHeight } from "@/hooks/use-dom-height"
import { useIsMobile } from "@/hooks/use-mobile"
import type { Query } from "@/lib/api/queries"
import { formatDateTime, formatDuration } from "@/lib/format"
import type { LogRange } from "@/lib/queries/paging"
import { deviceLabel, HIDDEN_KEY, type ResultColor, resultOf, timeOf, typeName } from "@/lib/queries/rows"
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

// The width and the alignment of each column. The table has a fixed layout,
// so the columns do not move when other rows come into view. The time of a
// range longer than one hour has the date, and takes the wider column.
const COLUMN_CLASS: Readonly<Record<string, { head: string; cell: string }>> = {
  time: { head: "w-24", cell: "tabular-nums" },
  dayTime: { head: "w-36", cell: "tabular-nums" },
  device: { head: "w-44", cell: "" },
  name: { head: "", cell: "" },
  type: { head: "w-24", cell: "font-mono" },
  result: { head: "w-40", cell: "font-medium" },
  elapsed: { head: "w-28 text-right", cell: "text-right tabular-nums" },
}

// The look of a column. The time column of a range longer than one hour is
// wider, because it has the date.
function columnLook(id: string, range: LogRange): string {
  return id === "time" && range !== "1h" ? "dayTime" : id
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, Query>()

// The server sends no id. A row keeps the same object while the page holds
// it, so each object gets a number the first time that the table sees it.
const rowIds = new WeakMap<Query, string>()
let nextRowId = 0

function rowId(row: Query): string {
  let id = rowIds.get(row)
  if (id === undefined) {
    nextRowId += 1
    id = String(nextRowId)
    rowIds.set(row, id)
  }
  return id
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
  return name === undefined || name === null ? (
    <span className="text-muted-foreground">{t(HIDDEN_KEY)}</span>
  ) : (
    <span className="font-mono" title={name}>
      {name}
    </span>
  )
}

function ResultCell({ row }: { row: Query }) {
  const { t } = useTranslation()
  const result = resultOf(row)
  return <span className={result.color ? RESULT_CLASS[result.color] : undefined}>{t(result.key, result.values)}</span>
}

type QueryTableProps = {
  rows: readonly Query[]
  // The scroll box of the table. The page reads it to know whether the reader
  // is at the top.
  box: RefObject<HTMLDivElement | null>
  // The time range of the page, for the link "Show queries of this device".
  range: LogRange
}

// The rows of the query log, newest first, and the path panel of the row that
// the user opens. A click or Enter on a row opens the panel.
export function QueryTable({ rows, box, range }: QueryTableProps) {
  const phone = useIsMobile()
  const [open, setOpen] = useState<Query | null>(null)
  const opener = useRef<HTMLElement | null>(null)
  const onOpen = (row: Query, element: HTMLElement) => {
    opener.current = element
    setOpen(row)
  }
  return (
    <>
      {/* A new layout counts new row heights, so the table mounts again. */}
      <RowTable key={phone ? "phone" : "wide"} rows={rows} box={box} phone={phone} range={range} onOpen={onOpen} />
      <PathPanel row={open} range={range} opener={opener} onClose={() => setOpen(null)} />
    </>
  )
}

type RowTableProps = {
  rows: readonly Query[]
  box: RefObject<HTMLDivElement | null>
  phone: boolean
  range: LogRange
  onOpen: (row: Query, element: HTMLElement) => void
}

// The rows in a real table. Only the rows near the view are drawn. A spacer
// row above and one below them hold the height of the other rows. Names and
// addresses use the mono face. On a phone, each row shows two lines: the name
// and the result on top, and the device, the type and the time below.
function RowTable({ rows, box, phone, range, onOpen }: RowTableProps) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "time",
          header: t("queries.time"),
          cell: ({ row }) => <TimeCell row={row.original} range={range} />,
        }),
        helper.display({
          id: "device",
          header: t("queries.device"),
          cell: ({ row }) => <DeviceCell row={row.original} />,
        }),
        helper.display({ id: "name", header: t("queries.name"), cell: ({ row }) => <NameCell row={row.original} /> }),
        helper.display({
          id: "type",
          header: t("queries.type"),
          cell: ({ row }) => typeName(row.original.qtype),
        }),
        helper.display({
          id: "result",
          header: t("queries.resultLabel"),
          cell: ({ row }) => <ResultCell row={row.original} />,
        }),
        helper.display({
          id: "elapsed",
          header: t("queries.elapsed"),
          cell: ({ row }) => formatDuration(row.original.elapsed_us, lang),
        }),
      ]),
    [t, lang, range],
  )
  const table = useTable({ features, columns, data: rows, getRowId: rowId })
  const tableRows = table.getRowModel().rows
  const headerHeight = phone ? 0 : ROW_HEIGHT

  // TanStack Virtual gives new values at each scroll, so the React Compiler
  // skips this component, as it should.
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

  const onKeyDown = (row: Query) => (event: KeyboardEvent<HTMLTableRowElement>) => {
    if (event.key !== "Enter") return
    event.preventDefault()
    onOpen(row, event.currentTarget)
  }
  // A row is a stop of the keyboard, and opens the path panel.
  const rowClass =
    "hover:bg-muted/50 focus-visible:bg-muted focus-visible:outline-ring cursor-pointer border-b focus-visible:outline-2 focus-visible:-outline-offset-2"

  return (
    // The browser does not move the view when rows come in above it. The
    // page decides that, so the table never jumps under the reader.
    <div ref={box} className="max-h-[70dvh] overflow-auto rounded-lg border [overflow-anchor:none]">
      <table className={`w-full table-fixed text-sm ${phone ? "" : "min-w-3xl"}`} aria-label={t("nav.queries")}>
        {/* On a phone, each row has one cell of two lines, so the table has
            no column names. */}
        {phone ? null : (
          <thead className="bg-background text-muted-foreground sticky top-0 z-10 text-left">
            {table.getHeaderGroups().map((group) => (
              <tr key={group.id} className="h-10 border-b">
                {group.headers.map((header) => (
                  <th
                    key={header.id}
                    scope="col"
                    className={`px-3 font-medium ${COLUMN_CLASS[columnLook(header.column.id, range)]?.head}`}
                  >
                    <table.FlexRender header={header} />
                  </th>
                ))}
              </tr>
            ))}
          </thead>
        )}
        <tbody>
          <tr aria-hidden="true">
            <td ref={aboveRef} colSpan={span} className="p-0" />
          </tr>
          {items.map((item) => {
            const row = tableRows[item.index]
            if (row === undefined) return null
            const query = row.original
            if (phone) {
              return (
                <tr
                  key={row.id}
                  tabIndex={0}
                  className={`h-14 ${rowClass}`}
                  onClick={(event) => onOpen(query, event.currentTarget)}
                  onKeyDown={onKeyDown(query)}
                >
                  <td className="px-3">
                    <div className="flex items-baseline justify-between gap-3">
                      <span className="min-w-0 truncate">
                        <NameCell row={query} />
                      </span>
                      <span className="shrink-0 font-medium">
                        <ResultCell row={query} />
                      </span>
                    </div>
                    <div className="text-muted-foreground flex items-baseline gap-3 text-xs">
                      <span className="min-w-0 truncate">
                        <DeviceCell row={query} />
                      </span>
                      <span className="shrink-0 font-mono">{typeName(query.qtype)}</span>
                      <span className="ml-auto shrink-0 tabular-nums">
                        <TimeCell row={query} range={range} />
                      </span>
                    </div>
                  </td>
                </tr>
              )
            }
            return (
              <tr
                key={row.id}
                tabIndex={0}
                className={`h-10 ${rowClass}`}
                onClick={(event) => onOpen(query, event.currentTarget)}
                onKeyDown={onKeyDown(query)}
              >
                {row.getAllCells().map((cell) => (
                  <td
                    key={cell.id}
                    className={`truncate px-3 whitespace-nowrap ${COLUMN_CLASS[columnLook(cell.column.id, range)]?.cell}`}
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
