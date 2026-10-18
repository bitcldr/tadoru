"use client"

import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useVirtualizer } from "@tanstack/react-virtual"
import { type RefObject, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { useDomHeight } from "@/hooks/use-dom-size"
import type { Query } from "@/lib/api/queries"
import { formatClock, formatDateTime, formatDuration } from "@/lib/format"
import { deviceLabel, HIDDEN_KEY, type ResultColor, resultOf, typeName } from "@/lib/queries/rows"
import { spacerHeights } from "@/lib/virtual"

// The height of one row in pixels. The class h-10 of each row gives the same
// height, and the virtual table counts with this number.
export const ROW_HEIGHT = 40

const RESULT_CLASS: Readonly<Record<NonNullable<ResultColor>, string>> = {
  crimson: "text-crimson",
  ochre: "text-ochre",
  pine: "text-pine",
}

// The width and the alignment of each column. The table has a fixed layout,
// so the columns do not move when other rows come into view.
const COLUMN_CLASS: Readonly<Record<string, { head: string; cell: string }>> = {
  time: { head: "w-24", cell: "tabular-nums" },
  device: { head: "w-44", cell: "" },
  name: { head: "", cell: "" },
  type: { head: "w-24", cell: "font-mono" },
  result: { head: "w-40", cell: "font-medium" },
  elapsed: { head: "w-28 text-right", cell: "text-right tabular-nums" },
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

type QueryTableProps = {
  rows: readonly Query[]
  // The scroll box of the table. The page reads it to know whether the reader
  // is at the top.
  box: RefObject<HTMLDivElement | null>
}

// The rows of the query log, newest first, in a real table. Only the rows
// near the view are drawn. A spacer row above and one below them hold the
// height of the other rows. Names and addresses use the mono face.
export function QueryTable({ rows, box }: QueryTableProps) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "time",
          header: t("queries.time"),
          cell: ({ row }) => <span title={formatDateTime(row.original.at)}>{formatClock(row.original.at)}</span>,
        }),
        helper.display({
          id: "device",
          header: t("queries.device"),
          cell: ({ row }) => {
            const device = deviceLabel(row.original)
            return device.kind === "device" ? (
              <span className="font-mono" title={device.address ?? undefined}>
                {device.text}
              </span>
            ) : (
              <span className="text-muted-foreground">{t(device.key, device.values)}</span>
            )
          },
        }),
        helper.display({
          id: "name",
          header: t("queries.name"),
          cell: ({ row }) => {
            const name = row.original.name
            return name === undefined || name === null ? (
              <span className="text-muted-foreground">{t(HIDDEN_KEY)}</span>
            ) : (
              <span className="font-mono" title={name}>
                {name}
              </span>
            )
          },
        }),
        helper.display({
          id: "type",
          header: t("queries.type"),
          cell: ({ row }) => typeName(row.original.qtype),
        }),
        helper.display({
          id: "result",
          header: t("queries.resultLabel"),
          cell: ({ row }) => {
            const result = resultOf(row.original)
            return (
              <span className={result.color ? RESULT_CLASS[result.color] : undefined}>
                {t(result.key, result.values)}
              </span>
            )
          },
        }),
        helper.display({
          id: "elapsed",
          header: t("queries.elapsed"),
          cell: ({ row }) => formatDuration(row.original.elapsed_us, lang),
        }),
      ]),
    [t, lang],
  )
  const table = useTable({ features, columns, data: rows, getRowId: rowId })
  const tableRows = table.getRowModel().rows

  const virtualizer = useVirtualizer({
    count: tableRows.length,
    getScrollElement: () => box.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 12,
  })
  const items = virtualizer.getVirtualItems()
  const { above, below } = spacerHeights(items, virtualizer.getTotalSize())
  const aboveRef = useDomHeight(above)
  const belowRef = useDomHeight(below)
  const span = columns.length

  return (
    // The browser does not move the view when rows come in above it. The
    // page decides that, so the table never jumps under the reader.
    <div ref={box} className="max-h-[70dvh] overflow-auto rounded-lg border [overflow-anchor:none]">
      <table className="w-full min-w-3xl table-fixed text-sm">
        <thead className="bg-background text-muted-foreground sticky top-0 z-10 text-left">
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id} className="h-10 border-b">
              {group.headers.map((header) => (
                <th key={header.id} scope="col" className={`px-3 font-medium ${COLUMN_CLASS[header.column.id]?.head}`}>
                  <table.FlexRender header={header} />
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody>
          <tr aria-hidden="true">
            <td ref={aboveRef} colSpan={span} className="p-0" />
          </tr>
          {items.map((item) => {
            const row = tableRows[item.index]
            if (row === undefined) return null
            return (
              <tr key={row.id} className="h-10 border-b">
                {row.getAllCells().map((cell) => (
                  <td key={cell.id} className={`truncate px-3 whitespace-nowrap ${COLUMN_CLASS[cell.column.id]?.cell}`}>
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
