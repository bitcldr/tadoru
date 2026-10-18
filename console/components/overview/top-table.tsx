"use client"

import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import Link from "next/link"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { Loading, PanelFailure, type Retry } from "@/components/feedback/states"
import { formatCount, formatShare } from "@/lib/format"
import type { OverviewRange } from "@/lib/overview/range"
import { deviceHref, type TopRow } from "@/lib/overview/top"
import type { Panel } from "@/lib/polling/panel"

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, TopRow>()

type TopTableProps = {
  title: string
  // `names` lists the busiest names. `devices` lists the busiest devices,
  // and each one links to its queries in the query log, over the range.
  list: "names" | "devices"
  panel: Panel<TopRow[]>
  range: OverviewRange
  // Reads again after a failed first read.
  retry: Retry
}

// One top list of the overview: the key, its queries, and the share that a
// blocklist answered. Names and addresses use the mono face.
export function TopTable({ title, list, panel, range, retry }: TopTableProps) {
  const { t } = useTranslation()
  let body: React.ReactNode
  if (panel.data === null) {
    body = panel.problem ? <PanelFailure problem={panel.problem} {...retry} /> : <Loading rows={5} className="h-6" />
  } else if (panel.data.length === 0) {
    body = <p className="text-muted-foreground text-sm">{t("overview.cards.noQueries")}</p>
  } else {
    body = <Rows list={list} rows={panel.data} range={range} />
  }
  return (
    <section className="flex min-w-0 flex-col gap-2 rounded-lg border p-4">
      <h2 className="font-medium">{title}</h2>
      {body}
    </section>
  )
}

function Rows({ list, rows, range }: { list: TopTableProps["list"]; rows: TopRow[]; range: OverviewRange }) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("key", {
          header: t(list === "names" ? "overview.top.name" : "overview.top.device"),
          cell: (info) =>
            list === "devices" ? (
              <Link href={deviceHref(info.getValue(), range)} className="underline-offset-4 hover:underline">
                {info.getValue()}
              </Link>
            ) : (
              info.getValue()
            ),
        }),
        helper.accessor("queries", {
          header: t("overview.top.queries"),
          cell: (info) => formatCount(info.getValue(), lang),
        }),
        helper.accessor("blocked", {
          header: t("overview.top.blockedShare"),
          cell: (info) => formatShare(info.getValue(), info.row.original.queries, lang),
        }),
      ]),
    [t, lang, list, range],
  )
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.key })

  return (
    <table className="w-full table-fixed text-sm">
      <thead className="text-muted-foreground">
        {table.getHeaderGroups().map((group) => (
          <tr key={group.id} className="border-b">
            {group.headers.map((header) => (
              <th
                key={header.id}
                scope="col"
                className={
                  header.column.id === "key" ? "py-1.5 text-left font-normal" : "w-18 py-1.5 text-right font-normal"
                }
              >
                <table.FlexRender header={header} />
              </th>
            ))}
          </tr>
        ))}
      </thead>
      <tbody>
        {table.getRowModel().rows.map((row) => (
          <tr key={row.id} className="border-b last:border-b-0">
            {row.getAllCells().map((cell) => (
              <td
                key={cell.id}
                title={cell.column.id === "key" ? row.original.key : undefined}
                className={
                  cell.column.id === "key" ? "truncate py-1.5 pr-2 font-mono" : "py-1.5 text-right tabular-nums"
                }
              >
                <table.FlexRender cell={cell} />
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  )
}
