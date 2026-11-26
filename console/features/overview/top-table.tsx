import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { PanelSection, PanelState, type Retry } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import type { DeviceNames } from "@/features/overview/device-names"
import type { TopList } from "@/lib/api/stats"
import { formatCount, formatShare } from "@/lib/format"
import type { Phrase } from "@/lib/phrase"
import type { OverviewRange } from "@/lib/polling/overview-range"
import { type BlockedRow, deviceHref, type TopRow } from "@/lib/top-rows"
import type { Panel } from "@/lib/polling/panel"
import { cn } from "@/lib/utils"

const features = tableFeatures({})

// One column of a top list. The first column is the key of the row, a name or an address, in the
// mono face. Its `title` gives the full text of a cut cell, the key unless `title` gives another.
// The others are numbers, at the right, 4.5rem wide unless `width` gives another class.
type Column<T> = {
  id: string
  header: string
  cell: (row: T) => React.ReactNode
  title?: (row: T) => string
  width?: string
}

type ListPanelProps<T> = {
  title: string
  panel: Panel<T[]>
  // The hours that the list does not name, older hours first. A list with no row has at most
  // one, and shows it in place of the line of an empty list.
  notes: readonly Phrase[]
  // The note that the rows are an estimate. It shows under the rows only, never in the place of an
  // empty list.
  sample: Phrase | null
  // The line of a list with no row and no note.
  empty: string
  columns: readonly Column<T>[]
  // Each row is 40 px high, the room of a key on two lines, so a row with one line lines up with
  // a row with two, and the list does not grow when the names of the devices arrive.
  tall?: boolean
  // Reads again after a failed first read.
  retry: Retry
}

type TopTableProps = {
  title: string
  // `names` lists the busiest names. `devices` lists the busiest devices,
  // and each one links to its queries in the query log, over the range.
  list: TopList
  // The devices of clients.toml that name an address of `devices`, from the last read that
  // succeeded, or null before one. Then each row shows its address alone.
  deviceNames?: DeviceNames | null
  panel: Panel<TopRow[]>
  // The hours that the list does not name, older hours first (`listNotes`).
  notes: readonly Phrase[]
  // The note of a list that rests on a sample (`listSample`), or null.
  sample?: Phrase | null
  range: OverviewRange
  retry: Retry
}

// One top list of the overview: the key, its queries, and the share that a
// blocklist answered. Names and addresses use the mono face. A device that
// clients.toml names shows its name, with its address under it in gray.
export function TopTable({
  title,
  list,
  deviceNames = null,
  panel,
  notes,
  sample = null,
  range,
  retry,
}: TopTableProps) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const columns = useMemo<Column<TopRow>[]>(() => {
    const nameOf = (row: TopRow) => (list === "devices" ? (deviceNames?.(row.key) ?? null) : null)
    return [
      {
        id: "key",
        header: t(list === "names" ? "overview.top.name" : "overview.top.device"),
        cell: (row) =>
          list === "devices" ? (
            <NavLink {...deviceHref(row.key, range)} className="underline-offset-4 hover:underline">
              <DeviceKey name={nameOf(row)} address={row.key} />
            </NavLink>
          ) : (
            row.key
          ),
        title: (row) => {
          const name = nameOf(row)
          return name === null ? row.key : `${name} ${row.key}`
        },
      },
      { id: "queries", header: t("overview.top.queries"), cell: (row) => formatCount(row.queries, lang) },
      {
        id: "blocked",
        header: t("overview.top.blockedShare"),
        cell: (row) => formatShare(row.blocked, row.queries, lang),
      },
    ]
  }, [t, lang, list, deviceNames, range])
  return (
    <ListPanel
      title={title}
      panel={panel}
      notes={notes}
      sample={sample}
      empty={t("overview.noQueries")}
      columns={columns}
      tall={list === "devices"}
      retry={retry}
    />
  )
}

// The key of a device: its address, or its name with the address on a gray line under it. Both
// lines are cut on their own, so a long name never hides the address.
function DeviceKey({ name, address }: { name: string | null; address: string }) {
  if (name === null) return address
  return (
    <>
      <span className="block truncate leading-5">{name}</span>{" "}
      <span className="text-muted-foreground block truncate text-[13px] leading-4">{address}</span>
    </>
  )
}

type BlockedTableProps = {
  panel: Panel<BlockedRow[]>
  // The hours that the list does not name, and whether it can miss names (`blockedListNotes`).
  notes: readonly Phrase[]
  // The note of a list that rests on a sample (`listSample`), or null.
  sample?: Phrase | null
  retry: Retry
}

// The top blocked names: the name, and how many of its questions a blocklist answered.
export function BlockedTable({ panel, notes, sample = null, retry }: BlockedTableProps) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const columns = useMemo<Column<BlockedRow>[]>(
    () => [
      { id: "key", header: t("overview.top.name"), cell: (row) => row.key },
      {
        id: "blocked",
        header: t("overview.top.blockedCount"),
        cell: (row) => formatCount(row.blocked, lang),
        // "Blocked queries" fits on one line.
        width: "w-32",
      },
    ],
    [t, lang],
  )
  return (
    <ListPanel
      title={t("overview.top.blocked")}
      panel={panel}
      notes={notes}
      sample={sample}
      empty={t("overview.top.noBlocked")}
      columns={columns}
      retry={retry}
    />
  )
}

// The frame of a top list: its title, its states, its rows, and a gray line under the rows for
// each note, and for the sample.
function ListPanel<T extends { key: string }>({
  title,
  panel,
  notes,
  sample,
  empty,
  columns,
  tall = false,
  retry,
}: ListPanelProps<T>) {
  const { t } = useTranslation()
  const noteTexts = notes.map((note) => t(note.key, note.values))
  const sampleText = sample ? t(sample.key, sample.values) : null
  return (
    <PanelSection title={title} className="gap-2">
      <PanelState
        panel={panel}
        retry={retry}
        loadingRows={5}
        loadingClass="h-6"
        empty={{ when: (rows) => rows.length === 0, text: noteTexts[0] ?? empty }}
      >
        {(rows) => (
          <>
            <Rows title={title} columns={columns} rows={rows} tall={tall} />
            {[...noteTexts, ...(sampleText ? [sampleText] : [])].map((text) => (
              <p key={text} className="text-muted-foreground text-sm">
                {text}
              </p>
            ))}
          </>
        )}
      </PanelState>
    </PanelSection>
  )
}

function Rows<T extends { key: string }>({
  title,
  columns,
  rows,
  tall,
}: {
  title: string
  columns: readonly Column<T>[]
  rows: T[]
  tall: boolean
}) {
  const tableColumns = useMemo(() => {
    const helper = createColumnHelper<typeof features, T>()
    const keyTitle = columns.find((column) => column.id === "key")?.title ?? ((row: T) => row.key)
    return columns.map((column) =>
      helper.display({
        id: column.id,
        header: column.header,
        // The key gives the full text of a cut cell in its title.
        cell: (info) =>
          column.id === "key" ? (
            <span title={keyTitle(info.row.original)}>{column.cell(info.row.original)}</span>
          ) : (
            column.cell(info.row.original)
          ),
      }),
    )
  }, [columns])
  const cellPadding = tall ? "py-0.5" : "py-1.5"
  const classes: Record<string, ColumnClass> = Object.fromEntries(
    columns.map((column) =>
      column.id === "key"
        ? [column.id, { head: "text-left", cell: cn(cellPadding, "truncate pr-2 font-mono") }]
        : [
            column.id,
            { head: cn(column.width ?? "w-18", "text-right"), cell: cn(cellPadding, "text-right tabular-nums") },
          ],
    ),
  )
  const table = useTable({ features, columns: tableColumns, data: rows, getRowId: (row) => row.key })
  return (
    <DataTable
      table={table}
      label={title}
      phone="keep"
      size="list"
      columns={classes}
      box=""
      tableClass="table-fixed"
      rowClass={tall ? "h-10" : undefined}
    />
  )
}
