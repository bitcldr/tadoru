import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { PanelSection, PanelState, type Retry } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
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
  range: OverviewRange
  retry: Retry
}

// One top list of the overview: the key, its queries, and the share that a
// blocklist answered. Names and addresses use the mono face. A device that
// clients.toml names shows its name, with its address under it in gray.
export function TopTable({ title, list, deviceNames = null, panel, notes, range, retry }: TopTableProps) {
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
  retry: Retry
}

// The top blocked names: the name, and how many of its questions a blocklist answered.
export function BlockedTable({ panel, notes, retry }: BlockedTableProps) {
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
      empty={t("overview.top.noBlocked")}
      columns={columns}
      retry={retry}
    />
  )
}

// The frame of a top list: its title, its states, its rows, and a gray line under the rows for
// each note.
function ListPanel<T extends { key: string }>({
  title,
  panel,
  notes,
  empty,
  columns,
  tall = false,
  retry,
}: ListPanelProps<T>) {
  const { t } = useTranslation()
  const noteTexts = notes.map((note) => t(note.key, note.values))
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
            <Rows columns={columns} rows={rows} tall={tall} />
            {noteTexts.map((text) => (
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
  columns,
  rows,
  tall,
}: {
  columns: readonly Column<T>[]
  rows: T[]
  tall: boolean
}) {
  const tableColumns = useMemo(() => {
    const helper = createColumnHelper<typeof features, T>()
    return columns.map((column) =>
      helper.display({ id: column.id, header: column.header, cell: (info) => column.cell(info.row.original) }),
    )
  }, [columns])
  const widths = new Map(columns.map((column) => [column.id, column.width ?? "w-18"]))
  const keyTitle = columns.find((column) => column.id === "key")?.title ?? ((row: T) => row.key)
  const cellPadding = tall ? "py-0.5" : "py-1.5"
  const table = useTable({ features, columns: tableColumns, data: rows, getRowId: (row) => row.key })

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
                  header.column.id === "key"
                    ? "py-1.5 text-left font-normal"
                    : cn(widths.get(header.column.id), "py-1.5 text-right font-normal")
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
          <tr key={row.id} className={cn("border-b last:border-b-0", tall && "h-10")}>
            {row.getAllCells().map((cell) => (
              <td
                key={cell.id}
                title={cell.column.id === "key" ? keyTitle(row.original) : undefined}
                className={
                  cell.column.id === "key"
                    ? cn(cellPadding, "truncate pr-2 font-mono")
                    : cn(cellPadding, "text-right tabular-nums")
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
