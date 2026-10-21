"use client"

import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import Link from "next/link"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { ZoneRowMenu } from "@/components/zones/row-menu"
import { textOf } from "@/lib/phrase"
import { canWrite, type Role } from "@/lib/session/store"
import { rowMenu, type StateWord, type ZoneListRow, zoneHref } from "@/lib/zones/view"

// A zone with no state color is gray: nothing is wrong, and nothing runs.
const STATE_CLASS: Readonly<Record<NonNullable<StateWord["color"]>, string>> = {
  pine: "text-pine",
  crimson: "text-crimson",
  ochre: "text-ochre",
}

type ColumnId = "name" | "kind" | "state" | "records" | "serial" | "actions"

// The class of the header and of the cells of each column. On a phone, the
// header goes and each row stacks in two lines: the name and the state, then
// the kind, the records and the serial. An empty element after the state
// (the "after" of the row) breaks the line.
const COLUMN_CLASS: Readonly<Record<ColumnId, { head: string; cell: string }>> = {
  name: { head: "", cell: "font-mono font-medium break-all max-md:order-1 max-md:min-w-0 max-md:flex-1" },
  kind: { head: "", cell: "whitespace-nowrap max-md:order-3" },
  state: { head: "", cell: "font-medium whitespace-nowrap max-md:order-1" },
  records: { head: "text-right", cell: "text-right font-mono whitespace-nowrap tabular-nums max-md:order-4" },
  serial: { head: "text-right", cell: "text-right font-mono whitespace-nowrap tabular-nums max-md:order-5" },
  actions: { head: "w-px", cell: "w-px text-right whitespace-nowrap max-md:order-1" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, ZoneListRow>()

const DASH = "–"

// On a phone the header is gone, so a number says what it is.
function Labeled({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <span className="text-muted-foreground mr-1.5 font-sans md:hidden">{label}</span>
      {children}
    </>
  )
}

// The zones, sorted by name. A zone that is not served as usual shows the
// words of the server under it, and a forgotten freeze shows its line.
// A cell of its own holds the menu, for an operator and an admin.
export function ZoneTable({
  rows,
  role,
  onRemove,
}: {
  rows: ZoneListRow[]
  role: Role | null
  onRemove: (row: ZoneListRow) => void
}) {
  const { t } = useTranslation()
  const writer = role !== null && canWrite(role)
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("name", {
          id: "name" satisfies ColumnId,
          header: t("zones.name"),
          cell: ({ row }) => (
            <Link
              href={zoneHref(row.original.id)}
              className="focus-visible:ring-ring rounded-sm underline-offset-4 outline-none hover:underline focus-visible:ring-2"
            >
              {row.original.name}
            </Link>
          ),
        }),
        helper.display({
          id: "kind" satisfies ColumnId,
          header: t("zones.kind"),
          cell: ({ row }) => <Labeled label={t("zones.kind")}>{textOf(row.original.kind, t)}</Labeled>,
        }),
        helper.display({
          id: "state" satisfies ColumnId,
          header: t("zones.state"),
          cell: ({ row }) => {
            const { word, color } = row.original.state
            return (
              <span className={color === null ? "text-muted-foreground" : STATE_CLASS[color]}>{textOf(word, t)}</span>
            )
          },
        }),
        helper.display({
          id: "records" satisfies ColumnId,
          header: t("zones.records"),
          cell: ({ row }) => {
            const { records } = row.original
            return (
              <Labeled label={t("zones.records")}>
                {records === null ? DASH : typeof records === "number" ? records : textOf(records, t)}
              </Labeled>
            )
          },
        }),
        helper.display({
          id: "serial" satisfies ColumnId,
          header: t("zones.serial"),
          cell: ({ row }) => (
            <Labeled label={t("zones.serial")}>{row.original.serial === null ? DASH : row.original.serial}</Labeled>
          ),
        }),
        ...(writer
          ? [
              helper.display({
                id: "actions" satisfies ColumnId,
                header: () => <span className="sr-only">{t("zones.actions")}</span>,
                cell: ({ row }) => {
                  const zone = row.original
                  const menu = rowMenu({ kind: zone.rawKind, state: zone.rawState }, role)
                  if (menu === "none") return null
                  return <ZoneRowMenu menu={menu} name={zone.name} onRemove={() => onRemove(zone)} />
                },
              }),
            ]
          : []),
      ]),
    [t, writer, role, onRemove],
  )
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.id })
  return (
    <div className="rounded-lg border">
      <table className="w-full text-sm max-md:block" aria-label={t("zones.title")}>
        <thead className="text-muted-foreground text-left max-md:hidden">
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id} className="h-10 border-b">
              {group.headers.map((header) => (
                <th
                  key={header.id}
                  scope="col"
                  className={`px-3 font-medium whitespace-nowrap ${COLUMN_CLASS[header.column.id as ColumnId].head}`}
                >
                  <table.FlexRender header={header} />
                </th>
              ))}
            </tr>
          ))}
        </thead>
        {table.getRowModel().rows.map((row) => {
          const zone = row.original
          const under = zone.reason !== null || zone.forgottenFreeze !== null
          return (
            <tbody key={row.id} className="border-b last:border-b-0 max-md:block">
              <tr
                className={`align-top max-md:flex max-md:flex-wrap max-md:gap-x-4 max-md:gap-y-0.5 max-md:px-3 max-md:pt-2.5 max-md:after:order-2 max-md:after:h-0 max-md:after:basis-full ${under ? "" : "max-md:pb-2.5"}`}
              >
                {row.getAllCells().map((cell) => (
                  <td
                    key={cell.id}
                    className={`px-3 pt-2.5 max-md:block max-md:p-0 ${under ? "" : "pb-2.5"} ${COLUMN_CLASS[cell.column.id as ColumnId].cell}`}
                  >
                    <table.FlexRender cell={cell} />
                  </td>
                ))}
              </tr>
              {under ? (
                <tr className="max-md:block">
                  <td colSpan={columns.length} className="px-3 pt-1 pb-2.5 max-md:block">
                    <div className="text-muted-foreground flex max-w-prose flex-col gap-1 text-sm break-words">
                      {zone.reason !== null ? <p>{zone.reason}</p> : null}
                      {zone.forgottenFreeze !== null ? <p>{textOf(zone.forgottenFreeze, t)}</p> : null}
                    </div>
                  </td>
                </tr>
              ) : null}
            </tbody>
          )
        })}
      </table>
    </div>
  )
}
