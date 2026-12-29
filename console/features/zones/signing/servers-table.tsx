import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import { type Phrase, textOf } from "@/lib/phrase"

// One server, what names it, and what it answered.
export type ServerLine = { id: string; server: string | null; origin: Phrase; answer: Phrase }

type ColumnId = "server" | "origin" | "answer" | "actions"

// On a phone, the header goes, and each row holds the address, with the other values under it.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  server: { cell: "min-w-0 max-md:basis-full" },
  origin: { cell: "max-md:hidden" },
  answer: { cell: "max-md:hidden" },
  // Under the address on a phone, and gone in a row with none. Else, a long line leaves the addresses their room.
  actions: { cell: "max-md:basis-full max-md:empty:hidden md:w-52" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, ServerLine>()

// Servers that did not confirm, in the order of the answer. A row about no single server says so in place of an
// address. `actions` is what a person can do about the server of a row, by the id of the row.
type ServersTableProps = {
  rows: readonly ServerLine[]
  label: string
  actions?: ReadonlyMap<string, React.ReactNode>
}

export function ServersTable({ rows, label, actions }: ServersTableProps) {
  const { t } = useTranslation()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "server" satisfies ColumnId,
          header: t("zones.signing.ds.address"),
          cell: ({ row: { original: row } }) => (
            <div className="flex flex-col">
              {row.server === null ? (
                <span>{t("zones.signing.steps.noServer")}</span>
              ) : (
                <span className="font-mono wrap-anywhere">{row.server}</span>
              )}
              <span className="text-muted-foreground flex flex-col md:hidden">
                <span>
                  <PhoneLabel text={t("zones.signing.ds.namedBy")} />
                  {textOf(row.origin, t)}
                </span>
                <span>
                  <PhoneLabel text={t("zones.signing.ds.answer")} />
                  {textOf(row.answer, t)}
                </span>
              </span>
            </div>
          ),
        }),
        helper.display({
          id: "origin" satisfies ColumnId,
          header: t("zones.signing.ds.namedBy"),
          cell: ({ row }) => textOf(row.original.origin, t),
        }),
        helper.display({
          id: "answer" satisfies ColumnId,
          header: t("zones.signing.ds.answer"),
          cell: ({ row }) => textOf(row.original.answer, t),
        }),
        ...(actions === undefined || actions.size === 0
          ? []
          : [
              helper.display({
                id: "actions" satisfies ColumnId,
                header: "",
                cell: ({ row }) => actions.get(row.id) ?? null,
              }),
            ]),
      ]),
    [t, actions],
  )
  const table = useTable({ features, columns, data: rows as ServerLine[], getRowId: (row) => row.id })
  return (
    <DataTable
      table={table}
      label={label}
      phone="stack"
      rowClass="max-md:flex-wrap max-md:gap-y-2"
      columns={COLUMN_CLASS}
    />
  )
}
