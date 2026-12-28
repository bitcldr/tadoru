import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, useContext, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { OpenRow } from "@/components/tables/open-row"
import { PhoneLabel } from "@/components/tables/phone-label"
import {
  actionWords,
  moreWords,
  type Names,
  onWords,
  resultOf,
  timeWords,
  wayWords,
  whoWords,
} from "@/features/audit/rows"
import type { AuditRow } from "@/lib/api/audit"

// Opens a row in the drawer. `opener` is the button of its row, which takes the focus back.
export type OpenAuditRow = (row: AuditRow, opener: HTMLElement) => void

export const RESULT_CLASS = { pine: "text-pine", ochre: "text-ochre", crimson: "text-crimson" } as const

type ColumnId = "when" | "who" | "what" | "on" | "result"

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, AuditRow>()

type RowParts = { names: Names; onOpen: OpenAuditRow }
const RowPartsOf = createContext<RowParts | null>(null)

function useRowParts(): RowParts {
  const parts = useContext(RowPartsOf)
  if (parts === null) throw new Error("A cell of the audit needs its AuditTable.")
  return parts
}

// Each row is one line on a wide screen, and the drawer has the whole texts. On a phone the header row hides, and each row
// has the time and the result, then who, what and on what.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  when: { head: "w-44", cell: "whitespace-nowrap tabular-nums max-md:order-1" },
  // A screen between a phone and 1024 px has no room for these two. There the name stands under what they
  // did, and the drawer alone has what they did it to.
  who: {
    head: "w-40 max-lg:hidden xl:w-48",
    cell: "md:max-lg:hidden md:truncate max-md:order-3 max-md:basis-full max-md:wrap-anywhere",
  },
  what: { cell: "lg:truncate max-lg:whitespace-normal max-lg:wrap-anywhere max-md:order-4 max-md:basis-full" },
  on: {
    head: "w-36 max-lg:hidden xl:w-44",
    cell: "md:max-lg:hidden md:truncate max-md:order-5 max-md:basis-full max-md:wrap-anywhere max-md:empty:hidden",
  },
  result: { head: "w-36", cell: "max-md:order-2" },
}

// The rows of one page, in the order of the server.
export function AuditTable({ rows, names, onOpen }: { rows: readonly AuditRow[]; names: Names; onOpen: OpenAuditRow }) {
  const { t } = useTranslation()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "when" satisfies ColumnId,
          header: t("audit.column.when"),
          cell: ({ row }) => <WhenCell row={row.original} />,
        }),
        helper.display({
          id: "who" satisfies ColumnId,
          header: t("audit.column.who"),
          cell: ({ row }) => <WhoCell row={row.original} />,
        }),
        helper.display({
          id: "what" satisfies ColumnId,
          header: t("audit.column.what"),
          cell: ({ row }) => <WhatCell row={row.original} />,
        }),
        helper.display({
          id: "on" satisfies ColumnId,
          header: t("audit.column.on"),
          cell: ({ row }) => <OnCell row={row.original} />,
        }),
        helper.display({
          id: "result" satisfies ColumnId,
          header: t("audit.column.result"),
          cell: ({ row }) => {
            const { key, color } = resultOf(row.original)
            return (
              <>
                <PhoneLabel text={t("audit.column.result")} />
                <span className={RESULT_CLASS[color]}>{t(key)}</span>
              </>
            )
          },
        }),
      ]),
    [t],
  )
  const table = useTable({ features, columns, data: rows, getRowId: (row) => `${row.ledger}-${row.row}` })
  return (
    <RowPartsOf value={{ names, onOpen }}>
      <DataTable
        table={table}
        label={t("audit.title")}
        phone="stack"
        columns={COLUMN_CLASS}
        opens={() => true}
        tableClass="table-fixed"
        rowClass="max-md:flex-wrap max-md:gap-x-4 max-md:gap-y-1"
      />
    </RowPartsOf>
  )
}

function WhenCell({ row }: { row: AuditRow }) {
  const { t } = useTranslation()
  const { onOpen } = useRowParts()
  const time = timeWords(row)
  return (
    <>
      <PhoneLabel text={t("audit.column.when")} />
      <OpenRow
        label={t("audit.open", { time, what: actionWords(row.action, t, row.ledger) })}
        onClick={(event) => onOpen(row, event.currentTarget)}
      >
        {time}
      </OpenRow>
    </>
  )
}

function WhoCell({ row }: { row: AuditRow }) {
  const { t } = useTranslation()
  const who = whoWords(row, t)
  // The server names itself, so its way in says nothing new.
  const way = row.how === "server" ? null : wayWords(row.how, t)
  return (
    <span title={who}>
      <PhoneLabel text={t("audit.column.who")} />
      {who}
      {way === null ? null : <span className="text-muted-foreground"> {way}</span>}
    </span>
  )
}

function WhatCell({ row }: { row: AuditRow }) {
  const { t } = useTranslation()
  const what = actionWords(row.action, t, row.ledger)
  const more = moreWords(row, t)
  return (
    <span title={more === null ? what : `${what}: ${more}`}>
      <PhoneLabel text={t("audit.column.what")} />
      {what}
      {more === null ? null : <span className="text-muted-foreground">: {more}</span>}
      <span className="text-muted-foreground hidden truncate md:max-lg:block">{whoWords(row, t)}</span>
    </span>
  )
}

function OnCell({ row }: { row: AuditRow }) {
  const { t } = useTranslation()
  const { names } = useRowParts()
  const on = onWords(row, names, t)
  if (on === null) return null
  return (
    <span title={on.text}>
      <PhoneLabel text={t("audit.column.on")} />
      <span className={on.mono ? "font-mono text-[0.9em]" : undefined}>{on.text}</span>
    </span>
  )
}
