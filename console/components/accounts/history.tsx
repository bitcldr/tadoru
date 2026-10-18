"use client"

import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import type { ChangeWhat, HistoryViewRow } from "@/lib/accounts/view"
import type { Phrase } from "@/lib/phrase"

type ColumnId = "when" | "who" | "what"

// The class of the header and of the cells of each column. On a phone, the
// header goes and each row stacks in two lines: the time and who, then what.
const COLUMN_CLASS: Readonly<Record<ColumnId, { head: string; cell: string }>> = {
  when: { head: "", cell: "whitespace-nowrap tabular-nums" },
  who: { head: "", cell: "font-medium break-words md:max-w-48 md:font-normal" },
  what: { head: "", cell: "w-full min-w-0 break-words max-md:basis-full" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, HistoryViewRow>()

// The changes of the accounts, newest first, as historyRows gives them. The
// server keeps the newest 200 only.
export function HistoryTable({ rows }: { rows: HistoryViewRow[] }) {
  const { t } = useTranslation()
  const columns = useMemo(() => {
    const say = (text: Phrase | string) => (typeof text === "string" ? text : t(text.key, text.values))
    // A role in "What" gets its text first, and goes in as the value `role`.
    const sayWhat = (what: ChangeWhat) =>
      t(what.key, what.role ? { ...what.values, role: say(what.role) } : what.values)
    return helper.columns([
      helper.accessor("time", {
        id: "when" satisfies ColumnId,
        header: t("accounts.historyWhen"),
        cell: ({ row }) => row.original.time,
      }),
      helper.display({
        id: "who" satisfies ColumnId,
        header: t("accounts.historyWho"),
        cell: ({ row }) => say(row.original.who),
      }),
      helper.display({
        id: "what" satisfies ColumnId,
        header: t("accounts.historyWhat"),
        cell: ({ row }) => sayWhat(row.original.what),
      }),
    ])
  }, [t])
  // Two changes can share the same second and the same words, so the place
  // of each row names it. The list changes only as a whole, on a new read.
  const table = useTable({ features, columns, data: rows, getRowId: (_row, index) => String(index) })
  return (
    <div className="rounded-lg border">
      <table className="w-full text-sm max-md:block" aria-label={t("accounts.history")}>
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
        <tbody className="max-md:block">
          {table.getRowModel().rows.map((row) => (
            <tr
              key={row.id}
              className="border-b align-top last:border-b-0 max-md:flex max-md:flex-wrap max-md:gap-x-3 max-md:gap-y-1 max-md:px-3 max-md:py-2.5"
            >
              {row.getAllCells().map((cell) => (
                <td
                  key={cell.id}
                  className={`px-3 py-2.5 max-md:block max-md:p-0 ${COLUMN_CLASS[cell.column.id as ColumnId].cell}`}
                >
                  <table.FlexRender cell={cell} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
