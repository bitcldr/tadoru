import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { PhoneLabel } from "@/components/tables/phone-label"
import type { ChangeWhat, HistoryViewRow } from "@/features/accounts/view"
import { textOf } from "@/lib/phrase"

type ColumnId = "when" | "who" | "what"

// The class of the header and of the cells of each column. On a phone, the
// header goes and each row stacks in two lines: the time and who, then what.
const COLUMN_CLASS: Readonly<Record<ColumnId, string>> = {
  when: "whitespace-nowrap tabular-nums",
  who: "font-medium break-words md:max-w-48 md:font-normal",
  what: "w-full min-w-0 break-words max-md:basis-full",
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, HistoryViewRow>()

// The changes of the accounts, newest first, as historyRows gives them: the
// first page, and the older pages that "Load older changes" added.
export function HistoryTable({ rows }: { rows: HistoryViewRow[] }) {
  const { t } = useTranslation()
  const columns = useMemo(() => {
    // A role in "What" gets its text first, and goes in as the value `role`.
    const sayWhat = (what: ChangeWhat) =>
      t(what.key, what.role ? { ...what.values, role: textOf(what.role, t) } : what.values)
    return helper.columns([
      helper.accessor("time", {
        id: "when" satisfies ColumnId,
        header: t("accounts.historyWhen"),
        cell: ({ row }) => (
          <>
            <PhoneLabel text={t("accounts.historyWhen")} />
            {row.original.time}
          </>
        ),
      }),
      helper.display({
        id: "who" satisfies ColumnId,
        header: t("accounts.historyWho"),
        cell: ({ row }) => (
          <>
            <PhoneLabel text={t("accounts.historyWho")} />
            {textOf(row.original.who, t)}
          </>
        ),
      }),
      helper.display({
        id: "what" satisfies ColumnId,
        header: t("accounts.historyWhat"),
        cell: ({ row }) => sayWhat(row.original.what),
      }),
    ])
  }, [t])
  // Two changes can share the same second and the same words, so the place
  // of each row names it. A row holds no state, so a row that an older page
  // moves only draws again.
  const table = useTable({ features, columns, data: rows, getRowId: (_row, index) => String(index) })
  return (
    <div className="rounded-lg border">
      <table className="w-full text-sm max-md:block" aria-label={t("accounts.history")}>
        <thead className="text-muted-foreground text-left max-md:hidden">
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id} className="h-10 border-b">
              {group.headers.map((header) => (
                <th key={header.id} scope="col" className="px-3 font-medium whitespace-nowrap">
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
                  className={`px-3 py-2.5 max-md:block max-md:p-0 ${COLUMN_CLASS[cell.column.id as ColumnId]}`}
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
