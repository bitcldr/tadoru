"use client"

import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useId, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import type { TokenViewRow } from "@/lib/accounts/view"

type ColumnId = "token" | "label" | "account" | "made" | "actions"

// The class of the header and of the cells of each column. On a phone, the
// header goes, and each row holds two cells: the token, with the other parts
// on a second line under it, and "Revoke" at the end of the first line.
const COLUMN_CLASS: Readonly<Record<ColumnId, { head: string; cell: string }>> = {
  token: { head: "", cell: "min-w-0 max-md:flex-1 md:whitespace-nowrap" },
  label: { head: "", cell: "w-full min-w-0 break-words max-md:hidden" },
  account: { head: "", cell: "whitespace-nowrap max-md:hidden" },
  made: { head: "", cell: "whitespace-nowrap tabular-nums max-md:hidden" },
  actions: { head: "", cell: "text-right whitespace-nowrap" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, TokenViewRow>()

type TokenTableProps = {
  rows: TokenViewRow[]
  onRevoke: (row: TokenViewRow) => void
  // A read or a change runs, so "Revoke" waits for it.
  waiting: boolean
  // Your account shows the tokens of the user only, so it leaves out the
  // account. The Accounts page shows it.
  withAccount?: boolean
}

// The tokens of every account, newest first, in the order of the server. The
// table shows the public half of each token only: the server never gives the
// secret half again. Each row offers "Revoke", which the page asks about
// first.
export function TokenTable({ rows, onRevoke, waiting, withAccount = true }: TokenTableProps) {
  const { t } = useTranslation()
  // The id of the token cell of each row, which its "Revoke" points to.
  const tokenId = useId()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("id", {
          id: "token" satisfies ColumnId,
          header: t("tokens.token"),
          cell: ({ row }) => {
            const token = row.original
            return (
              <div className="flex min-w-0 flex-col">
                <span id={`${tokenId}-${token.id}`} className="font-mono font-medium max-md:break-all">
                  {token.id}
                </span>
                {/* On a phone, the other columns follow on a second line. */}
                <span className="text-muted-foreground flex flex-wrap gap-x-3 text-sm md:hidden">
                  {token.label !== null ? <span className="break-words">{token.label}</span> : null}
                  {withAccount ? <span className="font-mono">{token.account}</span> : null}
                  <span className="tabular-nums">{token.made}</span>
                </span>
              </div>
            )
          },
        }),
        helper.display({
          id: "label" satisfies ColumnId,
          header: t("tokens.label"),
          cell: ({ row }) => row.original.label ?? "",
        }),
        helper.accessor("account", {
          id: "account" satisfies ColumnId,
          header: t("tokens.account"),
          cell: ({ row }) => <span className="font-mono">{row.original.account}</span>,
        }),
        helper.accessor("made", {
          id: "made" satisfies ColumnId,
          header: t("tokens.made"),
          cell: ({ row }) => row.original.made,
        }),
        helper.display({
          id: "actions" satisfies ColumnId,
          header: "",
          cell: ({ row }) => (
            <Button
              variant="outline"
              size="sm"
              disabled={waiting}
              aria-describedby={`${tokenId}-${row.original.id}`}
              onClick={() => onRevoke(row.original)}
            >
              {t("tokens.revoke")}
            </Button>
          ),
        }),
      ]),
    [t, tokenId, onRevoke, waiting, withAccount],
  )
  // The server gives each token once, so its public id names the row.
  const shown = useMemo(
    () => (withAccount ? columns : columns.filter((column) => column.id !== ("account" satisfies ColumnId))),
    [columns, withAccount],
  )
  const table = useTable({ features, columns: shown, data: rows, getRowId: (row) => row.id })
  return (
    <div className="rounded-lg border">
      <table className="w-full text-sm max-md:block" aria-label={t("tokens.title")}>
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
              className="border-b align-middle last:border-b-0 max-md:flex max-md:items-start max-md:gap-x-3 max-md:px-3 max-md:py-2.5"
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
