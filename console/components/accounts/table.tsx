"use client"

import { RiMoreLine } from "@remixicon/react"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import Link from "next/link"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { Button, buttonVariants } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import type { AccountViewRow } from "@/lib/accounts/view"
import { ACCOUNT_PATH } from "@/lib/navigation"
import type { Phrase } from "@/lib/phrase"

type ColumnId = "name" | "display" | "role" | "password" | "changed" | "actions"

// The class of the header and of the cells of each column. On a phone, the
// header goes, and each row holds two cells: the name, with the other parts
// on a second line under it, and the menu at the end of the first line.
const COLUMN_CLASS: Readonly<Record<ColumnId, { head: string; cell: string }>> = {
  name: { head: "", cell: "min-w-0 max-md:flex-1 md:whitespace-nowrap" },
  display: { head: "", cell: "w-full min-w-0 break-words max-md:hidden" },
  role: { head: "", cell: "whitespace-nowrap max-md:hidden" },
  password: { head: "", cell: "whitespace-nowrap max-md:hidden" },
  changed: { head: "", cell: "whitespace-nowrap tabular-nums max-md:hidden" },
  actions: { head: "", cell: "text-right whitespace-nowrap" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, AccountViewRow>()

// What a row of another account offers. Each gets the id of the account.
export type RowActions = {
  onEdit: (id: string) => void
  onPassword: (id: string) => void
  onRemove: (id: string) => void
  // A read or a change runs, so the menus wait for it.
  waiting: boolean
}

// The accounts by name. The row of the user says "(you)", has no menu, and
// links to Your account. Every other row has the menu "Edit", "Set
// password" and "Remove".
export function AccountTable({ rows, actions }: { rows: AccountViewRow[]; actions: RowActions }) {
  const { t } = useTranslation()
  const columns = useMemo(() => {
    const say = (text: Phrase | string) => (typeof text === "string" ? text : t(text.key, text.values))
    return helper.columns([
      helper.display({
        id: "name" satisfies ColumnId,
        header: t("accounts.name"),
        cell: ({ row }) => {
          const account = row.original
          return (
            <div className="flex min-w-0 flex-col">
              <span className="font-mono font-medium max-md:break-all">{say(account.label)}</span>
              {/* On a phone, the other columns follow on a second line. */}
              <span className="text-muted-foreground flex flex-wrap gap-x-3 text-sm md:hidden">
                {account.display !== null ? <span className="break-words">{account.display}</span> : null}
                <span>{say(account.role)}</span>
                <span>{t("accounts.passwordLine", { state: say(account.password) })}</span>
                <span className="tabular-nums">{account.changed}</span>
              </span>
            </div>
          )
        },
      }),
      helper.display({
        id: "display" satisfies ColumnId,
        header: t("accounts.display"),
        cell: ({ row }) => row.original.display ?? "",
      }),
      helper.display({
        id: "role" satisfies ColumnId,
        header: t("accounts.role"),
        cell: ({ row }) => say(row.original.role),
      }),
      helper.display({
        id: "password" satisfies ColumnId,
        header: t("accounts.password"),
        cell: ({ row }) => say(row.original.password),
      }),
      helper.accessor("changed", {
        id: "changed" satisfies ColumnId,
        header: t("accounts.changed"),
        cell: ({ row }) => row.original.changed,
      }),
      helper.display({
        id: "actions" satisfies ColumnId,
        header: "",
        cell: ({ row }) => {
          const account = row.original
          if (account.mine) {
            return (
              <Link href={ACCOUNT_PATH} className={buttonVariants({ variant: "link", size: "sm" })}>
                {t("accounts.yourAccount")}
              </Link>
            )
          }
          return <RowMenu id={account.id} name={account.name} actions={actions} />
        },
      }),
    ])
  }, [t, actions])
  // The server gives each account once, so its id names the row.
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.id })
  return (
    <div className="rounded-lg border">
      <table className="w-full text-sm max-md:block" aria-label={t("accounts.title")}>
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

// The menu of one row. Its button names the account to a screen reader.
function RowMenu({ id, name, actions }: { id: string; name: string; actions: RowActions }) {
  const { t } = useTranslation()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={<Button variant="ghost" size="icon-sm" aria-label={t("accounts.actions", { name })} />}
        disabled={actions.waiting}
      >
        <RiMoreLine aria-hidden="true" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-44">
        <DropdownMenuItem onClick={() => actions.onEdit(id)}>{t("accounts.edit")}</DropdownMenuItem>
        <DropdownMenuItem onClick={() => actions.onPassword(id)}>{t("accounts.setPassword")}</DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem variant="destructive" onClick={() => actions.onRemove(id)}>
          {t("accounts.remove")}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
