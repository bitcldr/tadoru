import { RiMoreLine } from "@remixicon/react"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { Button, buttonVariants } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import type { AccountViewRow } from "@/features/accounts/view"
import { ACCOUNT_PATH } from "@/lib/navigation"
import { PhoneLabel } from "@/components/tables/phone-label"
import { textOf } from "@/lib/phrase"

type ColumnId = "name" | "display" | "role" | "password" | "changed" | "actions"

// The class of the header and of the cells of each column. On a phone, the
// header goes, and each row holds two cells: the name, with the other parts
// on a second line under it, and the menu at the end of the first line.
const COLUMN_CLASS: Readonly<Record<ColumnId, string>> = {
  name: "min-w-0 max-md:flex-1 md:whitespace-nowrap",
  display: "w-full min-w-0 break-words max-md:hidden",
  role: "whitespace-nowrap max-md:hidden",
  password: "whitespace-nowrap max-md:hidden",
  changed: "whitespace-nowrap tabular-nums max-md:hidden",
  actions: "text-right whitespace-nowrap",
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
    return helper.columns([
      helper.display({
        id: "name" satisfies ColumnId,
        header: t("accounts.name"),
        cell: ({ row }) => {
          const account = row.original
          return (
            <div className="flex min-w-0 flex-col">
              <span className="font-mono font-medium max-md:break-all">{textOf(account.label, t)}</span>
              {/* On a phone, the other columns follow on a second line. */}
              <span className="text-muted-foreground flex flex-wrap gap-x-3 text-sm md:hidden">
                {account.display !== null ? (
                  <span className="break-words">
                    <PhoneLabel text={t("accounts.display")} />
                    {account.display}
                  </span>
                ) : null}
                <span>
                  <PhoneLabel text={t("accounts.role")} />
                  {textOf(account.role, t)}
                </span>
                <span>
                  <PhoneLabel text={t("accounts.password")} />
                  {textOf(account.password, t)}
                </span>
                <span className="tabular-nums">
                  <PhoneLabel text={t("accounts.changed")} />
                  {account.changed}
                </span>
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
        cell: ({ row }) => textOf(row.original.role, t),
      }),
      helper.display({
        id: "password" satisfies ColumnId,
        header: t("accounts.password"),
        cell: ({ row }) => textOf(row.original.password, t),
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
              <NavLink to={ACCOUNT_PATH} className={buttonVariants({ variant: "link", size: "sm" })}>
                {t("accounts.yourAccount")}
              </NavLink>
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
              className="border-b align-middle last:border-b-0 max-md:flex max-md:items-start max-md:gap-x-3 max-md:px-3 max-md:py-2.5"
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
