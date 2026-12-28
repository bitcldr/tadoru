import { RiMoreLine } from "@remixicon/react"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, type RefObject, useContext, useMemo, useState } from "react"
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
import { Badge } from "@/components/ui/badge"
import { accountMenuId, type AccountViewRow } from "@/features/accounts/view"
import { ACCOUNT_PATH } from "@/lib/navigation"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { OpenRow } from "@/components/tables/open-row"
import { PhoneLabel } from "@/components/tables/phone-label"
import { textOf } from "@/lib/phrase"

type ColumnId = "name" | "display" | "role" | "password" | "changed" | "actions"

// The class of each column. From 768 px, the widths are fixed, so the table is never wider than the page:
// the name and the shown name share what the rest leaves, and a long one is cut. The columns that do not
// fit in a narrow window go: "Edit" has the shown name, and the history has the changes. On a phone, the
// header goes, and each row holds two cells: the name, with the other parts on a second line under it, and
// the menu at the end of the first line.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  name: { cell: "min-w-0 max-md:flex-1" },
  display: { head: "max-lg:hidden", cell: "truncate max-md:hidden md:max-lg:hidden" },
  role: { head: "w-28", cell: "truncate max-md:hidden" },
  password: { head: "w-24", cell: "whitespace-nowrap max-md:hidden" },
  changed: { head: "w-33 max-lg:hidden", cell: "whitespace-nowrap tabular-nums max-md:hidden md:max-lg:hidden" },
  // The row of the user has the link "Your account" here.
  actions: { head: "w-30", cell: "text-right whitespace-nowrap" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, AccountViewRow>()

// What a row of another account offers. Each gets the id of the account.
export type RowActions = {
  onEdit: (id: string) => void
  onRights: (id: string) => void
  onPassword: (id: string) => void
  // Opens the form that takes the second factor of the account away.
  onRemoveFactor: (id: string) => void
  // Opens the form of a new token that acts as the account.
  onNewToken: (id: string) => void
  // Opens the tab "Sessions", which takes the focus, because the menu button of the row is then hidden.
  onSessions: (id: string) => void
  sessionsTab: RefObject<HTMLElement | null>
  onEndSessions: (id: string) => void
  // "Turn off" where `off` is true, and else "Turn on".
  onSwitch: (id: string, off: boolean) => void
  onRemove: (id: string) => void
  // A read or a change runs, so the menus wait for it.
  waiting: boolean
}

// The actions of the rows. The page makes them anew when a read or a change starts or ends, so
// the cells read them here, and the columns stay the same. Each cell then stays mounted, with an
// open menu and the menu button that opened a form.
const RowActionsOf = createContext<RowActions | null>(null)

// The accounts by name. The row of the user says "(you)", has no menu, and
// links to Your account. Every other row has the menu "Edit", "Rights", "Set
// password", "Remove the second factor" where it has one, "New token", "Show sessions",
// "End all sessions", "Turn off" or "Turn on", and "Remove". An account that is off
// has the badge "Off".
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
              {/* Under 1024 px, the badge goes under the name, so the name is not cut for it. */}
              <span className="flex min-w-0 items-center gap-x-2 max-lg:flex-wrap">
                <AccountName account={account} />
                {account.off ? (
                  <Badge variant="secondary" className="shrink-0">
                    {t("accounts.off")}
                  </Badge>
                ) : null}
              </span>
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
          return <RowMenu id={account.id} name={account.name} off={account.off} factor={account.factor} />
        },
      }),
    ])
  }, [t])
  // The server gives each account once, so its id names the row.
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.id })
  return (
    <RowActionsOf value={actions}>
      <DataTable
        table={table}
        label={t("accounts.title")}
        phone="stack"
        size="line"
        tableClass="md:table-fixed"
        columns={COLUMN_CLASS}
        opens={(row) => !row.original.mine && !actions.waiting}
        rowClass="align-middle md:h-10 max-md:items-start max-md:gap-x-3"
      />
    </RowActionsOf>
  )
}

// The name of an account, which opens its form. The account of the user links to its own page.
function AccountName({ account }: { account: AccountViewRow }) {
  const { t } = useTranslation()
  const actions = useContext(RowActionsOf)
  const text = textOf(account.label, t)
  if (account.mine || actions === null) return <span className="font-mono max-md:break-all md:truncate">{text}</span>
  return (
    <OpenRow
      label={t("accounts.open", { name: account.name })}
      disabled={actions.waiting}
      onClick={() => actions.onEdit(account.id)}
      className="max-w-full font-mono max-md:break-all md:min-w-0 md:truncate"
    >
      {text}
    </OpenRow>
  )
}

// The menu of one row. Its button names the account to a screen reader.
function RowMenu({ id, name, off, factor }: Pick<AccountViewRow, "id" | "name" | "off" | "factor">) {
  const { t } = useTranslation()
  const actions = useContext(RowActionsOf)
  // The user picked "Show sessions". Only then does the menu say where the focus goes, because a menu that
  // says it takes the focus back from the question or the form that an item opened.
  const [left, setLeft] = useState(false)
  if (actions === null) throw new Error("A row menu of the accounts table needs its AccountTable.")
  return (
    <DropdownMenu
      onOpenChange={(open) => {
        if (open) setLeft(false)
      }}
    >
      <DropdownMenuTrigger
        id={accountMenuId(id)}
        render={<Button variant="ghost" size="icon-sm" aria-label={t("accounts.actions", { name })} />}
        disabled={actions.waiting}
      >
        <RiMoreLine aria-hidden="true" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-56" finalFocus={left ? actions.sessionsTab : undefined}>
        <DropdownMenuItem onClick={() => actions.onEdit(id)}>{t("accounts.edit")}</DropdownMenuItem>
        <DropdownMenuItem onClick={() => actions.onRights(id)}>{t("rights.title")}</DropdownMenuItem>
        <DropdownMenuItem onClick={() => actions.onPassword(id)}>{t("accounts.setPassword")}</DropdownMenuItem>
        {factor ? (
          <DropdownMenuItem onClick={() => actions.onRemoveFactor(id)}>{t("accounts.removeFactor")}</DropdownMenuItem>
        ) : null}
        <DropdownMenuItem onClick={() => actions.onNewToken(id)}>{t("accounts.newToken")}</DropdownMenuItem>
        <DropdownMenuItem
          onClick={() => {
            setLeft(true)
            actions.onSessions(id)
          }}
        >
          {t("accounts.showSessions")}
        </DropdownMenuItem>
        <DropdownMenuItem onClick={() => actions.onEndSessions(id)}>{t("accounts.endSessions")}</DropdownMenuItem>
        <DropdownMenuItem onClick={() => actions.onSwitch(id, !off)}>
          {t(off ? "accounts.turnOn" : "accounts.turnOff")}
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem variant="destructive" onClick={() => actions.onRemove(id)}>
          {t("accounts.remove")}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
