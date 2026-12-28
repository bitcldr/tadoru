import { RiMoreLine } from "@remixicon/react"
import { useMutation } from "@tanstack/react-query"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, type ReactNode, type RefObject, useContext, useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { DetailDrawer, DrawerActions } from "@/components/forms/side-drawer"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { OpenRow } from "@/components/tables/open-row"
import { PhoneLabel } from "@/components/tables/phone-label"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { tokenRevoke } from "@/features/accounts/reads"
import { useQuestion } from "@/features/accounts/use-question"
import type { TokenViewRow } from "@/features/accounts/view"
import { useKept } from "@/hooks/use-kept"
import { failed, saved } from "@/lib/feedback/toast"
import { textOf } from "@/lib/phrase"

type ColumnId = "token" | "label" | "account" | "made" | "ends" | "lastUsed" | "actions"

const TIME = "whitespace-nowrap tabular-nums"

// The class of each column. From 768 px, the widths are fixed, so the table is never wider than the page:
// the label and the account share what the token and the times leave, and a long text is cut at the end of
// its cell. The columns that do not fit go, and the panel has them. On a phone, the header goes, and each
// row holds two cells: the token, with the other parts on more lines under it, and the menu at the end of
// the first line.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  token: { head: "w-36", cell: "min-w-0 max-md:flex-1" },
  label: { cell: "truncate max-md:hidden" },
  account: { cell: "truncate max-md:hidden" },
  made: { head: "w-38 max-xl:hidden", cell: `${TIME} max-md:hidden md:max-xl:hidden` },
  ends: { head: "w-38 lg:w-60", cell: `${TIME} max-md:hidden` },
  lastUsed: { head: "w-38 max-lg:hidden", cell: `${TIME} max-md:hidden md:max-lg:hidden` },
  actions: { head: "w-14", cell: "text-right whitespace-nowrap" },
}

// The account takes the place of the times, and under 1024 px the one of the label.
const WITH_ACCOUNT: typeof COLUMN_CLASS = {
  ...COLUMN_CLASS,
  label: { head: "max-lg:hidden", cell: "truncate max-md:hidden md:max-lg:hidden" },
  made: { head: "w-38 max-2xl:hidden", cell: `${TIME} max-md:hidden md:max-2xl:hidden` },
  lastUsed: { head: "w-38 max-xl:hidden", cell: `${TIME} max-md:hidden md:max-xl:hidden` },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, TokenViewRow>()

type TokenTableProps = {
  rows: readonly TokenViewRow[]
  // Opens the question of "Revoke".
  onRevoke: (row: TokenViewRow) => void
  // A read or a change runs, so "Revoke" waits for it.
  waiting: boolean
  // Your account shows the tokens of the user only, so it leaves out the
  // account. The Accounts page shows it.
  withAccount?: boolean
}

// The parts of the rows that change with each read, so the columns stay the same and an open menu
// stays open.
type RowParts = Pick<TokenTableProps, "onRevoke" | "waiting"> & { onOpen: (row: TokenViewRow) => void }
const RowPartsOf = createContext<RowParts | null>(null)

function useRowParts(): RowParts {
  const parts = useContext(RowPartsOf)
  if (parts === null) throw new Error("A row of the tokens needs its TokenTable.")
  return parts
}

// The tokens, newest first, in the order of the server. The table shows the public half of each token only:
// the server never gives the secret half again. A click on a row opens the token in full, and the menu of
// the row holds "Revoke", which the page asks about first.
export function TokenTable({ rows, onRevoke, waiting, withAccount = true }: TokenTableProps) {
  const { t } = useTranslation()
  const [open, setOpen] = useState<string | null>(null)
  const opened = rows.find((row) => row.id === open) ?? null
  const columns = useMemo(
    () =>
      helper
        .columns([
          helper.accessor("id", {
            id: "token" satisfies ColumnId,
            header: t("tokens.token"),
            cell: ({ row }) => <TokenCell token={row.original} withAccount={withAccount} />,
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
            id: "ends" satisfies ColumnId,
            header: t("tokens.ends"),
            cell: ({ row }) => <EndCell token={row.original} />,
          }),
          helper.display({
            id: "lastUsed" satisfies ColumnId,
            header: t("tokens.lastUsed"),
            cell: ({ row }) => textOf(row.original.lastUsed, t),
          }),
          helper.display({
            id: "actions" satisfies ColumnId,
            header: "",
            cell: ({ row }) => <RowMenu token={row.original} />,
          }),
        ])
        .filter((column) => withAccount || column.id !== ("account" satisfies ColumnId)),
    [t, withAccount],
  )
  // The server gives each token once, so its public id names the row.
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.id })
  return (
    <RowPartsOf value={{ onOpen: (row) => setOpen(row.id), onRevoke, waiting }}>
      <DataTable
        table={table}
        label={t("tokens.title")}
        phone="stack"
        size="line"
        tableClass="md:table-fixed"
        columns={withAccount ? WITH_ACCOUNT : COLUMN_CLASS}
        opens={() => true}
        rowClass="align-middle md:h-10 max-md:items-start max-md:gap-x-3"
      />
      <TokenPanel
        token={opened}
        waiting={waiting}
        withAccount={withAccount}
        onRevoke={(row) => {
          setOpen(null)
          onRevoke(row)
        }}
        onClose={() => setOpen(null)}
      />
    </RowPartsOf>
  )
}

function TokenCell({ token, withAccount }: { token: TokenViewRow; withAccount: boolean }) {
  const { t } = useTranslation()
  const { onOpen } = useRowParts()
  return (
    <div className="flex min-w-0 flex-col">
      <OpenRow
        label={t("tokens.open", { id: token.id })}
        onClick={() => onOpen(token)}
        className="font-mono max-md:break-all md:min-w-0 md:truncate"
      >
        {token.id}
      </OpenRow>
      {/* On a phone, the other columns follow under the token. */}
      <span className="text-muted-foreground flex min-w-0 flex-wrap gap-x-3 text-sm md:hidden">
        {token.label !== null ? (
          <span className="wrap-anywhere">
            <PhoneLabel text={t("tokens.label")} />
            {token.label}
          </span>
        ) : null}
        {withAccount ? (
          <span className="font-mono wrap-anywhere">
            <PhoneLabel text={t("tokens.account")} />
            {token.account}
          </span>
        ) : null}
        <span className="tabular-nums">
          <PhoneLabel text={t("tokens.made")} />
          {token.made}
        </span>
        <span className="flex flex-wrap items-center gap-x-2 tabular-nums">
          <span>
            <PhoneLabel text={t("tokens.ends")} />
            {token.mark === "ended" ? null : textOf(token.ends, t)}
          </span>
          <EndMark mark={token.mark} />
        </span>
        <span className="tabular-nums">
          <PhoneLabel text={t("tokens.lastUsed")} />
          {textOf(token.lastUsed, t)}
        </span>
      </span>
    </div>
  )
}

// The badge "Ends soon" or "Ended".
function EndMark({ mark }: { mark: TokenViewRow["mark"] }) {
  const { t } = useTranslation()
  if (mark === null) return null
  return (
    <Badge variant="secondary" className="shrink-0">
      {t(mark === "ended" ? "tokens.ended" : "tokens.endsSoon")}
    </Badge>
  )
}

// The end of a token. One that ended shows its badge alone, and the panel has the time. Under 1024 px, the
// badge "Ends soon" goes under the time.
function EndCell({ token }: { token: TokenViewRow }) {
  const { t } = useTranslation()
  return (
    <span className="flex items-center gap-x-2 max-lg:flex-wrap">
      {token.mark === "ended" ? null : <span>{textOf(token.ends, t)}</span>}
      <EndMark mark={token.mark} />
    </span>
  )
}

// The menu button of a token, which takes the focus when its question closes.
const menuId = (id: string) => `token-menu-${id}`

function RowMenu({ token }: { token: TokenViewRow }) {
  const { t } = useTranslation()
  const { onRevoke, waiting } = useRowParts()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        id={menuId(token.id)}
        render={<Button variant="ghost" size="icon-sm" aria-label={t("tokens.actions", { id: token.id })} />}
        disabled={waiting}
      >
        <RiMoreLine aria-hidden="true" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-44">
        <DropdownMenuItem variant="destructive" onClick={() => onRevoke(token)}>
          {t("tokens.revoke")}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

type TokenPanelProps = {
  // The token of the open panel, or null while it is closed.
  token: TokenViewRow | null
  waiting: boolean
  withAccount: boolean
  onRevoke: (row: TokenViewRow) => void
  onClose: () => void
}

// One token in full, with who made it. It closes when the token leaves the list.
function TokenPanel({ token, waiting, withAccount, onRevoke, onClose }: TokenPanelProps) {
  const { t } = useTranslation()
  // The panel keeps its last token while it closes, so its text does not go away during the animation.
  const shown = useKept(token)
  return (
    <DetailDrawer
      open={token !== null}
      onClose={onClose}
      title={t("tokens.panel.title")}
      description={t("tokens.panel.about")}
      actions={
        shown === null ? null : (
          <DrawerActions label={t("tokens.panel.actions")}>
            <DropdownMenuItem variant="destructive" disabled={waiting} onClick={() => onRevoke(shown)}>
              {t("tokens.revoke")}
            </DropdownMenuItem>
          </DrawerActions>
        )
      }
    >
      {shown === null ? null : (
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
          <dt className="text-muted-foreground">{t("tokens.token")}</dt>
          <dd className="font-mono wrap-anywhere">{shown.id}</dd>
          {shown.label === null ? null : (
            <>
              <dt className="text-muted-foreground">{t("tokens.label")}</dt>
              <dd className="wrap-anywhere">{shown.label}</dd>
            </>
          )}
          {withAccount ? (
            <>
              <dt className="text-muted-foreground">{t("tokens.account")}</dt>
              <dd className="font-mono wrap-anywhere">{shown.account}</dd>
            </>
          ) : null}
          <dt className="text-muted-foreground">{t("tokens.madeBy")}</dt>
          <dd className={typeof shown.madeBy === "string" ? "font-mono wrap-anywhere" : undefined}>
            {textOf(shown.madeBy, t)}
          </dd>
          <dt className="text-muted-foreground">{t("tokens.made")}</dt>
          <dd className="tabular-nums">{shown.detail.made}</dd>
          <dt className="text-muted-foreground">{t("tokens.ends")}</dt>
          <dd className="flex flex-wrap items-center gap-x-2 tabular-nums">
            {textOf(shown.detail.ends, t)}
            <EndMark mark={shown.mark} />
          </dd>
          <dt className="text-muted-foreground">{t("tokens.lastUsed")}</dt>
          <dd className="tabular-nums">{textOf(shown.detail.lastUsed, t)}</dd>
        </dl>
      )}
    </DetailDrawer>
  )
}

export type Revoke = {
  // Opens the question for the token of the row.
  ask: (row: TokenViewRow) => void
  // True while the revoke runs.
  busy: boolean
  // The question "Revoke token …?", for the page to place.
  dialog: ReactNode
}

// "Revoke" of the Accounts page and of Your account: the question first,
// then DELETE /api/tokens/{id} and a toast. The change marks the lists stale. The server answers 204, and 404 for a token that is already gone.
// `tab` is the tab of the list, which takes the focus where the row is gone.
export function useRevoke(tab: RefObject<HTMLElement | null>): Revoke {
  const { t } = useTranslation()
  const { mutateAsync } = useMutation(tokenRevoke())
  const { asked, ask, busy, question } = useQuestion<TokenViewRow>({
    tab,
    // The question can come from the panel, which is closed then.
    opener: (row) => document.getElementById(menuId(row.id)) ?? true,
    send: async ({ id }) => {
      const answer = await mutateAsync(id)
      if (answer.ok) saved(t("tokens.revoked", { id }))
      else failed(answer.problem, t)
      return answer
    },
  })
  const dialog = asked ? (
    <Ask {...question} question={t("tokens.revokeTitle", { id: asked.id })} action={t("tokens.revokeAction")} />
  ) : null
  return { ask, busy, dialog }
}
