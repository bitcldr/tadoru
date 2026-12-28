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
import { sessionEnd, sessionsEnd } from "@/features/accounts/reads"
import type { SessionViewRow } from "@/features/accounts/session-view"
import { useQuestion } from "@/features/accounts/use-question"
import { useKept } from "@/hooks/use-kept"
import type { Translate } from "@/lib/feedback/problem-message"
import { failed, info, saved } from "@/lib/feedback/toast"
import { textOf } from "@/lib/phrase"
import { cn } from "@/lib/utils"

type ColumnId = "address" | "account" | "browser" | "loggedIn" | "lastUsed" | "ends" | "actions"

const TIME = "whitespace-nowrap tabular-nums"

// The class of each column. From 768 px, the widths are fixed, so the table is never wider than the
// page: the account and the browser share what the address and the times leave, and a long text is cut
// at the end of its cell. The columns that do not fit go, the end first, and the panel has them. On a
// phone, the header goes, and each row holds two cells: the address, with the other parts on more lines
// under it, and the menu at the end of the first line.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  address: { head: "w-40 lg:w-60 2xl:w-96", cell: "min-w-0 max-md:flex-1" },
  account: { cell: "truncate max-md:hidden" },
  // A script can name itself in 200 characters.
  browser: { cell: "truncate max-md:hidden" },
  loggedIn: { head: "w-33", cell: `${TIME} max-md:hidden` },
  lastUsed: { head: "w-33 max-lg:hidden", cell: `${TIME} max-md:hidden md:max-lg:hidden` },
  ends: { head: "w-33 max-xl:hidden", cell: `${TIME} max-md:hidden md:max-xl:hidden` },
  actions: { head: "w-14", cell: "text-right whitespace-nowrap" },
}

// The account takes the place of the browser, and then the one of the last use.
const WITH_ACCOUNT: typeof COLUMN_CLASS = {
  ...COLUMN_CLASS,
  browser: { head: "max-lg:hidden", cell: "truncate max-md:hidden md:max-lg:hidden" },
  lastUsed: { head: "w-33 max-xl:hidden", cell: `${TIME} max-md:hidden md:max-xl:hidden` },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, SessionViewRow>()

// The words that tell one session from the others, for the names of its buttons: its address, its browser
// and its login, after its account in the list of every account.
function whatOf(row: SessionViewRow, withAccount: boolean, t: Translate): string {
  const values = { address: textOf(row.address, t), browser: textOf(row.browser, t), time: row.loggedIn }
  return withAccount ? t("sessions.whatOf", { account: row.account, ...values }) : t("sessions.what", values)
}

type RowParts = {
  onOpen: (row: SessionViewRow) => void
  onEnd: (row: SessionViewRow) => void
  // A read or a change runs, so "End session" waits for it.
  waiting: boolean
  withAccount: boolean
}

// The parts of the rows that change with each read, so the columns stay the same and an open menu
// stays open.
const RowPartsOf = createContext<RowParts | null>(null)

function useRowParts(): RowParts {
  const parts = useContext(RowPartsOf)
  if (parts === null) throw new Error("A row of the sessions needs its SessionTable.")
  return parts
}

type SessionTableProps = {
  rows: readonly SessionViewRow[]
  // Opens the question of "End session".
  onEnd: (row: SessionViewRow) => void
  waiting: boolean
  // The Accounts page shows the account of each session. Your account shows only those of the user.
  withAccount?: boolean
}

// The sessions, newest first, in the order of the server. A click on a row opens the session in full.
// The session of this page has the badge "This session" and no menu, because "Log out" ends it.
export function SessionTable({ rows, onEnd, waiting, withAccount = false }: SessionTableProps) {
  const { t } = useTranslation()
  const [open, setOpen] = useState<string | null>(null)
  const opened = rows.find((row) => row.id === open) ?? null
  const columns = useMemo(
    () =>
      helper
        .columns([
          helper.display({
            id: "address" satisfies ColumnId,
            header: t("sessions.address"),
            cell: ({ row }) => <AddressCell session={row.original} />,
          }),
          helper.display({
            id: "account" satisfies ColumnId,
            header: t("sessions.account"),
            cell: ({ row }) => <span className="font-mono">{row.original.account}</span>,
          }),
          helper.display({
            id: "browser" satisfies ColumnId,
            header: t("sessions.browser"),
            cell: ({ row }) => textOf(row.original.browser, t),
          }),
          helper.display({
            id: "loggedIn" satisfies ColumnId,
            header: t("sessions.loggedIn"),
            cell: ({ row }) => row.original.loggedIn,
          }),
          helper.display({
            id: "lastUsed" satisfies ColumnId,
            header: t("sessions.lastUsed"),
            cell: ({ row }) => textOf(row.original.lastUsed, t),
          }),
          helper.display({
            id: "ends" satisfies ColumnId,
            header: t("sessions.ends"),
            cell: ({ row }) => row.original.ends,
          }),
          helper.display({
            id: "actions" satisfies ColumnId,
            header: "",
            cell: ({ row }) => (row.original.current ? null : <RowMenu session={row.original} />),
          }),
        ])
        .filter((column) => withAccount || column.id !== ("account" satisfies ColumnId)),
    [t, withAccount],
  )
  // The server gives each session once, so its public id names the row.
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.id })
  return (
    <RowPartsOf value={{ onOpen: (row) => setOpen(row.id), onEnd, waiting, withAccount }}>
      <DataTable
        table={table}
        label={t("sessions.title")}
        phone="stack"
        size="line"
        tableClass="md:table-fixed"
        columns={withAccount ? WITH_ACCOUNT : COLUMN_CLASS}
        opens={() => true}
        rowClass="align-middle md:h-10 max-md:items-start max-md:gap-x-3"
      />
      <SessionPanel
        session={opened}
        waiting={waiting}
        withAccount={withAccount}
        onEnd={(row) => {
          setOpen(null)
          onEnd(row)
        }}
        onClose={() => setOpen(null)}
      />
    </RowPartsOf>
  )
}

function AddressCell({ session }: { session: SessionViewRow }) {
  const { t } = useTranslation()
  const { onOpen, withAccount } = useRowParts()
  return (
    <div className="flex min-w-0 flex-col">
      {/* Under 1024 px, the badge goes under the address, so the address is not cut for it. */}
      <span className="flex items-center gap-x-2 max-lg:flex-wrap">
        <OpenRow
          label={t("sessions.open", { what: whatOf(session, withAccount, t) })}
          onClick={() => onOpen(session)}
          className={cn("md:min-w-0 md:truncate", typeof session.address === "string" && "font-mono max-md:break-all")}
        >
          {textOf(session.address, t)}
        </OpenRow>
        {session.current ? (
          <Badge variant="secondary" className="shrink-0">
            {t("sessions.current")}
          </Badge>
        ) : null}
      </span>
      {/* On a phone, the other columns follow under the address. */}
      <span className="text-muted-foreground flex min-w-0 flex-wrap gap-x-3 text-sm md:hidden">
        {withAccount ? (
          <span className="font-mono wrap-anywhere">
            <PhoneLabel text={t("sessions.account")} />
            {session.account}
          </span>
        ) : null}
        <span className="line-clamp-1 break-all">
          <PhoneLabel text={t("sessions.browser")} />
          {textOf(session.browser, t)}
        </span>
        <span className="tabular-nums">
          <PhoneLabel text={t("sessions.loggedIn")} />
          {session.loggedIn}
        </span>
        <span className="tabular-nums">
          <PhoneLabel text={t("sessions.lastUsed")} />
          {textOf(session.lastUsed, t)}
        </span>
        <span className="tabular-nums">
          <PhoneLabel text={t("sessions.ends")} />
          {session.ends}
        </span>
      </span>
    </div>
  )
}

// The menu button of a session, which takes the focus when its question closes.
const menuId = (id: string) => `session-menu-${id}`

function RowMenu({ session }: { session: SessionViewRow }) {
  const { t } = useTranslation()
  const { onEnd, waiting, withAccount } = useRowParts()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        id={menuId(session.id)}
        render={
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label={t("sessions.actions", { what: whatOf(session, withAccount, t) })}
          />
        }
        disabled={waiting}
      >
        <RiMoreLine aria-hidden="true" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-44">
        <DropdownMenuItem variant="destructive" onClick={() => onEnd(session)}>
          {t("sessions.end")}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

type SessionPanelProps = {
  // The session of the open panel, or null while it is closed.
  session: SessionViewRow | null
  waiting: boolean
  withAccount: boolean
  onEnd: (row: SessionViewRow) => void
  onClose: () => void
}

// One session in full, with the whole text of its browser. It closes when the session leaves the list.
function SessionPanel({ session, waiting, withAccount, onEnd, onClose }: SessionPanelProps) {
  const { t } = useTranslation()
  // The panel keeps its last session while it closes, so its text does not go away during the animation.
  const shown = useKept(session)
  return (
    <DetailDrawer
      open={session !== null}
      onClose={onClose}
      title={t("sessions.panel.title")}
      description={t("sessions.panel.about")}
      actions={
        shown === null || shown.current ? null : (
          <DrawerActions label={t("sessions.panel.actions")}>
            <DropdownMenuItem variant="destructive" disabled={waiting} onClick={() => onEnd(shown)}>
              {t("sessions.end")}
            </DropdownMenuItem>
          </DrawerActions>
        )
      }
    >
      {shown === null ? null : (
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
          {withAccount ? (
            <>
              <dt className="text-muted-foreground">{t("sessions.account")}</dt>
              <dd className="font-mono wrap-anywhere">{shown.account}</dd>
            </>
          ) : null}
          <dt className="text-muted-foreground">{t("sessions.address")}</dt>
          <dd className="flex flex-wrap items-center gap-x-2 wrap-anywhere">
            <span className={typeof shown.address === "string" ? "font-mono" : undefined}>
              {textOf(shown.address, t)}
            </span>
            {shown.current ? <Badge variant="secondary">{t("sessions.current")}</Badge> : null}
          </dd>
          <dt className="text-muted-foreground">{t("sessions.loggedIn")}</dt>
          <dd className="tabular-nums">{shown.loggedIn}</dd>
          <dt className="text-muted-foreground">{t("sessions.lastUsed")}</dt>
          <dd className="tabular-nums">{textOf(shown.lastUsed, t)}</dd>
          <dt className="text-muted-foreground">{t("sessions.ends")}</dt>
          <dd className="tabular-nums">{shown.ends}</dd>
          {/* A browser with no short name has only its text. */}
          {shown.browser === shown.agent ? null : (
            <>
              <dt className="text-muted-foreground">{t("sessions.browser")}</dt>
              <dd className="wrap-anywhere">{textOf(shown.browser, t)}</dd>
            </>
          )}
          {shown.agent === null ? null : (
            <>
              <dt className="text-muted-foreground">{t("sessions.agent")}</dt>
              <dd className="flex flex-col gap-1">
                <span className="font-mono wrap-anywhere">{shown.agent}</span>
                <span className="text-muted-foreground">{t("sessions.panel.agentHelp")}</span>
              </dd>
            </>
          )}
        </dl>
      )}
    </DetailDrawer>
  )
}

// The values of the session in the question. The address and the browser come from whoever logged in, so
// each stands under its label, apart from the words of the console.
function SessionValues({ session, withAccount }: { session: SessionViewRow; withAccount: boolean }) {
  const { t } = useTranslation()
  return (
    <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-sm">
      {withAccount ? (
        <>
          <dt className="text-muted-foreground">{t("sessions.account")}</dt>
          <dd className="font-mono wrap-anywhere">{session.account}</dd>
        </>
      ) : null}
      <dt className="text-muted-foreground">{t("sessions.address")}</dt>
      <dd className={cn("wrap-anywhere", typeof session.address === "string" && "font-mono")}>
        {textOf(session.address, t)}
      </dd>
      <dt className="text-muted-foreground">{t("sessions.browser")}</dt>
      <dd className="wrap-anywhere">{textOf(session.browser, t)}</dd>
      <dt className="text-muted-foreground">{t("sessions.loggedIn")}</dt>
      <dd className="tabular-nums">{session.loggedIn}</dd>
    </dl>
  )
}

export type EndSession = {
  // Opens the question for the session of the row.
  ask: (row: SessionViewRow) => void
  // True while the end runs.
  busy: boolean
  // The question "End this session?", for the page to place.
  dialog: ReactNode
}

// "End session" of Your account and of the Accounts page: the question first, then
// DELETE /api/sessions/{id} and a toast. The change marks the lists stale, also where the session
// ended already (404) or no answer came. `tab` is the tab of the list.
export function useEndSession(tab: RefObject<HTMLElement | null>, withAccount = false): EndSession {
  const { t } = useTranslation()
  const { mutateAsync } = useMutation(sessionEnd())
  const { asked, ask, busy, question } = useQuestion<SessionViewRow>({
    tab,
    // The question can come from the panel, which is closed then.
    opener: (row) => document.getElementById(menuId(row.id)) ?? true,
    send: async ({ id }) => {
      const answer = await mutateAsync(id)
      if (answer.ok) saved(t("sessions.ended"))
      else if (answer.problem.status === 404) info(t("sessions.already"))
      else failed(answer.problem, t)
      return answer
    },
  })
  const dialog = asked ? (
    <Ask
      {...question}
      question={t("sessions.endTitle")}
      description={t("sessions.endDescription")}
      action={t("sessions.end")}
    >
      <SessionValues session={asked} withAccount={withAccount} />
    </Ask>
  ) : null
  return { ask, busy, dialog }
}

// `count` is how many sessions the account has in the list of the page, or null before the list came.
export type AccountToEnd = { id: string; name: string; count: number | null }

export type EndAccountSessions = {
  // Opens the question for the account.
  ask: (account: AccountToEnd) => void
  busy: boolean
  dialog: ReactNode
}

function endAllWords(count: number | null, t: Translate): string {
  if (count === null) return t("accounts.endSessionsNoCount")
  return count === 0 ? t("accounts.endSessionsNone") : t("accounts.endSessionsDescription", { count })
}

// "End all sessions" of one account on the Accounts page: the question first, then
// DELETE /api/accounts/{account}/sessions and a toast. `tab` is the tab of the accounts.
export function useEndAccountSessions(tab: RefObject<HTMLElement | null>): EndAccountSessions {
  const { t } = useTranslation()
  const { mutateAsync } = useMutation(sessionsEnd())
  const { asked, ask, busy, question } = useQuestion<AccountToEnd>({
    tab,
    send: async ({ id, name }) => {
      const answer = await mutateAsync({ account: id, keepThis: false })
      if (answer.ok) saved(t("accounts.endedSessions", { name }))
      else failed(answer.problem, t)
      return answer
    },
  })
  const dialog = asked ? (
    <Ask
      {...question}
      question={t("accounts.endSessionsTitle", { name: asked.name })}
      description={endAllWords(asked.count, t)}
      action={t("accounts.endSessionsAction")}
    />
  ) : null
  return { ask, busy, dialog }
}
