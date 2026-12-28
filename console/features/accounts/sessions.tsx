import { RiMoreLine } from "@remixicon/react"
import { useMutation } from "@tanstack/react-query"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, type ReactNode, useContext, useMemo, useState } from "react"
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
import { useKept } from "@/hooks/use-kept"
import type { Translate } from "@/lib/feedback/problem-message"
import { failed, info, saved } from "@/lib/feedback/toast"
import { textOf } from "@/lib/phrase"

type ColumnId = "address" | "account" | "browser" | "loggedIn" | "lastUsed" | "ends" | "actions"

// The class of the cells of each column. On a phone, the header goes, and each row holds two cells:
// the address, with the other parts on more lines under it, and the menu at the end of the first line.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  address: { cell: "min-w-0 max-md:flex-1 md:whitespace-nowrap" },
  account: { cell: "whitespace-nowrap max-md:hidden" },
  // A script can name itself in 200 characters. The row stays one line, and the panel has the rest.
  browser: { cell: "w-full max-w-0 min-w-32 truncate max-md:hidden" },
  loggedIn: { cell: "whitespace-nowrap tabular-nums max-md:hidden" },
  lastUsed: { cell: "whitespace-nowrap tabular-nums max-md:hidden" },
  ends: { cell: "whitespace-nowrap tabular-nums max-md:hidden" },
  actions: { cell: "text-right whitespace-nowrap" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, SessionViewRow>()

// The words that tell one session from the others: its address, its browser and its login, after its
// account in the list of every account.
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
        columns={COLUMN_CLASS}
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
      <span className="flex items-center gap-x-2 max-md:flex-wrap">
        <OpenRow
          label={t("sessions.open", { what: whatOf(session, withAccount, t) })}
          onClick={() => onOpen(session)}
          className={typeof session.address === "string" ? "font-mono max-md:break-all" : undefined}
        >
          {textOf(session.address, t)}
        </OpenRow>
        {session.current ? <Badge variant="secondary">{t("sessions.current")}</Badge> : null}
      </span>
      {/* On a phone, the other columns follow under the address. */}
      <span className="text-muted-foreground flex min-w-0 flex-wrap gap-x-3 text-sm md:hidden">
        {withAccount ? (
          <span className="font-mono">
            <PhoneLabel text={t("sessions.account")} />
            {session.account}
          </span>
        ) : null}
        <span className="line-clamp-1 break-all">{textOf(session.browser, t)}</span>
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

function RowMenu({ session }: { session: SessionViewRow }) {
  const { t } = useTranslation()
  const { onEnd, waiting, withAccount } = useRowParts()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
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
// ended already (404) or no answer came. Its words stay after the question closes, so they do not
// go blank during the close animation.
export function useEndSession(withAccount = false): EndSession {
  const { t } = useTranslation()
  const [ending, setEnding] = useState<{ id: string; what: string } | null>(null)
  const [asking, setAsking] = useState(false)
  const { mutateAsync: send, isPending: busy } = useMutation(sessionEnd())

  const end = async (id: string) => {
    const answer = await send(id)
    if (answer.ok) saved(t("sessions.ended"))
    else if (answer.problem.status === 404) info(t("sessions.already"))
    else failed(answer.problem, t)
  }

  const ask = (row: SessionViewRow) => {
    setEnding({ id: row.id, what: whatOf(row, withAccount, t) })
    setAsking(true)
  }

  const dialog = ending ? (
    <Ask
      open={asking}
      onOpenChange={setAsking}
      question={t("sessions.endTitle")}
      description={t("sessions.endDescription", { what: ending.what })}
      action={t("sessions.end")}
      onConfirm={() => void end(ending.id)}
    />
  ) : null

  return { ask, busy, dialog }
}

export type EndAccountSessions = {
  // Opens the question for the account. `count` is how many sessions the page knows, or 0.
  ask: (id: string, name: string, count: number) => void
  busy: boolean
  dialog: ReactNode
}

// "End all sessions" of one account on the Accounts page: the question first, then
// DELETE /api/accounts/{account}/sessions and a toast.
export function useEndAccountSessions(): EndAccountSessions {
  const { t } = useTranslation()
  const [ending, setEnding] = useState<{ id: string; name: string; count: number } | null>(null)
  const [asking, setAsking] = useState(false)
  const { mutateAsync: send, isPending: busy } = useMutation(sessionsEnd())

  const end = async (id: string, name: string) => {
    const answer = await send({ account: id, keepThis: false })
    if (answer.ok) saved(t("accounts.endedSessions", { name }))
    else failed(answer.problem, t)
  }

  const ask = (id: string, name: string, count: number) => {
    setEnding({ id, name, count })
    setAsking(true)
  }

  const dialog = ending ? (
    <Ask
      open={asking}
      onOpenChange={setAsking}
      question={t("accounts.endSessionsTitle", { name: ending.name })}
      description={
        ending.count === 0
          ? t("accounts.endSessionsNoCount")
          : t("accounts.endSessionsDescription", { count: ending.count })
      }
      action={t("accounts.endSessionsAction")}
      onConfirm={() => void end(ending.id, ending.name)}
    />
  ) : null

  return { ask, busy, dialog }
}
