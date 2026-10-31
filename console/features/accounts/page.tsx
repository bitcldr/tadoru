"use client"

import { useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { EditAccountDialog } from "@/features/accounts/edit-form"
import { HistoryTable } from "@/features/accounts/history"
import { NewAccountDialog } from "@/features/accounts/new-form"
import { PasswordDialog } from "@/features/accounts/password-form"
import { AccountTable, type RowActions } from "@/features/accounts/table"
import { TokenTable, useRevoke } from "@/features/accounts/tokens"
import { Ask } from "@/components/feedback/ask"
import { type Paging, useOlderPages } from "@/components/feedback/older-pages"
import { Failure, Loading, PanelState, StaleProblem } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { useRead } from "@/hooks/use-read"
import { afterOlderChanges, FIRST_HISTORY_PAGE, loadedChanges, olderChangesPage } from "@/features/accounts/paging"
import { accountRows, historyRows, tokenRows } from "@/features/accounts/view"
import {
  type AccountChangeRow,
  type AccountHistoryPage,
  readAccountHistory,
  readAccounts,
  removeAccount,
} from "@/lib/api/accounts"
import { readTokens } from "@/lib/api/tokens"
import { failed, saved } from "@/lib/feedback/toast"

// The first page of the history, the newest changes. It keeps its identity
// across renders, as useRead needs.
const readFirstChanges = (signal: AbortSignal) => readAccountHistory(FIRST_HISTORY_PAGE, signal)

// The rules of the older pages of the history, from features/accounts/paging.ts.
const HISTORY_PAGING: Paging<AccountChangeRow, AccountHistoryPage> = {
  loaded: loadedChanges,
  next: olderChangesPage,
  read: readAccountHistory,
  after: afterOlderChanges,
}

// The Accounts page of an admin: the accounts table, "New account", and
// the menu of each row with "Edit", "Set password" and "Remove". Under it
// are the tokens of every account, with "Revoke", and the history of the
// accounts. The design is a draft in docs/04-server/05-accounts.md. The page
// does not poll (ADR-009). It reads the three lists on open, on "Read
// again", and after each change. "Load older changes" adds the page below
// the history.
export function Accounts() {
  const { t } = useTranslation()
  const me = useSession()?.identity.id ?? ""
  // A failed read keeps the rows that the page had, with its problem.
  const { panel, reading: readingAccounts, readAgain: readAccountsAgain } = useRead(readAccounts)
  const tokens = useRead(readTokens)
  const history = useRead(readFirstChanges)
  const reading = readingAccounts || tokens.reading || history.reading
  const accounts = panel.data
  const rows = useMemo(() => (accounts ? accountRows(accounts, me) : null), [accounts, me])
  // A token names its account by id. Until the accounts arrive, it shows
  // the id.
  const tokenList = tokens.panel.data
  const tokenViews = useMemo(() => (tokenList ? tokenRows(tokenList, accounts ?? []) : null), [tokenList, accounts])
  // "Read again" and each change read the first page, and the older pages
  // go.
  const { list: historyList, footer: historyFooter } = useOlderPages(history.panel.data, HISTORY_PAGING, {
    more: t("accounts.historyOlder"),
    end: t("accounts.historyOldest"),
  })
  const changes = historyList?.rows ?? null
  const historyViews = useMemo(() => (changes ? historyRows(changes) : null), [changes])

  // A change can touch all three lists: a removed account takes its tokens
  // with it, and each change adds a row to the history.
  const tokensAgain = tokens.readAgain
  const historyAgain = history.readAgain
  const readAgain = () => {
    readAccountsAgain()
    tokensAgain()
    historyAgain()
  }

  // The dialog that is open, by the id of its account.
  const [making, setMaking] = useState(false)
  const [editing, setEditing] = useState<string | null>(null)
  const [settingPassword, setSettingPassword] = useState<string | null>(null)
  const [removing, setRemoving] = useState<string | null>(null)
  const [asking, setAsking] = useState(false)
  const [removeBusy, setRemoveBusy] = useState(false)
  const byId = (id: string | null) => (id === null ? null : (accounts?.find((account) => account.id === id) ?? null))
  const toRemove = byId(removing)
  // An admin revokes the token of any account.
  const revoke = useRevoke(readAgain)
  const busy = removeBusy || revoke.busy

  const actions = useMemo<RowActions>(
    () => ({
      onEdit: setEditing,
      onPassword: setSettingPassword,
      onRemove: (id) => {
        setRemoving(id)
        setAsking(true)
      },
      waiting: reading || busy,
    }),
    [reading, busy],
  )

  // The tokens and the sessions of the account end with it. The server
  // refuses to remove the last administrator who can log in.
  const remove = async (id: string, name: string) => {
    setRemoveBusy(true)
    const answer = await removeAccount(id)
    setRemoveBusy(false)
    if (answer.ok) saved(t("accounts.removed", { name }))
    else failed(answer.problem, t)
    readAgain()
  }

  let body: React.ReactNode
  if (rows === null) {
    body =
      panel.problem && !reading ? (
        <Failure problem={panel.problem} onRetry={readAgain} busy={reading} />
      ) : (
        <Loading rows={4} className="h-10" />
      )
  } else {
    // The list always holds the account of the admin who reads it, so it
    // is never empty.
    body = (
      <>
        <StaleProblem problem={panel.problem} />
        <AccountTable rows={rows} actions={actions} />
      </>
    )
  }

  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold">{t("accounts.title")}</h1>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" disabled={rows === null} onClick={() => setMaking(true)}>
            {t("accounts.new")}
          </Button>
          <Button variant="outline" size="sm" disabled={reading || busy} onClick={readAgain}>
            {t("accounts.readAgain")}
          </Button>
        </div>
      </header>
      {body}
      <section className="flex flex-col gap-3" aria-labelledby="accounts-tokens">
        <h2 id="accounts-tokens" className="font-medium">
          {t("tokens.title")}
        </h2>
        <StaleProblem problem={tokenViews ? tokens.panel.problem : null} />
        <PanelState
          panel={{ ...tokens.panel, data: tokenViews }}
          retry={{ onRetry: tokensAgain, busy: tokens.reading }}
          loadingRows={2}
          loadingClass="h-10"
          empty={{ when: (list) => list.length === 0, text: t("tokens.empty") }}
        >
          {(list) => <TokenTable rows={list} onRevoke={revoke.ask} waiting={reading || busy} />}
        </PanelState>
      </section>
      <section className="flex flex-col gap-3" aria-labelledby="accounts-history">
        <h2 id="accounts-history" className="font-medium">
          {t("accounts.history")}
        </h2>
        <StaleProblem problem={historyViews ? history.panel.problem : null} />
        <PanelState
          panel={{ ...history.panel, data: historyViews }}
          retry={{ onRetry: historyAgain, busy: history.reading }}
          loadingRows={4}
          loadingClass="h-10"
          empty={{ when: (list) => list.length === 0, text: t("accounts.historyEmpty") }}
        >
          {(list) => (
            <>
              <HistoryTable rows={list} />
              {historyFooter}
            </>
          )}
        </PanelState>
      </section>
      <NewAccountDialog open={making} onOpenChange={setMaking} onDone={readAgain} />
      <EditAccountDialog account={byId(editing)} onClose={() => setEditing(null)} onDone={readAgain} />
      <PasswordDialog account={byId(settingPassword)} onClose={() => setSettingPassword(null)} onDone={readAgain} />
      {toRemove ? (
        <Ask
          open={asking}
          onOpenChange={setAsking}
          question={t("accounts.removeTitle", { name: toRemove.name })}
          description={t("accounts.removeDescription")}
          action={t("accounts.removeAction")}
          onConfirm={() => void remove(toRemove.id, toRemove.name)}
        />
      ) : null}
      {revoke.dialog}
    </div>
  )
}
