"use client"

import { useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { EditAccountDialog } from "@/components/accounts/edit-form"
import { HistoryTable } from "@/components/accounts/history"
import { NewAccountDialog } from "@/components/accounts/new-form"
import { PasswordDialog } from "@/components/accounts/password-form"
import { AccountTable, type RowActions } from "@/components/accounts/table"
import { TokenTable } from "@/components/accounts/tokens"
import { Ask } from "@/components/feedback/ask"
import { Failure, Loading, PanelState } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { useRead } from "@/hooks/use-read"
import { accountRows, historyRows, tokenRows, type TokenViewRow } from "@/lib/accounts/view"
import { readAccountHistory, readAccounts, removeAccount } from "@/lib/api/accounts"
import type { Problem } from "@/lib/api/problem"
import { readTokens, revokeToken } from "@/lib/api/tokens"
import { problemMessage } from "@/lib/feedback/problem-message"
import { failed, saved } from "@/lib/feedback/toast"

// The Accounts page of an admin: the accounts table, "New account", and
// the menu of each row with "Edit", "Set password" and "Remove". Under it
// are the tokens of every account, with "Revoke", and the history of the
// accounts. The design is a draft in docs/04-server/05-accounts.md. The page
// does not poll (ADR-009). It reads the three lists on open, on "Read
// again", and after each change.
export function Accounts() {
  const { t } = useTranslation()
  const me = useSession()?.identity.id ?? ""
  // A failed read keeps the rows that the page had, with its problem.
  const { panel, reading: readingAccounts, readAgain: readAccountsAgain } = useRead(readAccounts)
  const tokens = useRead(readTokens)
  const history = useRead(readAccountHistory)
  const reading = readingAccounts || tokens.reading || history.reading
  const accounts = panel.data
  const rows = useMemo(() => (accounts ? accountRows(accounts, me) : null), [accounts, me])
  // A token names its account by id. Until the accounts arrive, it shows
  // the id.
  const tokenList = tokens.panel.data
  const tokenViews = useMemo(() => (tokenList ? tokenRows(tokenList, accounts ?? []) : null), [tokenList, accounts])
  const historyList = history.panel.data
  const historyViews = useMemo(() => (historyList ? historyRows(historyList) : null), [historyList])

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
  const [busy, setBusy] = useState(false)
  const byId = (id: string | null) => (id === null ? null : (accounts?.find((account) => account.id === id) ?? null))
  const toRemove = byId(removing)
  const [revoking, setRevoking] = useState<TokenViewRow | null>(null)
  const [askingRevoke, setAskingRevoke] = useState(false)
  const askRevoke = (row: TokenViewRow) => {
    setRevoking(row)
    setAskingRevoke(true)
  }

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
    setBusy(true)
    const answer = await removeAccount(id)
    setBusy(false)
    if (answer.ok) saved(t("accounts.removed", { name }))
    else failed(answer.problem, t)
    readAgain()
  }

  // An admin revokes the token of any account. The server answers 204.
  const revoke = async (id: string) => {
    setBusy(true)
    const answer = await revokeToken(id)
    setBusy(false)
    if (answer.ok) saved(t("tokens.revoked", { id }))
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
          {(list) => <TokenTable rows={list} onRevoke={askRevoke} waiting={reading || busy} />}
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
          {(list) => <HistoryTable rows={list} />}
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
      {revoking ? (
        <Ask
          open={askingRevoke}
          onOpenChange={setAskingRevoke}
          question={t("tokens.revokeTitle", { id: revoking.id })}
          action={t("tokens.revokeAction")}
          onConfirm={() => void revoke(revoking.id)}
        />
      ) : null}
    </div>
  )
}

// A read that failed after an earlier one worked: the list stays, and this
// line names the problem above it.
function StaleProblem({ problem }: { problem: Problem | null }) {
  const { t } = useTranslation()
  if (!problem) return null
  return (
    <p role="alert" className="text-crimson text-sm font-medium">
      {problemMessage(problem, t).title}
    </p>
  )
}
