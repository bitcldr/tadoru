"use client"

import { useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { EditAccountDialog } from "@/components/accounts/edit-form"
import { NewAccountDialog } from "@/components/accounts/new-form"
import { PasswordDialog } from "@/components/accounts/password-form"
import { AccountTable, type RowActions } from "@/components/accounts/table"
import { Ask } from "@/components/feedback/ask"
import { Failure, Loading } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { useRead } from "@/hooks/use-read"
import { accountRows } from "@/lib/accounts/view"
import { readAccounts, removeAccount } from "@/lib/api/accounts"
import { problemMessage } from "@/lib/feedback/problem-message"
import { failed, saved } from "@/lib/feedback/toast"

// The Accounts page of an admin: the accounts table, "New account", and
// the menu of each row with "Edit", "Set password" and "Remove". The design
// is a draft in docs/04-server/05-accounts.md. The page does not poll
// (ADR-009). It reads on open, on "Read again", and after each change.
export function Accounts() {
  const { t } = useTranslation()
  const me = useSession()?.identity.id ?? ""
  // A failed read keeps the rows that the page had, with its problem.
  const { panel, reading, readAgain } = useRead(readAccounts)
  const accounts = panel.data
  const rows = useMemo(() => (accounts ? accountRows(accounts, me) : null), [accounts, me])

  // The dialog that is open, by the id of its account.
  const [making, setMaking] = useState(false)
  const [editing, setEditing] = useState<string | null>(null)
  const [settingPassword, setSettingPassword] = useState<string | null>(null)
  const [removing, setRemoving] = useState<string | null>(null)
  const [asking, setAsking] = useState(false)
  const [busy, setBusy] = useState(false)
  const byId = (id: string | null) => (id === null ? null : (accounts?.find((account) => account.id === id) ?? null))
  const toRemove = byId(removing)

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
        {panel.problem ? (
          <p role="alert" className="text-crimson text-sm font-medium">
            {problemMessage(panel.problem, t).title}
          </p>
        ) : null}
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
    </div>
  )
}
