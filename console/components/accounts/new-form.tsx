"use client"

import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { type Busy, RoleField, TextField } from "@/components/accounts/fields"
import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { makeAccount } from "@/lib/accounts/make"
import { newAccountBody, passwordProblem, roleChoices } from "@/lib/accounts/view"
import { createAccount, setPassword } from "@/lib/api/accounts"
import type { Problem } from "@/lib/api/problem"
import { saved, stopped } from "@/lib/feedback/toast"
import type { Phrase } from "@/lib/phrase"

type NewAccountProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  // Reads the accounts again after the server made the account.
  onDone: () => void
}

// "New account": the name, the shown name, the role and the password twice.
// The console checks the password first. Then it makes the account, and
// sets its password with a second request.
export function NewAccountDialog({ open, onOpenChange, onDone }: NewAccountProps) {
  const { t } = useTranslation()
  // While the requests run, the dialog does not close, so their outcome
  // always has a form to show in.
  const [busy, setBusy] = useState(false)
  return (
    <Dialog open={open} onOpenChange={(next) => (busy ? undefined : onOpenChange(next))}>
      <DialogContent showCloseButton={false} className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("accounts.new")}</DialogTitle>
        </DialogHeader>
        {/* The form lives inside the dialog, so closing the dialog drops
            what the user typed, the passwords too. */}
        <NewAccountForm busy={busy} setBusy={setBusy} onClose={() => onOpenChange(false)} onDone={onDone} />
      </DialogContent>
    </Dialog>
  )
}

type NewAccountFormProps = Busy & { onClose: () => void; onDone: () => void }

function NewAccountForm({ busy, setBusy, onClose, onDone }: NewAccountFormProps) {
  const { t } = useTranslation()
  const [name, setName] = useState("")
  const [display, setDisplay] = useState("")
  const [role, setRole] = useState("viewer")
  const [password, setPasswordText] = useState("")
  const [again, setAgain] = useState("")
  const [check, setCheck] = useState<Phrase | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const found = passwordProblem(password, again)
    setCheck(found)
    if (found) return
    setBusy(true)
    setProblem(null)
    const outcome = await makeAccount(
      newAccountBody({ name, role, display }),
      password,
      (account) => createAccount(account),
      (id, body) => setPassword(id, body),
    )
    setBusy(false)
    switch (outcome.kind) {
      case "refused":
        setProblem(outcome.problem)
        return
      case "noPassword":
        stopped(t("accounts.noPassword", { name: outcome.account.name }), outcome.problem, t)
        break
      case "made":
        saved(t("accounts.created", { name: outcome.account.name }))
        break
    }
    onClose()
    onDone()
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex flex-col gap-4">
      <ProblemLines problem={problem} />
      <fieldset disabled={busy} className="flex flex-col gap-4">
        <TextField
          label="accounts.name"
          help="accounts.nameHelp"
          value={name}
          onChange={setName}
          autoComplete="off"
          required
        />
        <TextField
          label="accounts.display"
          help="accounts.displayHelp"
          value={display}
          onChange={setDisplay}
          autoComplete="off"
        />
        <RoleField value={role} choices={roleChoices()} onChange={setRole} />
        <TextField
          label="accounts.newPassword"
          type="password"
          value={password}
          onChange={setPasswordText}
          autoComplete="new-password"
          required
          error={check?.key === "accounts.tooShort" ? check : null}
        />
        <TextField
          label="accounts.passwordAgain"
          type="password"
          value={again}
          onChange={setAgain}
          autoComplete="new-password"
          required
          error={check?.key === "accounts.noMatch" ? check : null}
        />
      </fieldset>
      <DialogFooter>
        <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
          {t("feedback.cancel")}
        </Button>
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("accounts.create")}
        </Button>
      </DialogFooter>
    </form>
  )
}
