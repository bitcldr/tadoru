"use client"

import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { DialogProblem, RoleField, TextField } from "@/components/accounts/fields"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { accountChange, roleChoices } from "@/lib/accounts/view"
import { type AccountRow, changeAccount } from "@/lib/api/accounts"
import type { Problem } from "@/lib/api/problem"
import { saved } from "@/lib/feedback/toast"

type EditProps = {
  // The account to change, or null while the dialog is closed.
  account: AccountRow | null
  onClose: () => void
  // Reads the accounts again after the server changed the account.
  onDone: () => void
}

// "Edit": the name, the shown name and the role of an account. The dialog
// sends only the fields that changed. With no change, it sends nothing.
export function EditAccountDialog({ account, onClose, onDone }: EditProps) {
  const { t } = useTranslation()
  return (
    <Dialog open={account !== null} onOpenChange={(open) => (open ? undefined : onClose())}>
      <DialogContent showCloseButton={false} className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("accounts.edit")}</DialogTitle>
        </DialogHeader>
        {account ? <EditForm key={account.id} account={account} onClose={onClose} onDone={onDone} /> : null}
      </DialogContent>
    </Dialog>
  )
}

function EditForm({ account, onClose, onDone }: { account: AccountRow; onClose: () => void; onDone: () => void }) {
  const { t } = useTranslation()
  const [name, setName] = useState(account.name)
  const [display, setDisplay] = useState(account.display ?? "")
  const [role, setRole] = useState(account.role)
  const [problem, setProblem] = useState<Problem | null>(null)
  const [busy, setBusy] = useState(false)

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const change = accountChange(account, { name, role, display })
    if (change === null) {
      onClose()
      return
    }
    setBusy(true)
    setProblem(null)
    const answer = await changeAccount(account.id, change)
    setBusy(false)
    if (!answer.ok) {
      setProblem(answer.problem)
      return
    }
    saved(t("accounts.edited", { name: answer.data.name }))
    onClose()
    onDone()
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex flex-col gap-4">
      <DialogProblem problem={problem} />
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
        <RoleField value={role} choices={roleChoices(account.role)} onChange={setRole} />
      </fieldset>
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose}>
          {t("feedback.cancel")}
        </Button>
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("accounts.saveEdit")}
        </Button>
      </DialogFooter>
    </form>
  )
}
