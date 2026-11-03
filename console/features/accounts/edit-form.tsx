import { useMutation } from "@tanstack/react-query"
import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { type Busy, RoleField } from "@/features/accounts/form"
import { TextField } from "@/components/forms/text-field"
import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { accountChange, roleChoices } from "@/features/accounts/view"
import { editChange } from "@/features/accounts/reads"
import type { AccountRow } from "@/lib/api/accounts"
import type { Problem } from "@/lib/api/problem"
import { saved } from "@/lib/feedback/toast"

type EditProps = {
  // The account to change, or null while the dialog is closed.
  account: AccountRow | null
  onClose: () => void
}

// "Edit": the name, the shown name and the role of an account. The dialog
// sends only the fields that changed. With no change, it sends nothing.
export function EditAccountDialog({ account, onClose }: EditProps) {
  const { t } = useTranslation()
  // While the request runs, the dialog does not close.
  const [busy, setBusy] = useState(false)
  return (
    <Dialog open={account !== null} onOpenChange={(open) => (open || busy ? undefined : onClose())}>
      <DialogContent showCloseButton={false} className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("accounts.edit")}</DialogTitle>
        </DialogHeader>
        {account ? (
          <EditForm key={account.id} account={account} busy={busy} setBusy={setBusy} onClose={onClose} />
        ) : null}
      </DialogContent>
    </Dialog>
  )
}

type EditFormProps = Busy & { account: AccountRow; onClose: () => void }

function EditForm({ account, busy, setBusy, onClose }: EditFormProps) {
  const { t } = useTranslation()
  // The change marks the accounts, the tokens and the history stale.
  const { mutateAsync: send } = useMutation(editChange())
  const [name, setName] = useState(account.name)
  const [display, setDisplay] = useState(account.display ?? "")
  // The role is text, because the list keeps a role of a later server.
  const [role, setRole] = useState<string>(account.role)
  const [problem, setProblem] = useState<Problem | null>(null)

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const change = accountChange(account, { name, role, display })
    if (change === null) {
      onClose()
      return
    }
    setBusy(true)
    setProblem(null)
    const answer = await send({ id: account.id, change })
    setBusy(false)
    if (!answer.ok) {
      setProblem(answer.problem)
      return
    }
    saved(t("accounts.edited", { name: answer.data.name }))
    onClose()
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
        <RoleField value={role} choices={roleChoices(account.role)} onChange={setRole} />
      </fieldset>
      <DialogFooter>
        <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
          {t("feedback.cancel")}
        </Button>
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("accounts.saveEdit")}
        </Button>
      </DialogFooter>
    </form>
  )
}
