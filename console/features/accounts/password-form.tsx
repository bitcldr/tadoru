import { useMutation } from "@tanstack/react-query"
import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { type Busy, NewPasswordFields } from "@/features/accounts/form"
import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { type PasswordProblem, passwordProblem } from "@/features/accounts/view"
import { passwordChange } from "@/features/accounts/reads"
import type { AccountRow } from "@/lib/api/accounts"
import type { Problem } from "@/lib/api/problem"
import { saved } from "@/lib/feedback/toast"

type PasswordProps = {
  // The account whose password the admin sets, or null while the dialog is
  // closed. The row of the user has no menu, so it is never the account of
  // the user.
  account: AccountRow | null
  onClose: () => void
}

// "Set password": the password twice. The admin sends no current password.
// Every session of the account ends.
export function PasswordDialog({ account, onClose }: PasswordProps) {
  const { t } = useTranslation()
  // While the request runs, the dialog does not close.
  const [busy, setBusy] = useState(false)
  return (
    <Dialog open={account !== null} onOpenChange={(open) => (open || busy ? undefined : onClose())}>
      <DialogContent showCloseButton={false} className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("accounts.setPassword")}</DialogTitle>
          <DialogDescription>{t("accounts.sessionsEnd")}</DialogDescription>
        </DialogHeader>
        {/* Closing the dialog drops the form, and the passwords with it. */}
        {account ? (
          <PasswordForm key={account.id} account={account} busy={busy} setBusy={setBusy} onClose={onClose} />
        ) : null}
      </DialogContent>
    </Dialog>
  )
}

type PasswordFormProps = Busy & { account: AccountRow; onClose: () => void }

function PasswordForm({ account, busy, setBusy, onClose }: PasswordFormProps) {
  const { t } = useTranslation()
  const { mutateAsync: send } = useMutation(passwordChange())
  const [password, setPasswordText] = useState("")
  const [again, setAgain] = useState("")
  const [check, setCheck] = useState<PasswordProblem | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const found = passwordProblem(password, again)
    setCheck(found)
    if (found) return
    setBusy(true)
    setProblem(null)
    const answer = await send({ id: account.id, password })
    setBusy(false)
    if (!answer.ok) {
      setProblem(answer.problem)
      return
    }
    saved(t("accounts.passwordDone", { name: account.name }))
    onClose()
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex flex-col gap-4">
      <ProblemLines problem={problem} />
      <fieldset disabled={busy} className="flex flex-col gap-4">
        <NewPasswordFields
          password={password}
          again={again}
          onPassword={setPasswordText}
          onAgain={setAgain}
          check={check}
        />
      </fieldset>
      <DialogFooter>
        <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
          {t("feedback.cancel")}
        </Button>
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("accounts.setPassword")}
        </Button>
      </DialogFooter>
    </form>
  )
}
