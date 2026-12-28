import { useMutation } from "@tanstack/react-query"
import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { type Busy, NewPasswordFields, OwnProof, RoleField } from "@/features/accounts/form"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { TextField } from "@/components/forms/text-field"
import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { makeChange } from "@/features/accounts/reads"
import { newAccountBody, type PasswordProblem, passwordProblem, roleChoices, roleHelp } from "@/features/accounts/view"
import { useOwnProof } from "@/features/accounts/use-own-proof"
import { useRefusalFocus } from "@/features/accounts/use-refusal-focus"
import { usePageHide } from "@/hooks/use-page-hide"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Problem } from "@/lib/api/problem"
import { runSecret } from "@/lib/api/secret-change"
import { saved } from "@/lib/feedback/toast"
import { inputsEdited, takesDone } from "@/lib/form-close"

type NewAccountProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
}

// What the form opens with, so a close asks only after a change.
const OPENED = { name: "", display: "", role: "viewer", password: "", again: "", own: "" }

// "New account" in the form drawer: the name, the shown name, the role, the
// password twice, and the password of the user. The console checks the new
// password first. Then one request makes the account with its password.
export function NewAccountDialog({ open, onOpenChange }: NewAccountProps) {
  const { t } = useTranslation()
  // While the request runs, nothing closes the drawer, so its outcome
  // always has a form to show in.
  const [busy, setBusy] = useState(false)
  const close = () => onOpenChange(false)
  return (
    <FormDrawer open={open} title={t("accounts.new")} onClose={close}>
      {/* The form lives inside the drawer, so closing the drawer drops what
          the user typed, the passwords too. */}
      <NewAccountForm open={open} busy={busy} setBusy={setBusy} onClose={close} />
    </FormDrawer>
  )
}

// `open` is false while the drawer slides out: the form then sends nothing.
type NewAccountFormProps = Busy & { open: boolean; onClose: () => void }

function NewAccountForm({ open, busy, setBusy, onClose }: NewAccountFormProps) {
  const { t } = useTranslation()
  const { mutateAsync: send, reset } = useMutation(makeChange())
  // A form that went during the send, such as by the back gesture of a
  // phone, does not close the drawer that opened after it.
  const alive = useUnmountSignal()
  // A refusal moves the focus to its words at the top.
  const { problemId, refused } = useRefusalFocus()
  const [name, setName] = useState(OPENED.name)
  const [display, setDisplay] = useState(OPENED.display)
  const [role, setRole] = useState(OPENED.role)
  const [password, setPasswordText] = useState(OPENED.password)
  const [again, setAgain] = useState(OPENED.again)
  const own = useOwnProof()
  // The proof empties itself.
  usePageHide(() => {
    setPasswordText("")
    setAgain("")
  })
  const [check, setCheck] = useState<PasswordProblem | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open)) return
    const found = passwordProblem(password, again)
    setCheck(found)
    if (found) return
    setBusy(true)
    setProblem(null)
    const answer = await own
      .sendWith((proof) => runSecret(send, reset, newAccountBody({ name, role, display }, password, proof)))
      .finally(() => setBusy(false))
    if (!answer.ok) {
      if (own.takes(answer.problem)) return
      setProblem(answer.problem)
      refused()
      return
    }
    saved(t("accounts.created", { name: answer.data.name }))
    if (!alive().aborted) onClose()
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <ProblemLines problem={problem} id={problemId} />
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
          <RoleField value={role} choices={roleChoices()} onChange={setRole} help={roleHelp(role)} />
          <NewPasswordFields
            password={password}
            again={again}
            onPassword={setPasswordText}
            onAgain={setAgain}
            check={check}
          />
          <OwnProof own={own} help="accounts.ownPasswordNewHelp" />
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter
        edited={inputsEdited(OPENED, { name, display, role, password, again, own: own.typed })}
        sending={busy}
      >
        <FormDrawerCancel />
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("accounts.create")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
