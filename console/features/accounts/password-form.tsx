import { useMutation } from "@tanstack/react-query"
import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { type Busy, NewPasswordFields, OwnProof } from "@/features/accounts/form"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { type PasswordProblem, passwordProblem, passwordSetPhrase } from "@/features/accounts/view"
import { passwordChange } from "@/features/accounts/reads"
import { useOwnProof } from "@/features/accounts/use-own-proof"
import { useRefusalFocus } from "@/features/accounts/use-refusal-focus"
import { useKept } from "@/hooks/use-kept"
import { usePageHide } from "@/hooks/use-page-hide"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { AccountRow } from "@/lib/api/accounts"
import type { Problem } from "@/lib/api/problem"
import { runSecret } from "@/lib/api/secret-change"
import { saved } from "@/lib/feedback/toast"
import { inputsEdited, takesDone } from "@/lib/form-close"
import { textOf } from "@/lib/phrase"

type PasswordProps = {
  // The account whose password the admin sets, or null while the drawer is
  // closed. The row of the user has no menu, so it is never the account of
  // the user.
  account: AccountRow | null
  onClose: () => void
}

// What the form opens with, so a close asks only after a change.
const OPENED = { password: "", again: "", own: "" }

// "Set the password of bob" in the form drawer: the password twice, and
// the password of the admin. The title names the account, so the admin sees
// whose password changes. The current password of the account is not
// needed. Every session of the account ends.
export function PasswordDialog({ account, onClose }: PasswordProps) {
  const { t } = useTranslation()
  // While the request runs, nothing closes the drawer.
  const [busy, setBusy] = useState(false)
  // The last account stays while the drawer slides out. Each open starts a
  // new form, because the drawer keys its form by the count of the opens.
  const last = useKept(account)
  const open = account !== null
  // The title keeps the name of the last account while the drawer slides out.
  const title = t("accounts.setPasswordOf", { name: last?.name ?? "" })
  return (
    <FormDrawer open={open} title={title} description={t("accounts.sessionsEnd")} onClose={onClose}>
      {/* Closing the drawer drops the form, and the passwords with it. */}
      {last ? <PasswordForm account={last} open={open} busy={busy} setBusy={setBusy} onClose={onClose} /> : null}
    </FormDrawer>
  )
}

// `open` is false while the drawer slides out: the form then sends nothing.
type PasswordFormProps = Busy & { account: AccountRow; open: boolean; onClose: () => void }

function PasswordForm({ account, open, busy, setBusy, onClose }: PasswordFormProps) {
  const { t } = useTranslation()
  const { mutateAsync: send, reset } = useMutation(passwordChange())
  // A form that went during the send, such as by the back gesture of a
  // phone, does not close the drawer that opened after it.
  const alive = useUnmountSignal()
  // A refusal moves the focus to its words at the top.
  const { problemId, refused } = useRefusalFocus()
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
      .sendWith((proof) => runSecret(send, reset, { id: account.id, password: { password, ...proof } }))
      .finally(() => setBusy(false))
    if (!answer.ok) {
      if (own.takes(answer.problem)) return
      setProblem(answer.problem)
      refused()
      return
    }
    saved(textOf(passwordSetPhrase(account.name, answer.data.tokens_ended), t))
    if (!alive().aborted) onClose()
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <ProblemLines problem={problem} id={problemId} />
        <fieldset disabled={busy} className="flex flex-col gap-4">
          <NewPasswordFields
            password={password}
            again={again}
            onPassword={setPasswordText}
            onAgain={setAgain}
            check={check}
          />
          <OwnProof own={own} help="accounts.ownPasswordHelp" />
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={inputsEdited(OPENED, { password, again, own: own.typed })} sending={busy}>
        <FormDrawerCancel />
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("accounts.setPassword")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
