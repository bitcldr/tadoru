import { useMutation } from "@tanstack/react-query"
import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { CodeField, NewPasswordFields } from "@/features/accounts/form"
import { TextField } from "@/components/forms/text-field"
import { Button } from "@/components/ui/button"
import { type OwnPasswordOutcome, type OwnPasswordStep, ownPasswordStep } from "@/features/accounts/password-change"
import { ownPasswordChange } from "@/features/accounts/reads"
import { useCode } from "@/features/accounts/use-code"
import { type PasswordProblem, passwordProblem } from "@/features/accounts/view"
import { usePageHide } from "@/hooks/use-page-hide"
import { problemText } from "@/lib/feedback/problem-message"
import { failed, saved } from "@/lib/feedback/toast"
import { textOf } from "@/lib/phrase"

// The password form of Your account: the current password, the new password
// and the new password again, in one column. An account with a second factor
// also gives its code. The fields fill the tab up to
// the width of a settings field (max-w-3xl). The passwords and the code live in
// the state of this form only, and go when the user leaves the page or the server
// refuses them. After a refusal of the code alone, the passwords stay for the
// next code.
// They go to no address, no log and no storage. The change is the
// mutation ownPasswordChange, which leaves the cache as it settles, and the
// reset drops its variables from the observer.
export function OwnPassword({ id, user }: { id: string; user: string }) {
  const { t } = useTranslation()
  const [current, setCurrent] = useState("")
  const [password, setPasswordText] = useState("")
  const [again, setAgain] = useState("")
  const code = useCode()
  // The check of the console, under "New password" or "New password again".
  const [check, setCheck] = useState<PasswordProblem | null>(null)
  // The words of the server, under "Current password" or "New password".
  const [currentProblem, setCurrentProblem] = useState<string | null>(null)
  const [newProblem, setNewProblem] = useState<string | null>(null)
  const { mutateAsync: send, reset, isPending: busy } = useMutation(ownPasswordChange())

  function clearPasswords() {
    setCurrent("")
    setPasswordText("")
    setAgain("")
  }
  usePageHide(() => {
    clearPasswords()
    code.clear()
  })

  // The step after a submission (ownPasswordStep): which fields clear, and
  // where the words of the server show.
  function apply(step: OwnPasswordStep) {
    if (step.clear) clearPasswords()
    setCurrentProblem(step.current === null ? null : problemText(step.current, t))
    setNewProblem(step.fresh === null ? null : problemText(step.fresh, t))
    // After a change, the session has ended, and the login page opens.
    if (step.toast === null) return
    if ("changed" in step.toast) saved(textOf(step.toast.changed, t))
    else failed(step.toast, t)
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const found = passwordProblem(password, again)
    setCheck(found)
    if (found) {
      apply(ownPasswordStep({ kind: "checked" }))
      return
    }
    code.clearError()
    // The fields clear and the mutation resets whatever the send gives,
    // also where it throws, so no password stays in the form or the observer.
    let outcome: OwnPasswordOutcome | null = null
    try {
      outcome = await send({ id, password: { password, current, ...(code.plain === "" ? {} : { code: code.plain }) } })
    } finally {
      reset()
      if (outcome?.kind === "refused" && code.takes(outcome.problem)) {
        setCurrentProblem(null)
        setNewProblem(null)
      } else {
        code.clear()
        apply(ownPasswordStep(outcome))
      }
    }
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex max-w-3xl flex-col gap-4">
      {/* The name of the account, hidden, so a password manager knows which
          entry the new password belongs to. */}
      <input type="text" name="username" autoComplete="username" value={user} readOnly hidden />
      <fieldset disabled={busy} className="flex flex-col gap-4">
        <TextField
          label="yourAccount.current"
          type="password"
          value={current}
          onChange={setCurrent}
          autoComplete="current-password"
          required
          error={currentProblem}
        />
        <CodeField code={code} />
        <NewPasswordFields
          password={password}
          again={again}
          onPassword={setPasswordText}
          onAgain={setAgain}
          check={check}
          problem={newProblem}
          labels={{ password: "yourAccount.new", again: "yourAccount.again", help: "yourAccount.newHelp" }}
        />
      </fieldset>
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("yourAccount.change")}
        </Button>
        <p className="text-muted-foreground text-sm">{t("yourAccount.endsSessions")}</p>
      </div>
    </form>
  )
}
