"use client"

import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { NewPasswordFields } from "@/features/accounts/form"
import { TextField } from "@/components/forms/text-field"
import { Button } from "@/components/ui/button"
import { changeOwnPassword } from "@/features/accounts/password-change"
import { type PasswordProblem, passwordProblem } from "@/features/accounts/view"
import { setPassword } from "@/lib/api/accounts"
import { readTokens } from "@/lib/api/tokens"
import { problemText } from "@/lib/feedback/problem-message"
import { failed, saved } from "@/lib/feedback/toast"

// The password form of Your account: the current password, the new password
// and the new password again, in one column. The fields fill the tab up to
// the width of a settings field (max-w-3xl). The passwords live in the state
// of this form only, and go when the page closes. They go to no address, no
// log and no storage (ADR-003).
export function OwnPassword({ id, user }: { id: string; user: string }) {
  const { t } = useTranslation()
  const [current, setCurrent] = useState("")
  const [password, setPasswordText] = useState("")
  const [again, setAgain] = useState("")
  // The check of the console, under "New password" or "New password again".
  const [check, setCheck] = useState<PasswordProblem | null>(null)
  // The words of the server, under "Current password" or "New password".
  const [currentProblem, setCurrentProblem] = useState<string | null>(null)
  const [newProblem, setNewProblem] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const found = passwordProblem(password, again)
    setCheck(found)
    setCurrentProblem(null)
    setNewProblem(null)
    if (found) return
    setBusy(true)
    const outcome = await changeOwnPassword(id, { password, current }, setPassword, readTokens)
    setBusy(false)
    // After a change, the session has ended, and the login page opens.
    if (outcome.kind === "changed") {
      saved(t("yourAccount.changed"))
      return
    }
    // A 401 shows under "Current password", and a 422 under "New password".
    const { problem, place } = outcome
    if (place === "current") setCurrentProblem(problemText(problem, t))
    else if (place === "new") setNewProblem(problemText(problem, t))
    else failed(problem, t)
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
