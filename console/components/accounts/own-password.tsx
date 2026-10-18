"use client"

import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { TextField } from "@/components/accounts/fields"
import { Button } from "@/components/ui/button"
import { ownPasswordPlace, passwordProblem } from "@/lib/accounts/view"
import { setPassword } from "@/lib/api/accounts"
import { readTokens } from "@/lib/api/tokens"
import { problemMessage } from "@/lib/feedback/problem-message"
import { failed, saved } from "@/lib/feedback/toast"
import type { Phrase } from "@/lib/phrase"
import * as store from "@/lib/session/store"

// The password form of Your account: the current password, the new password
// and the new password again. The passwords live in the state of this form
// only, and go when the page closes. They go to no address, no log and no
// storage (ADR-003).
export function OwnPassword({ id, user }: { id: string; user: string }) {
  const { t } = useTranslation()
  const [current, setCurrent] = useState("")
  const [password, setPasswordText] = useState("")
  const [again, setAgain] = useState("")
  // The check of the console, under "New password" or "New password again".
  const [check, setCheck] = useState<Phrase | null>(null)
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
    // The session that sent the change. A newer session must not end.
    const sentUnder = store.generation()
    const answer = await setPassword(id, { password, current })
    setBusy(false)
    if (answer.ok) {
      // The server ended every session of this account, this one too. The
      // reason "logout" opens the login page with no next.
      saved(t("yourAccount.changed"))
      store.clear(sentUnder, "logout")
      return
    }
    const { title, detail } = problemMessage(answer.problem, t)
    const words = detail ?? title
    // A 401 can also be a session that ended. Its words show under "Current
    // password". This page reads nothing on a timer, so one read of the
    // tokens follows: if the session ended, its 401 ends the session of the
    // console, and with a live session it changes nothing.
    const place = ownPasswordPlace(answer.problem)
    if (place === "current") {
      setCurrentProblem(words)
      void readTokens()
    } else if (place === "new") setNewProblem(words)
    else failed(answer.problem, t)
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex max-w-md flex-col gap-4">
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
        <TextField
          label="yourAccount.new"
          help="yourAccount.newHelp"
          type="password"
          value={password}
          onChange={setPasswordText}
          autoComplete="new-password"
          required
          error={check?.key === "accounts.tooShort" ? check : newProblem}
        />
        <TextField
          label="yourAccount.again"
          type="password"
          value={again}
          onChange={setAgain}
          autoComplete="new-password"
          required
          error={check?.key === "accounts.noMatch" ? check : null}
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
