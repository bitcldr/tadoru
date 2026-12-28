import { useMutation } from "@tanstack/react-query"
import { type FormEvent, type RefObject, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { type Busy, OwnProof } from "@/features/accounts/form"
import { factorRemove } from "@/features/accounts/reads"
import { useOwnProof } from "@/features/accounts/use-own-proof"
import { useRefusalFocus } from "@/features/accounts/use-refusal-focus"
import { accountMenuId, factorRemovedPhrase } from "@/features/accounts/view"
import { useKept } from "@/hooks/use-kept"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { AccountRow } from "@/lib/api/accounts"
import { BAD_BODY_PROBLEM_TYPE, NETWORK_PROBLEM_TYPE, type Problem } from "@/lib/api/problem"
import { FACTOR_OFF_PROBLEM_TYPE } from "@/lib/api/second-factor"
import { runSecret } from "@/lib/api/secret-change"
import { failed, info, saved, warned } from "@/lib/feedback/toast"
import { inputsEdited, takesDone } from "@/lib/form-close"
import { textOf } from "@/lib/phrase"
import * as session from "@/lib/session/store"

// The toast of an uncertain end says what to do next, so it stays longer than the others.
const UNKNOWN_TOAST_MS = 15_000

// No answer came, or one that the console cannot read.
const isLost = (problem: Problem) => problem.type === NETWORK_PROBLEM_TYPE || problem.type === BAD_BODY_PROBLEM_TYPE

// The factor can be off now, or go off later: the server did not wait for its own write, or a proxy answered in
// place of the server. Each other problem of the server says that nothing was removed.
const isOpenEnd = (problem: Problem) =>
  isLost(problem) || problem.type === STILL_WRITING || (problem.status >= 500 && problem.type === "about:blank")
const STILL_WRITING = "/problems/still-writing"

type RemoveFactorProps = {
  // The account that loses its second factor, or null while the drawer is closed. The row of the user has no
  // menu, so it is never the account of the user.
  account: AccountRow | null
  // The tab of the accounts, which takes the focus after a removal.
  tab: RefObject<HTMLElement | null>
  onClose: () => void
}

// "Remove the second factor of bob" in the form drawer. The line under the title says what the removal does
// to the account, and the form asks for the password of the user, and for the code where the user has a second factor.
export function RemoveFactorDialog({ account, tab, onClose }: RemoveFactorProps) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  // The last account stays while the drawer slides out.
  const last = useKept(account)
  const name = last?.name ?? ""
  // A removal reads the lists again, so the menu button of the row is off then, and the tab takes the focus.
  const toTab = useRef(false)
  const close = (removed: boolean) => {
    toTab.current = removed
    onClose()
  }
  return (
    <FormDrawer
      open={account !== null}
      title={t("accounts.removeFactorOf", { name })}
      description={[
        t("accounts.removeFactorDescription", { name }),
        ...(last?.disabled_at === undefined ? [] : [t("accounts.removeFactorStaysOff")]),
      ].join(" ")}
      onClose={() => close(false)}
      finalFocus={() => {
        const menu = toTab.current || last === null ? null : document.getElementById(accountMenuId(last.id))
        return menu ?? tab.current
      }}
    >
      {/* Closing the drawer drops the form, and the password and the code with it. */}
      {last ? (
        <RemoveFactorForm
          account={last}
          open={account !== null}
          busy={busy}
          setBusy={setBusy}
          onDone={() => close(true)}
        />
      ) : null}
    </FormDrawer>
  )
}

// `open` is false while the drawer slides out: the form then sends nothing.
type RemoveFactorFormProps = Busy & { account: AccountRow; open: boolean; onDone: () => void }

function RemoveFactorForm({ account, open, busy, setBusy, onDone }: RemoveFactorFormProps) {
  const { t } = useTranslation()
  const { mutateAsync: send, reset } = useMutation(factorRemove())
  // A form that went during the send does not close the drawer that opened after it.
  const alive = useUnmountSignal()
  const { problemId, refused } = useRefusalFocus()
  const [problem, setProblem] = useState<Problem | null>(null)
  const own = useOwnProof()

  // The words of the server, then the ones of the console for an uncertain end.
  function withUnknown(refusal: Problem): Problem {
    const unknown = `${t("accounts.factorUnknown", { name: account.name })}. ${t("accounts.factorUnknownHelp")}`
    return { ...refusal, detail: refusal.detail ? `${refusal.detail.replace(/[.\s]*$/, "")}. ${unknown}` : unknown }
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open)) return
    const user = session.get()?.identity.id
    setBusy(true)
    setProblem(null)
    const answer = await own
      .sendWith((proof) => runSecret(send, reset, { id: account.id, ...proof }))
      .finally(() => setBusy(false))
    // The session ended meanwhile. The login page then says nothing of an account.
    if (session.get()?.identity.id !== user) return
    if (answer.ok) saved(textOf(factorRemovedPhrase(account.name, answer.data.sessions_ended), t))
    else if (answer.problem.status === 404) info(t("accounts.gone"))
    // Somebody took it away meanwhile, or an earlier try did so and its answer got lost.
    else if (answer.problem.type === FACTOR_OFF_PROBLEM_TYPE) info(t("accounts.factorGone", { name: account.name }))
    // The lists read again after an uncertain end. They can still say "On", because the server can write later.
    else if (isLost(answer.problem) || (alive().aborted && isOpenEnd(answer.problem))) {
      const unknown = t("accounts.factorUnknown", { name: account.name })
      warned(unknown, t("accounts.factorUnknownHelp"), undefined, UNKNOWN_TOAST_MS)
    } else if (alive().aborted) failed(answer.problem, t)
    else {
      if (own.takes(answer.problem)) return
      setProblem(isOpenEnd(answer.problem) ? withUnknown(answer.problem) : answer.problem)
      refused()
      return
    }
    if (!alive().aborted) onDone()
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <ProblemLines problem={problem} id={problemId} />
        <fieldset disabled={busy} className="flex flex-col gap-4">
          <OwnProof own={own} help="accounts.ownPasswordHelp" />
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={inputsEdited({ own: "" }, { own: own.typed })} sending={busy} destructive>
        <FormDrawerCancel />
        <Button type="submit" variant="destructive" disabled={busy} aria-busy={busy}>
          {t("accounts.removeFactor")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
