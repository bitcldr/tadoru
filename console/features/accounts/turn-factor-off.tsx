import { useMutation } from "@tanstack/react-query"
import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { type Busy, OwnProof } from "@/features/accounts/form"
import { ownFactorOff } from "@/features/accounts/reads"
import { useOwnProof } from "@/features/accounts/use-own-proof"
import { useRefusalFocus } from "@/features/accounts/use-refusal-focus"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Problem } from "@/lib/api/problem"
import { FACTOR_OFF_PROBLEM_TYPE } from "@/lib/api/second-factor"
import { runSecret } from "@/lib/api/secret-change"
import { failed, info, saved, warned } from "@/lib/feedback/toast"
import { takesDone } from "@/lib/form-close"
import { isOfAnother } from "@/lib/session/store"

// A toast that says what to do next stays longer than the 4 seconds of the others.
const LONG_TOAST_MS = 15_000

type TurnFactorOffProps = {
  account: string
  open: boolean
  onClose: () => void
  finalFocus: () => HTMLElement | null
}

// "Turn off the second factor": the password of the user, and a code of the phone or a recovery code.
export function TurnFactorOffDrawer({ account, open, onClose, finalFocus }: TurnFactorOffProps) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  return (
    <FormDrawer
      open={open}
      title={t("factor.turnOffTitle")}
      description={t("factor.turnOffAbout")}
      onClose={onClose}
      finalFocus={finalFocus}
    >
      <TurnOffForm account={account} open={open} busy={busy} setBusy={setBusy} onClose={onClose} />
    </FormDrawer>
  )
}

function TurnOffForm({ account, open, busy, setBusy, onClose }: Busy & Omit<TurnFactorOffProps, "finalFocus">) {
  const { t } = useTranslation()
  const own = useOwnProof()
  const [problem, setProblem] = useState<Problem | null>(null)
  const { problemId, refused } = useRefusalFocus()
  const { mutateAsync: send, reset } = useMutation(ownFactorOff())
  const alive = useUnmountSignal()

  // The words of the refusal, then the ones of the console for an uncertain end.
  function withUnknown(refusal: Problem): Problem {
    const unknown = `${t("factor.offUnknown")}. ${t("factor.offUnknownHelp")}`
    return { ...refusal, detail: refusal.detail ? `${refusal.detail.replace(/[.\s]*$/, "")}. ${unknown}` : unknown }
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open)) return
    setProblem(null)
    setBusy(true)
    const answer = await own
      .sendWith((proof) => runSecret(send, reset, { account, ...proof }))
      .finally(() => setBusy(false))
    // Another person uses the page now.
    if (isOfAnother(account)) return
    if (answer.ok) {
      const { sessions_ended: ended } = answer.data
      saved(t("factor.turnedOff"), undefined, ended > 0 ? t("factor.ended", { count: ended }) : undefined)
    } else if ("found" in answer && answer.found === "off") saved(t("factor.turnedOff"))
    else if (answer.problem.type === FACTOR_OFF_PROBLEM_TYPE) info(t("factor.alreadyOff"))
    else if ("found" in answer) {
      const ended = answer.found === "ended"
      if (ended || alive().aborted) {
        const help = t(ended ? "factor.offUnknownLogin" : "factor.offUnknownHelp")
        return warned(t("factor.offUnknown"), help, undefined, LONG_TOAST_MS)
      }
      setProblem(withUnknown(answer.problem))
      refused()
      return
    } else {
      if (alive().aborted) return failed(answer.problem, t)
      if (own.takes(answer.problem)) return
      setProblem(answer.problem)
      refused()
      return
    }
    if (!alive().aborted) onClose()
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <ProblemLines problem={problem} id={problemId} />
        <fieldset disabled={busy} className="flex flex-col gap-4">
          <OwnProof own={own} help="factor.ownPasswordHelp" />
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={own.typed !== ""} sending={busy} destructive>
        <FormDrawerCancel />
        <Button type="submit" variant="destructive" disabled={busy} aria-busy={busy}>
          {t("factor.turnOff")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
