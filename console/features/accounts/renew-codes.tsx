import { useMutation } from "@tanstack/react-query"
import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { CodesStep, PlainStep, StepTitle } from "@/features/accounts/factor-steps"
import { type Busy, OwnProof } from "@/features/accounts/form"
import { codesRenew, takeSecret } from "@/features/accounts/reads"
import { useOwnProof } from "@/features/accounts/use-own-proof"
import { useRefusalFocus } from "@/features/accounts/use-refusal-focus"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Problem } from "@/lib/api/problem"
import { FACTOR_OFF_PROBLEM_TYPE, isOpenEnd } from "@/lib/api/second-factor"
import { runSecret } from "@/lib/api/secret-change"
import { failed, info, warned } from "@/lib/feedback/toast"
import { takesDone } from "@/lib/form-close"
import { isOfAnother } from "@/lib/session/store"

// A toast that says what to do next stays longer than the 4 seconds of the others.
const LONG_TOAST_MS = 15_000

// - ask: the password and a code of the phone. `again` is true after "Try again".
// - codes: the new codes.
// - lost: the server can have made the codes, and they did not arrive.
type Step = { kind: "ask"; again: boolean } | { kind: "codes"; codes: readonly string[] } | { kind: "lost" }

type RenewCodesProps = {
  account: string
  user: string
  open: boolean
  onClose: () => void
  finalFocus: () => HTMLElement | null
}

// "New recovery codes" in two steps: the proof of the user, and the ten codes. The codes live in the state of
// this drawer alone, as those of a new second factor do, and stay until it closes.
export function RenewCodesDrawer({ account, user, open, onClose, finalFocus }: RenewCodesProps) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  return (
    <FormDrawer open={open} title={t("factor.renew")} onClose={onClose} finalFocus={finalFocus}>
      <RenewSteps account={account} user={user} open={open} busy={busy} setBusy={setBusy} onClose={onClose} />
    </FormDrawer>
  )
}

function RenewSteps({ account, user, open, busy, setBusy, onClose }: Busy & Omit<RenewCodesProps, "finalFocus">) {
  const { t } = useTranslation()
  const [step, setStep] = useState<Step>({ kind: "ask", again: false })
  // Each step has its own key, so a change of step mounts a new Cancel, and its armed state ends.
  switch (step.kind) {
    case "ask":
      return (
        <ProofStep
          key="ask"
          account={account}
          again={step.again}
          open={open}
          busy={busy}
          setBusy={setBusy}
          onCodes={(codes) => setStep({ kind: "codes", codes })}
          onLost={() => setStep({ kind: "lost" })}
          onClose={onClose}
        />
      )
    case "codes":
      return (
        <CodesStep
          key="codes"
          title={t("factor.renewedStep")}
          about={t("factor.renewedOnce")}
          codes={step.codes}
          ended={0}
          user={user}
          onKept={onClose}
        />
      )
    case "lost":
      return (
        <PlainStep
          key="lost"
          title={t("factor.renewLostTitle")}
          action={<Button onClick={() => setStep({ kind: "ask", again: true })}>{t("factor.renewAgain")}</Button>}
        >
          <p className="text-sm">{t("factor.renewLost")}</p>
        </PlainStep>
      )
  }
}

type ProofStepProps = Busy & {
  account: string
  again: boolean
  open: boolean
  onCodes: (codes: readonly string[]) => void
  onLost: () => void
  onClose: () => void
}

function ProofStep({ account, again, open, busy, setBusy, onCodes, onLost, onClose }: ProofStepProps) {
  const { t } = useTranslation()
  // The server takes no recovery code here.
  const own = useOwnProof(null, true)
  const [problem, setProblem] = useState<Problem | null>(null)
  const { problemId, refused } = useRefusalFocus()
  const { mutateAsync: send, reset } = useMutation(codesRenew())
  const alive = useUnmountSignal()

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open)) return
    setProblem(null)
    setBusy(true)
    const answer = await own
      .sendWith((proof) => runSecret(send, reset, { account, ...proof }))
      .finally(() => setBusy(false))
    // Another person uses the page now.
    if (isOfAnother(account)) return reset()
    const warnUnseen = () => warned(t("factor.renewUnseen"), undefined, undefined, LONG_TOAST_MS)
    if (answer.ok) {
      const { recovery_codes: codes } = takeSecret(answer, reset)
      // A drawer that went, such as by the back gesture of a phone, shows no codes.
      if (alive().aborted) warnUnseen()
      else onCodes(codes)
      return
    }
    const refusal = answer.problem
    if (refusal.type === FACTOR_OFF_PROBLEM_TYPE) {
      info(t("factor.alreadyOff"))
      if (!alive().aborted) onClose()
      return
    }
    if (isOpenEnd(refusal)) {
      if (alive().aborted) warnUnseen()
      else onLost()
      return
    }
    if (alive().aborted) return failed(refusal, t)
    if (own.takes(refusal)) return
    setProblem(refusal)
    refused()
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <StepTitle focused={again}>{t("factor.renewStep")}</StepTitle>
        <p className="text-sm">{t("factor.renewAbout")}</p>
        <ProblemLines problem={problem} id={problemId} />
        <fieldset disabled={busy} className="flex flex-col gap-4">
          <OwnProof own={own} help="factor.ownPasswordHelp" />
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={own.typed !== ""} sending={busy}>
        <FormDrawerCancel />
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("factor.renewSend")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
