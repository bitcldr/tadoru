import { useMutation } from "@tanstack/react-query"
import { useEffect, useState } from "react"
import { useTranslation } from "react-i18next"

import { FormDrawer } from "@/components/forms/form-drawer"
import { FactorQr } from "@/features/accounts/factor-qr"
import { CodesStep, ExpiredStep, LostStep, PasswordStep, ScanStep, UnknownStep } from "@/features/accounts/factor-steps"
import type { Busy } from "@/features/accounts/form"
import { factorTurnOn, takeSecret } from "@/features/accounts/reads"
import { usePageHide } from "@/hooks/use-page-hide"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { codeRefusal } from "@/lib/api/code"
import { isUnknown, type Problem } from "@/lib/api/problem"
import {
  type Enrollment,
  ENROLLMENT_REPLACED_PROBLEM_TYPE,
  FACTOR_ON_PROBLEM_TYPE,
  NO_SEAL_KEY_PROBLEM_TYPE,
} from "@/lib/api/second-factor"
import { runSecret } from "@/lib/api/secret-change"
import { readOwnRights } from "@/lib/api/session"
import { failed, warned } from "@/lib/feedback/toast"
import * as session from "@/lib/session/store"

// How long the server takes the first code of a secret. The clock of this computer can be wrong, so the
// count starts at the answer, and the server has the last word.
const SECRET_MS = 10 * 60 * 1000
// A toast that says what to do next stays longer than the 4 seconds of the others.
const LONG_TOAST_MS = 15_000

// The secret, with the end of its time in milliseconds of the clock of this computer.
type Seed = Enrollment & { until: number }

// - password: the password of the user. `again` is true after "Start again".
// - scan: the QR code, the secret and the field for its first code.
// - expired: the secret is gone. `problem` is a refusal that says why.
// - codes: the factor is on, with its recovery codes.
// - lost: the factor is on, and its recovery codes did not arrive.
// - unknown: nobody could say whether the factor is on. The secret stays for its time, or is gone (null).
type Step =
  | { kind: "password"; again: boolean }
  | { kind: "scan"; seed: Seed }
  | { kind: "expired"; problem: Problem | null }
  | { kind: "codes"; codes: readonly string[]; ended: number }
  | { kind: "lost" }
  | { kind: "unknown"; seed: Seed | null }

const EXPIRED: Step = { kind: "expired", problem: null }

const seedOf = (step: Step): Seed | null => ("seed" in step ? step.seed : null)

// The step with no secret in it.
function withoutSecret(step: Step): Step {
  if (step.kind === "scan") return EXPIRED
  return step.kind === "unknown" ? { kind: "unknown", seed: null } : step
}

type FactorDrawerProps = {
  account: string
  user: string
  open: boolean
  onClose: () => void
  finalFocus: () => HTMLElement | null
}

// "Turn on the second factor" in three steps: the password, the secret for the app with its first code, and
// the recovery codes. The secret, its link and the codes live in the state of this drawer alone: in no cache
// of queries, no storage, no address, no log and no toast. The secret goes at the end of its step, after 10
// minutes, and as the user leaves the page. The recovery codes stay until the drawer closes, because nobody
// can read them again.
export function FactorDrawer({ account, user, open, onClose, finalFocus }: FactorDrawerProps) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  return (
    <FormDrawer open={open} title={t("factor.turnOnTitle")} onClose={onClose} finalFocus={finalFocus}>
      <FactorSteps account={account} user={user} open={open} busy={busy} setBusy={setBusy} onClose={onClose} />
    </FormDrawer>
  )
}

function FactorSteps({ account, user, open, busy, setBusy, onClose }: Busy & Omit<FactorDrawerProps, "finalFocus">) {
  const { t } = useTranslation()
  const [step, setStep] = useState<Step>({ kind: "password", again: false })
  const { mutateAsync: send, reset } = useMutation(factorTurnOn())
  const alive = useUnmountSignal()
  const seed = seedOf(step)

  // The time of the secret ends. A code that is on its way still counts, so its answer comes first.
  useEffect(() => {
    if (seed === null || busy) return
    const timer = setTimeout(() => setStep(withoutSecret), Math.max(0, seed.until - Date.now()))
    return () => clearTimeout(timer)
  }, [seed, busy])
  usePageHide(() => setStep(withoutSecret))

  const warn = (key: string) => warned(t(key), undefined, undefined, LONG_TOAST_MS)

  // Reads the session, which says whether the factor is on: the answer to the first code can get lost after
  // the server turned the factor on. The old cookie then opens nothing, and the login page comes.
  async function askServer(): Promise<"on" | "off" | "failed" | "ended"> {
    const read = await readOwnRights()
    if (read === "ended") warn("factor.endedUnknown")
    if (read !== "read") return read
    if (session.get()?.secondFactorSince === undefined) return "off"
    if (alive().aborted) warn("factor.onUnseen")
    else setStep({ kind: "lost" })
    return "on"
  }

  // Gives a refusal for the form, or null where the drawer went on to another step.
  async function turnOn(enrollment: string, code: string): Promise<Problem | null> {
    const answer = await runSecret(send, reset, { account, enrollment, code })
    if (answer.ok) {
      const { recovery_codes: codes, sessions_ended: ended } = takeSecret(answer, reset)
      // A drawer that went, such as by the back gesture of a phone, shows no codes.
      if (alive().aborted) warn("factor.onUnseen")
      else setStep({ kind: "codes", codes, ended })
      return null
    }
    const { problem } = answer
    if (codeRefusal(problem) !== null) return problem
    if (problem.type === ENROLLMENT_REPLACED_PROBLEM_TYPE || problem.type === NO_SEAL_KEY_PROBLEM_TYPE) {
      setStep(problem.type === NO_SEAL_KEY_PROBLEM_TYPE ? { kind: "expired", problem } : EXPIRED)
      return null
    }
    if (problem.type !== FACTOR_ON_PROBLEM_TYPE && !isUnknown(problem)) return problem
    const found = await askServer()
    if (found === "failed") setStep((now) => ({ kind: "unknown", seed: seedOf(now) }))
    if (found !== "off") return null
    if (alive().aborted) failed(problem, t)
    return problem
  }

  async function whileBusy<T>(run: () => Promise<T>): Promise<T> {
    setBusy(true)
    try {
      return await run()
    } finally {
      setBusy(false)
    }
  }

  // "Ask the server" of the step that does not know. False where it still does not.
  async function askAgain(): Promise<boolean> {
    const found = await askServer()
    if (found === "off") {
      setStep((now) => {
        const waiting = seedOf(now)
        return waiting === null ? EXPIRED : { kind: "scan", seed: waiting }
      })
    }
    return found !== "failed"
  }

  // Each step has its own key, so a change of step mounts a new Cancel, and its armed state ends.
  switch (step.kind) {
    case "password":
      return (
        <PasswordStep
          key="password"
          account={account}
          again={step.again}
          open={open}
          busy={busy}
          setBusy={setBusy}
          onSeed={(made) => setStep({ kind: "scan", seed: { ...made, until: Date.now() + SECRET_MS } })}
          onClose={onClose}
        />
      )
    case "scan": {
      const { enrollment, link, secret } = step.seed
      return (
        <ScanStep
          key="scan"
          secret={secret}
          code={<FactorQr link={link} />}
          open={open}
          busy={busy}
          onCode={(code) => whileBusy(() => turnOn(enrollment, code))}
        />
      )
    }
    case "expired":
      return (
        <ExpiredStep key="expired" problem={step.problem} onAgain={() => setStep({ kind: "password", again: true })} />
      )
    case "codes":
      return <CodesStep key="codes" codes={step.codes} ended={step.ended} user={user} onKept={onClose} />
    case "lost":
      return <LostStep key="lost" />
    case "unknown":
      return <UnknownStep key="unknown" busy={busy} onAsk={() => whileBusy(askAgain)} />
  }
}
