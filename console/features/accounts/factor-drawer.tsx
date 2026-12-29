import { useMutation } from "@tanstack/react-query"
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { FormDrawer } from "@/components/forms/form-drawer"
import { FactorQr } from "@/features/accounts/factor-qr"
import { CodesStep, ExpiredStep, LostStep, PasswordStep, ScanStep, UnknownStep } from "@/features/accounts/factor-steps"
import { factorTurnOn, takeSecret } from "@/features/accounts/reads"
import { usePageHide } from "@/hooks/use-page-hide"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { codeRefusal } from "@/lib/api/code"
import { endsSession, type Problem } from "@/lib/api/problem"
import { askFactor, type Enrollment, ENROLLMENT_REPLACED_PROBLEM_TYPE, type FactorFound } from "@/lib/api/second-factor"
import { runSecret } from "@/lib/api/secret-change"
import { warned } from "@/lib/feedback/toast"
import * as session from "@/lib/session/store"
import { startWork } from "@/lib/session/work"

// How long the server takes the first code of a secret. The clock of this computer can be wrong, so the
// count starts at the answer, and the server has the last word.
const SECRET_MS = 10 * 60 * 1000
// A toast that says what to do next stays longer than the 4 seconds of the others.
const LONG_TOAST_MS = 15_000

// The secret, with the end of its time in milliseconds of the clock of this computer.
type Seed = Enrollment & { until: number }

// - password: the password of the user. `again` is true after "Start again".
// - scan: the QR code, the secret and the field for its first code.
// - expired: the secret is gone.
// - codes: the factor is on, with its recovery codes.
// - lost: the factor is on, and its recovery codes did not arrive.
// - unknown: nobody can say yet whether the factor is on. The secret stays for its time, or is gone (null).
type Step =
  | { kind: "password"; again: boolean }
  | { kind: "scan"; seed: Seed }
  | { kind: "expired" }
  | { kind: "codes"; codes: readonly string[]; ended: number }
  | { kind: "lost" }
  | { kind: "unknown"; seed: Seed | null }

const EXPIRED: Step = { kind: "expired" }

const seedOf = (step: Step): Seed | null => ("seed" in step ? step.seed : null)

// The step with no secret in it.
function withoutSecret(step: Step): Step {
  if (step.kind === "scan") return EXPIRED
  return step.kind === "unknown" ? { kind: "unknown", seed: null } : step
}

// Which step shows, whether a request of it is on its way, and whether an earlier first code can have turned the
// factor on.
export type Progress = { step: Step["kind"]; busy: boolean; unsure: boolean }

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
  return (
    <FormDrawer open={open} title={t("factor.turnOnTitle")} onClose={onClose} finalFocus={finalFocus}>
      <FactorSteps account={account} user={user} open={open} onClose={onClose} />
    </FormDrawer>
  )
}

type FactorStepsProps = Omit<FactorDrawerProps, "finalFocus"> & {
  // Follows the steps, for a page that must not go while one of them shows.
  onProgress?: (progress: Progress) => void
}

// The steps, for the drawer and for the page of a session that can only turn the factor on. `onClose` runs
// where nothing is left to do.
export function FactorSteps({ account, user, open, onProgress, onClose }: FactorStepsProps) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const [step, setStep] = useState<Step>({ kind: "password", again: false })
  const { mutateAsync: send, reset } = useMutation(factorTurnOn())
  const alive = useUnmountSignal()
  const seed = seedOf(step)
  // A first code had an uncertain end, so the factor can be on, also where a read then says that it is off:
  // the server can still write it. No text may then tell the user to delete the entry in the app.
  const [unsure, setUnsure] = useState(false)
  const { kind } = step
  // Before the browser paints, so the page knows it with the step.
  useLayoutEffect(() => onProgress?.({ step: kind, busy, unsure }), [onProgress, kind, busy, unsure])
  const warn = useCallback((key: string) => warned(t(key), undefined, undefined, LONG_TOAST_MS), [t])
  const saidEnded = useRef(false)
  const warnEnded = useCallback(() => {
    if (saidEnded.current) return
    saidEnded.current = true
    warn("factor.endedUnknown")
  }, [warn])
  // While that is so, any request of the page can learn that the session ended, and the drawer goes with it.
  useEffect(() => {
    if (!unsure) return
    const work = startWork()
    return () => {
      const now = session.state()
      if (now.kind === "none" && now.reason === "expired") warnEnded()
      // Another tab changed the session, and the page starts again.
      // The words wait for its read, because they are for the person who sent the code alone.
      if (now.kind === "reading") void work.here().then(() => warn("factor.unsureUnseen"))
    }
  }, [unsure, warn, warnEnded])

  // The time of the secret ends. A code that is on its way still counts, so its answer comes first.
  useEffect(() => {
    if (seed === null || busy) return
    const timer = setTimeout(() => setStep(withoutSecret), Math.max(0, seed.until - Date.now()))
    return () => clearTimeout(timer)
  }, [seed, busy])
  // While a first code is on its way, nobody knows yet whether it turned the factor on.
  usePageHide(() => setStep(busy && step.kind === "scan" ? { kind: "unknown", seed: null } : withoutSecret))

  // Takes what a read of the session said after a lost answer. True where nothing is left to say.
  function takeFound(found: FactorFound): boolean {
    if (found === "off") return false
    if (found === "ended") warnEnded()
    else if (found === "failed") setStep((now) => ({ kind: "unknown", seed: seedOf(now) }))
    else if (alive().aborted) warn("factor.onUnseen")
    else setStep({ kind: "lost" })
    return true
  }

  // Gives a refusal for the form, or null where the drawer went on to another step.
  async function turnOn(enrollment: string, code: string): Promise<Problem | null> {
    const answer = await runSecret(send, reset, { account, enrollment, code })
    if (answer.ok) {
      const { recovery_codes: codes, sessions_ended: ended } = takeSecret(answer, reset)
      setUnsure(false)
      // A drawer that went, such as by the back gesture of a phone, shows no codes.
      if (alive().aborted) warn("factor.onUnseen")
      else setStep({ kind: "codes", codes, ended })
      return null
    }
    const { problem } = answer
    if ("found" in answer) {
      setUnsure(answer.found !== "on")
      const isOpen = answer.found === "off" || answer.found === "failed"
      if (isOpen && alive().aborted) warn("factor.unsureUnseen")
      if (takeFound(answer.found)) return null
    } else if (problem.type === ENROLLMENT_REPLACED_PROBLEM_TYPE) {
      setStep(EXPIRED)
      return null
    } else if (codeRefusal(problem) === null && endsSession(problem)) warnEnded()
    // The page hid while the code was on its way, so the secret is gone.
    setStep((now) => (now.kind === "unknown" ? EXPIRED : now))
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
    const work = startWork()
    const found = await askFactor(undefined, work)
    await work.here()
    setUnsure(found !== "on")
    if (!takeFound(found)) {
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
          unsure={unsure}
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
          unsure={unsure}
          open={open}
          busy={busy}
          onCode={(code) => whileBusy(() => turnOn(enrollment, code))}
        />
      )
    }
    case "expired":
      return <ExpiredStep key="expired" unsure={unsure} onAgain={() => setStep({ kind: "password", again: true })} />
    case "codes":
      return (
        <CodesStep
          key="codes"
          title={t("factor.codesStep")}
          about={t("factor.codesOnce")}
          codes={step.codes}
          ended={step.ended}
          user={user}
          onKept={onClose}
        />
      )
    case "lost":
      return <LostStep key="lost" onDone={onClose} />
    case "unknown":
      return <UnknownStep key="unknown" busy={busy} onAsk={() => whileBusy(askAgain)} />
  }
}
