import { useMutation } from "@tanstack/react-query"
import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { CopyArea } from "@/components/forms/copy-area"
import { FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { TextField } from "@/components/forms/text-field"
import { Button } from "@/components/ui/button"
import { type Busy, OwnProof } from "@/features/accounts/form"
import { factorBegin, takeSecret } from "@/features/accounts/reads"
import { useFieldFocus } from "@/features/accounts/use-field-focus"
import { useOwnProof } from "@/features/accounts/use-own-proof"
import { useRefusalFocus } from "@/features/accounts/use-refusal-focus"
import { usePageHide } from "@/hooks/use-page-hide"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { codeRefusal, firstCodePhrase, plainCode } from "@/lib/api/code"
import type { Problem } from "@/lib/api/problem"
import { type Enrollment, FACTOR_ON_PROBLEM_TYPE } from "@/lib/api/second-factor"
import { runSecret } from "@/lib/api/secret-change"
import { readOwnRights } from "@/lib/api/session"
import { downloadText } from "@/lib/download"
import { failed, info, warned } from "@/lib/feedback/toast"
import { takesDone } from "@/lib/form-close"
import type { Phrase } from "@/lib/phrase"

// The words of an armed close where it loses the secret, and where it loses the recovery codes.
const LEAVES_OFF = { word: "factor.closeOff", line: "factor.closeOffAgain" }
// The same where a first code had an uncertain end: the entry in the app can be the way in.
const LEAVES_UNSURE = { word: "factor.closeUnsure", line: "factor.closeUnsureAgain" }
const LOSES_CODES = { word: "factor.closeUnkept", line: "factor.closeUnkeptAgain" }

// The title of a step. It takes the focus as the step comes, so a keyboard user and a screen reader start
// there. The first step gives the focus to its field, as each drawer does.
function StepTitle({ children, focused = true }: { children: ReactNode; focused?: boolean }) {
  const title = useRef<HTMLHeadingElement>(null)
  useEffect(() => {
    if (focused) title.current?.focus()
  }, [focused])
  return (
    <h2 ref={title} tabIndex={-1} className="font-semibold outline-none">
      {children}
    </h2>
  )
}

type PasswordStepProps = Busy & {
  account: string
  // True after "Start again".
  again: boolean
  // True where an earlier first code can have turned the factor on.
  unsure: boolean
  open: boolean
  onSeed: (seed: Enrollment) => void
  onClose: () => void
}

// Step 1: the password of the user, which the server asks for before it gives a secret.
export function PasswordStep({ account, again, unsure, open, busy, setBusy, onSeed, onClose }: PasswordStepProps) {
  const { t } = useTranslation()
  const own = useOwnProof()
  const [problem, setProblem] = useState<Problem | null>(null)
  const { problemId, refused } = useRefusalFocus()
  const { mutateAsync: send, reset } = useMutation(factorBegin())
  const alive = useUnmountSignal()
  // The page hid while the request was on its way. A browser that kept the page can show it to another person.
  const hid = useRef(false)
  usePageHide(() => void (hid.current = true))

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open)) return
    setProblem(null)
    setBusy(true)
    hid.current = false
    const answer = await own
      .sendWith((proof) => runSecret(send, reset, { account, ...proof }))
      .finally(() => setBusy(false))
    if (answer.ok) {
      // A form that went or hid drops the secret. The next start puts a new one in its place.
      const seed = takeSecret(answer, reset)
      if (!alive().aborted && !hid.current) onSeed(seed)
      return
    }
    if (answer.problem.type === FACTOR_ON_PROBLEM_TYPE) {
      await readOwnRights()
      if (unsure) warned(t("factor.onUnseen"))
      else info(t("factor.alreadyOn"))
      if (!alive().aborted) onClose()
      return
    }
    if (alive().aborted) return failed(answer.problem, t)
    if (own.takes(answer.problem)) return
    setProblem(answer.problem)
    refused()
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <StepTitle focused={again}>{t("factor.passwordStep")}</StepTitle>
        <ProblemLines problem={problem} id={problemId} />
        <fieldset disabled={busy} className="flex flex-col gap-4">
          <OwnProof own={own} help="factor.passwordHelp" />
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={own.typed !== ""} sending={busy}>
        <FormDrawerCancel />
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("factor.next")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}

type ScanStepProps = {
  secret: string
  // The QR code of the secret.
  code: ReactNode
  // True where an earlier first code can have turned the factor on.
  unsure: boolean
  open: boolean
  busy: boolean
  // Sends the first code, and gives a refusal that this step shows, or null.
  onCode: (code: string) => Promise<Problem | null>
}

// Step 2: the QR code, the secret as text for an app that cannot scan, and the first code of the app.
export function ScanStep({ secret, code: picture, unsure, open, busy, onCode }: ScanStepProps) {
  const { t } = useTranslation()
  const id = useId()
  const [code, setCode] = useState("")
  const [error, setError] = useState<Phrase | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  const { inputRef, focus } = useFieldFocus()
  const { problemId, refused } = useRefusalFocus()

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open)) return
    setError(null)
    setProblem(null)
    const answer = await onCode(plainCode(code))
    if (answer === null) return
    const refusal = codeRefusal(answer)
    // The user can correct a text that is no code. Each other code is spent.
    if (refusal !== "invalid") setCode("")
    if (refusal === null) {
      setProblem(answer)
      refused()
      return
    }
    setError(firstCodePhrase(refusal, answer))
    focus()
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <StepTitle>{t("factor.scanStep")}</StepTitle>
        <ProblemLines problem={problem} id={problemId} />
        <p className="text-sm">{t("factor.scan")}</p>
        {picture}
        <CopyArea id={`${id}-secret`} label={t("factor.secret")} text={secret} describedBy={`${id}-time`} />
        <p id={`${id}-time`} className="text-muted-foreground text-sm">
          {t("factor.tenMinutes")}
        </p>
        <fieldset disabled={busy}>
          <TextField
            label="factor.code"
            help="factor.codeHelp"
            value={code}
            onChange={setCode}
            autoComplete="one-time-code"
            required
            error={error}
            inputRef={inputRef}
          />
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited sending={busy} armed={unsure ? LEAVES_UNSURE : LEAVES_OFF}>
        <FormDrawerCancel />
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("factor.turnOn")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}

type CodesStepProps = { codes: readonly string[]; ended: number; user: string; onKept: () => void }

// Step 3: the ten recovery codes, once. Every close but "I kept the codes" asks first.
export function CodesStep({ codes, ended, user, onKept }: CodesStepProps) {
  const { t } = useTranslation()
  const id = useId()
  const list = codes.join("\n")
  const save = () => downloadText(`${t("factor.fileTitle", { name: user })}\n\n${list}\n`, t("factor.fileName"))
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <StepTitle>{t("factor.codesStep")}</StepTitle>
        <p id={`${id}-once`} className="text-sm">
          {t("factor.codesOnce")}
        </p>
        <CopyArea id={`${id}-codes`} label={t("factor.recoveryCodes")} text={list} describedBy={`${id}-once`} />
        <Button type="button" variant="outline" className="self-start" onClick={save}>
          {t("factor.download")}
        </Button>
        {ended === 0 ? null : <p className="text-sm">{t("factor.ended", { count: ended })}</p>}
      </FormDrawerBody>
      <FormDrawerFooter edited armed={LOSES_CODES}>
        <FormDrawerCancel word="close" />
        <Button type="button" onClick={onKept}>
          {t("factor.kept")}
        </Button>
      </FormDrawerFooter>
    </div>
  )
}

type PlainStepProps = { title: string; busy?: boolean; children: ReactNode; action?: ReactNode }

// A step with words alone, "Close" and at most one action.
function PlainStep({ title, busy = false, children, action }: PlainStepProps) {
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <StepTitle>{title}</StepTitle>
        {children}
      </FormDrawerBody>
      <FormDrawerFooter edited={false} sending={busy}>
        <FormDrawerCancel word="close" />
        {action}
      </FormDrawerFooter>
    </div>
  )
}

type ExpiredStepProps = { problem: Problem | null; unsure: boolean; onAgain: () => void }

// The secret is gone, with the refusal that says why, where one did.
export function ExpiredStep({ problem, unsure, onAgain }: ExpiredStepProps) {
  const { t } = useTranslation()
  const again = <Button onClick={onAgain}>{t("factor.startAgain")}</Button>
  return (
    <PlainStep title={t("factor.expired")} action={again}>
      <ProblemLines problem={problem} />
      <p className="text-sm">{t(unsure ? "factor.expiredUnsure" : "factor.expiredHelp")}</p>
    </PlainStep>
  )
}

// The factor is on, and the answer with the recovery codes got lost.
export function LostStep() {
  const { t } = useTranslation()
  return (
    <PlainStep title={t("factor.lostTitle")}>
      <p className="text-sm">{t("factor.lost")}</p>
    </PlainStep>
  )
}

// Nobody could say whether the factor is on. `onAsk` gives false where the server still does not answer.
export function UnknownStep({ busy, onAsk }: { busy: boolean; onAsk: () => Promise<boolean> }) {
  const { t } = useTranslation()
  const [silent, setSilent] = useState(false)
  async function ask() {
    if (busy) return
    setSilent(false)
    setSilent(!(await onAsk()))
  }
  return (
    <PlainStep
      title={t("factor.unknownTitle")}
      busy={busy}
      action={
        // aria-disabled and not disabled, so the focus stays on it while the console asks.
        <Button
          className="aria-disabled:opacity-50"
          aria-disabled={busy || undefined}
          aria-busy={busy}
          onClick={() => void ask()}
        >
          {t("factor.ask")}
        </Button>
      }
    >
      <p className="text-sm">{t("factor.unknown")}</p>
      <p role="status" className="text-ochre text-sm empty:sr-only">
        {busy ? t("factor.asking") : silent ? t("factor.stillUnknown") : null}
      </p>
    </PlainStep>
  )
}
