import { useMutation } from "@tanstack/react-query"
import { type FormEvent, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import type { Busy } from "@/features/accounts/form"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { TextField } from "@/components/forms/text-field"
import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { Field, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { takeSecret, tokenAdd } from "@/features/accounts/reads"
import { newTokenEdited, refusesTokenPassword, TOKEN_ARMED } from "@/features/accounts/view"
import { useRefusalFocus } from "@/features/accounts/use-refusal-focus"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Problem } from "@/lib/api/problem"
import { takesDone } from "@/lib/form-close"

type NewTokenProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
}

// "New token" in the form drawer: an optional label and the password of the
// user, then the token once. The server shows the token this once only, and
// the token acts as the user. So the token lives in the state of the form
// only: it goes to no storage, no address, no log and no toast. Closing the
// drawer drops it, as the drawer drops its form when it has slid out. The
// password lives in the state of the form until the answer comes, and goes
// to no storage, no address and no log either.
export function NewTokenDialog({ open, onOpenChange }: NewTokenProps) {
  const { t } = useTranslation()
  // While the server makes the token, nothing closes the drawer, so the
  // token always shows.
  const [busy, setBusy] = useState(false)
  const close = () => onOpenChange(false)
  return (
    <FormDrawer open={open} title={t("yourAccount.newToken")} onClose={close}>
      <NewTokenForm open={open} busy={busy} setBusy={setBusy} />
    </FormDrawer>
  )
}

// `open` is false while the drawer slides out: the form then sends nothing.
type NewTokenFormProps = Busy & { open: boolean }

function NewTokenForm({ open, busy, setBusy }: NewTokenFormProps) {
  const { t } = useTranslation()
  const [label, setLabel] = useState("")
  const [password, setPasswordText] = useState("")
  // A refusal of the password shows under "Your password", and every other
  // one at the top of the form.
  const [problem, setProblem] = useState<Problem | null>(null)
  const [passwordProblem, setPasswordProblem] = useState<string | null>(null)
  // The token that the server made, shown once, and whether "Copy" put it on
  // the clipboard.
  const [token, setToken] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const { mutateAsync: send, reset } = useMutation(tokenAdd())
  // A form that went during the send, such as by the back gesture of a
  // phone, keeps no token.
  const alive = useUnmountSignal()
  // A refusal moves the focus to its words at the top, or to "Your
  // password" for a refusal of the password. The field is enabled again
  // only after the answer, so an effect moves the focus.
  const { problemId, refused } = useRefusalFocus()
  const passwordField = useRef<HTMLInputElement>(null)
  const [passwordRefusals, setPasswordRefusals] = useState(0)
  useEffect(() => {
    if (passwordRefusals > 0) passwordField.current?.focus()
  }, [passwordRefusals])

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open)) return
    setBusy(true)
    setProblem(null)
    setPasswordProblem(null)
    // Each answer clears the password, also where the send throws, and the
    // reset drops it from the variables of the mutation.
    let answer: Awaited<ReturnType<typeof send>>
    try {
      answer = await send({ label: label.trim() || undefined, password })
    } finally {
      reset()
      setPasswordText("")
      setBusy(false)
    }
    if (!answer.ok) {
      if (refusesTokenPassword(answer.problem)) {
        setPasswordProblem(answer.problem.title)
        setPasswordRefusals((count) => count + 1)
      } else {
        setProblem(answer.problem)
        refused()
      }
      return
    }
    // The secret lives in this form alone: the mutation lets it go.
    const secret = takeSecret(answer, reset)
    if (!alive().aborted) setToken(secret)
  }

  // A close asks first once the label or the password holds text, and while
  // the token shows until "Copy" worked.
  const edited = newTokenEdited({ label, password }, token, copied)
  // Each view has its own key, so a change of view mounts a new Cancel, and
  // its armed state ends.
  if (token !== null)
    return <ShownToken key="token" token={token} edited={edited} copied={copied} onCopied={() => setCopied(true)} />

  return (
    <form key="form" onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <ProblemLines problem={problem} id={problemId} />
        <fieldset disabled={busy} className="flex flex-col gap-4">
          <TextField
            label="yourAccount.tokenLabel"
            help="yourAccount.tokenLabelHelp"
            value={label}
            onChange={setLabel}
            autoComplete="off"
          />
          <TextField
            label="yourAccount.tokenPassword"
            help="yourAccount.tokenPasswordHelp"
            type="password"
            value={password}
            onChange={setPasswordText}
            autoComplete="current-password"
            required
            error={passwordProblem}
            inputRef={passwordField}
          />
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={edited} sending={busy}>
        <FormDrawerCancel />
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("yourAccount.makeToken")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}

// The token in a read-only input in the mono face, under its label "Token",
// with "Copy" where the browser has a
// clipboard. The clipboard needs a secure context, so a page over plain HTTP
// has no "Copy", and the user selects the text instead.
// The shown token counts as a change (`edited`) until "Copy" worked: Escape,
// a click outside, the close button, a swipe and the first "Close" arm the
// footer, so the user does not lose the token by mistake. The armed button
// says "Close without copying" (TOKEN_ARMED). A second one closes the drawer.
type ShownTokenProps = { token: string; edited: boolean; copied: boolean; onCopied: () => void }

function ShownToken({ token, edited, copied, onCopied }: ShownTokenProps) {
  const { t } = useTranslation()
  const id = useId()
  const tokenId = `${id}-token`
  const input = useRef<HTMLInputElement>(null)
  const canCopy = typeof navigator !== "undefined" && navigator.clipboard !== undefined

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(token)
      onCopied()
    } catch {
      // The browser refused the clipboard. Select the token, so the user
      // can copy it by hand.
      input.current?.select()
    }
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <p id={`${id}-once`} className="text-muted-foreground text-sm">
          {t("yourAccount.tokenOnce")}
        </p>
        <Field>
          <FieldLabel htmlFor={tokenId}>{t("tokens.token")}</FieldLabel>
          <div className="flex gap-2">
            <Input
              id={tokenId}
              ref={input}
              readOnly
              value={token}
              aria-describedby={`${id}-once`}
              spellCheck={false}
              autoComplete="off"
              className="font-mono"
              onFocus={(event) => event.currentTarget.select()}
            />
            {canCopy ? (
              <Button type="button" variant="outline" onClick={() => void copy()}>
                {copied ? t("yourAccount.copied") : t("yourAccount.copy")}
              </Button>
            ) : null}
          </div>
        </Field>
      </FormDrawerBody>
      <FormDrawerFooter edited={edited} armed={TOKEN_ARMED}>
        <FormDrawerCancel word="close" />
      </FormDrawerFooter>
    </div>
  )
}
