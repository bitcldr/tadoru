import { useMutation } from "@tanstack/react-query"
import { type FormEvent, type RefObject, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { type Busy, OwnPasswordField } from "@/features/accounts/form"
import { ChoiceBox } from "@/components/forms/choice-box"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { TextField } from "@/components/forms/text-field"
import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { takeSecret, tokenAdd } from "@/features/accounts/reads"
import {
  accountMenuId,
  FIRST_TOKEN_ENDS,
  newTokenEdited,
  newTokenEnd,
  TOKEN_ARMED,
  TOKEN_ENDS,
  tokenDays,
  type TokenEnds,
} from "@/features/accounts/view"
import { useOwnPassword } from "@/features/accounts/use-own-password"
import { useRefusalFocus } from "@/features/accounts/use-refusal-focus"
import { useKept } from "@/hooks/use-kept"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { consoleProblem, isUnknown, type Problem, TOKEN_UNKNOWN_PROBLEM_TYPE } from "@/lib/api/problem"
import { runSecret } from "@/lib/api/secret-change"
import type { Created } from "@/lib/api/tokens"
import type { Translate } from "@/lib/feedback/problem-message"
import { failed, info } from "@/lib/feedback/toast"
import { takesDone } from "@/lib/form-close"
import { type Phrase, textOf } from "@/lib/phrase"

type NewTokenProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
}

type Named = { id: string; name: string }

// The toast of a token that nobody saw holds an id and two things to do, so it stays longer than the 4 seconds
// of the other toasts.
const UNSEEN_TOAST_MS = 10_000

// The words of a refusal, at the top of the form or in a toast. Where the server can have made the token and
// sent no words of its own, the console says what to do, because a second try can make a second token.
function refusalOf(problem: Problem, t: Translate): Problem {
  if (problem.type === "/problems/account-off") return { ...problem, detail: t("tokens.turnOnFirst") }
  // An answer without a problem document has this type, or a type of the console with the status 0.
  const wordless = problem.type === "about:blank" || problem.status === 0
  return isUnknown(problem) && wordless ? consoleProblem(TOKEN_UNKNOWN_PROBLEM_TYPE, t("tokens.lookFirst")) : problem
}

// "New token" in the form drawer: an optional label, the end of the token and the password of the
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

type AccountTokenProps = {
  // The account that the token acts as, or null while the drawer is closed.
  account: Named | null
  // The tab of the accounts, which takes the focus where the menu of the account is gone or off.
  tab: RefObject<HTMLElement | null>
  onClose: () => void
}

// "New token" of another account on the Accounts page: the same form, with the password of the user. The
// token acts with the rights of that account, and a line under the title says so.
export function AccountTokenDialog({ account, tab, onClose }: AccountTokenProps) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  // The last account stays while the drawer slides out.
  const last = useKept(account)
  const name = last?.name ?? ""
  return (
    <FormDrawer
      open={account !== null}
      title={t("accounts.newTokenFor", { name })}
      description={t("accounts.newTokenRights", { name })}
      onClose={onClose}
      finalFocus={() => {
        const menu = last === null ? null : document.getElementById(accountMenuId(last.id))
        return menu instanceof HTMLButtonElement && !menu.disabled ? menu : tab.current
      }}
    >
      {last ? (
        <NewTokenForm account={last.id} open={account !== null} busy={busy} setBusy={setBusy} onGone={onClose} />
      ) : null}
    </FormDrawer>
  )
}

// `open` is false while the drawer slides out: the form then sends nothing. `account` is the id of another
// account, and `onGone` closes the drawer where that account is gone.
type NewTokenFormProps = Busy & { open: boolean; account?: string; onGone?: () => void }

function NewTokenForm({ open, busy, setBusy, account, onGone }: NewTokenFormProps) {
  const { t } = useTranslation()
  const [label, setLabel] = useState("")
  const [ends, setEnds] = useState<TokenEnds>(FIRST_TOKEN_ENDS)
  const [days, setDays] = useState("")
  const own = useOwnPassword()
  // A refusal of a field shows under it, and every other one at the top of the form.
  const [problem, setProblem] = useState<Problem | null>(null)
  const { errors, refuse, clear, labelInput, daysInput } = useFieldRefusal()
  // The token that the server made, shown once, and whether "Copy" put it on
  // the clipboard.
  const [token, setToken] = useState<Created | null>(null)
  const [copied, setCopied] = useState(false)
  const { mutateAsync: send, reset } = useMutation(tokenAdd())
  // A form that went during the send, such as by the back gesture of a
  // phone, keeps no token.
  const alive = useUnmountSignal()
  // A refusal moves the focus to its words at the top, or to the field that it is about.
  const { problemId, refused } = useRefusalFocus()

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open)) return
    setProblem(null)
    clear()
    const end = tokenDays(ends, days)
    if ("error" in end) {
      refuse("days", end.error)
      return
    }
    setBusy(true)
    const answer = await own
      .sendWith((password) =>
        runSecret(send, reset, { account, label: label.trim() || undefined, days: end.days, password }),
      )
      .finally(() => setBusy(false))
    if (!answer.ok) {
      if (account !== undefined && answer.problem.status === 404) {
        info(t("accounts.gone"))
        if (!alive().aborted) onGone?.()
        return
      }
      // A form that went shows no refusal.
      if (alive().aborted) return failed(refusalOf(answer.problem, t), t)
      if (own.takes(answer.problem)) return
      const { type, title } = answer.problem
      if (type === "/problems/invalid-label") return refuse("label", title)
      if (type === "/problems/invalid-expiry" && ends === "other") return refuse("days", title)
      setProblem(refusalOf(answer.problem, t))
      refused()
      return
    }
    // The secret lives in this form alone: the mutation lets it go.
    const created = takeSecret(answer, reset)
    // A form that went shows no secret, so a toast names the token by its public id alone.
    if (alive().aborted) return info(t("tokens.madeUnseen", { id: created.id }), undefined, UNSEEN_TOAST_MS)
    setToken(created)
  }

  // A close asks first once a field changed, and while the token shows until "Copy" worked.
  const edited = newTokenEdited({ label, ends, days, password: own.value }, token?.token ?? null, copied)
  // Each view has its own key, so a change of view mounts a new Cancel, and
  // its armed state ends.
  if (token !== null)
    return <ShownToken key="token" created={token} edited={edited} copied={copied} onCopied={() => setCopied(true)} />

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
            error={errors.label}
            inputRef={labelInput}
          />
          <EndsField value={ends} onChange={setEnds} />
          {ends === "other" ? (
            <DaysField value={days} onChange={setDays} error={errors.days} inputRef={daysInput} />
          ) : null}
          <OwnPasswordField own={own} help="yourAccount.tokenPasswordHelp" />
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

type FieldErrors = { label?: Phrase | string; days?: Phrase | string }

// The words under "Label" or under the number of days, and the focus on that field after each refusal. The
// fields are enabled again only after the answer, so an effect moves the focus.
function useFieldRefusal() {
  const [errors, setErrors] = useState<FieldErrors>({})
  const labelInput = useRef<HTMLInputElement>(null)
  const daysInput = useRef<HTMLInputElement>(null)
  useEffect(() => {
    if (errors.label) labelInput.current?.focus()
    else if (errors.days) daysInput.current?.focus()
  }, [errors])
  return {
    errors,
    refuse: (field: keyof FieldErrors, words: Phrase | string) => setErrors({ [field]: words }),
    clear: () => setErrors({}),
    labelInput,
    daysInput,
  }
}

function EndsField({ value, onChange }: { value: TokenEnds; onChange: (value: TokenEnds) => void }) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <Field>
      <FieldLabel htmlFor={id}>{t("tokens.ends")}</FieldLabel>
      <ChoiceBox
        id={id}
        className="w-full"
        value={value}
        choices={TOKEN_ENDS.map((ends) => ({ value: ends, label: t(`tokens.endsIn.${ends}`) }))}
        onValueChange={(next) => onChange(TOKEN_ENDS.find((ends) => ends === next) ?? value)}
        aria-describedby={`${id}-help`}
      />
      <FieldDescription id={`${id}-help`}>{t("tokens.endsHelp")}</FieldDescription>
    </Field>
  )
}

type DaysFieldProps = {
  value: string
  onChange: (value: string) => void
  error?: Phrase | string
  inputRef: RefObject<HTMLInputElement | null>
}

// The number of days of the choice "Another number of days".
function DaysField({ value, onChange, error, inputRef }: DaysFieldProps) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{t("tokens.days")}</FieldLabel>
      <Input
        id={id}
        ref={inputRef}
        inputMode="numeric"
        autoComplete="off"
        className="tabular-nums"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-help ${id}-error` : `${id}-help`}
      />
      <FieldDescription id={`${id}-help`}>{t("tokens.daysHelp")}</FieldDescription>
      {error ? <FieldError id={`${id}-error`}>{textOf(error, t)}</FieldError> : null}
    </Field>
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
type ShownTokenProps = { created: Created; edited: boolean; copied: boolean; onCopied: () => void }

function ShownToken({ created, edited, copied, onCopied }: ShownTokenProps) {
  const { token } = created
  const { t } = useTranslation()
  const id = useId()
  const tokenId = `${id}-token`
  const input = useRef<HTMLInputElement>(null)
  // The form went with the button that had the focus, so the token takes it. The focus selects the token.
  useEffect(() => input.current?.focus(), [])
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
        <p className="text-sm">{textOf(newTokenEnd(created.expires_at), t)}</p>
      </FormDrawerBody>
      <FormDrawerFooter edited={edited} armed={TOKEN_ARMED}>
        <FormDrawerCancel word="close" />
      </FormDrawerFooter>
    </div>
  )
}
