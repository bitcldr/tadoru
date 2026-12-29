import { RiEyeLine, RiEyeOffLine, RiLoader4Line } from "@remixicon/react"
import {
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
  useEffect,
  useEffectEvent,
  useId,
  useRef,
  useState,
} from "react"
import { useTranslation } from "react-i18next"

import { Failure } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group"
import { capsLockOn, clearPasswords, clearSecrets, passwordView, shownAfter } from "@/features/session/password"
import { usePageHide } from "@/hooks/use-page-hide"
import type { Result } from "@/lib/api/client"
import { type Problem, SUPERSEDED_PROBLEM_TYPE } from "@/lib/api/problem"
import { stopSessionCalls } from "@/lib/api/session"
import { type Message, problemMessage } from "@/lib/feedback/problem-message"
import { latest } from "@/lib/latest"
import { onTabMessage } from "@/lib/session/tabs"

export type FieldSpec<Name extends string> = {
  name: Name
  // The i18next keys of the name and the help text of the field.
  label: string
  help?: string
  type?: "text" | "password" | "code"
  // A text that is a secret too, so it goes when the page hides (clearSecrets).
  secret?: boolean
  autoComplete: string
  // The text that the field opens with.
  value?: string
}

// A refusal that the page has words for: the field that shows them and takes the focus, and whether
// that field keeps its text.
export type FieldRefusal<Name extends string> = { name: Name; error: Message; keeps: boolean }

type SessionFormProps<Name extends string> = {
  fields: readonly FieldSpec<Name>[]
  // The i18next key of the button.
  submit: string
  // The field that takes the focus, once the page sets it. The form moves
  // the focus one time, and only while no other element has it.
  focus?: Name
  // Gets the value of each field by its name, so the page builds its body
  // with the right types.
  send: (value: (name: Name) => string) => Promise<Result<unknown>>
  // Runs after the server accepts the form, and ends when the next page is there.
  onDone: () => Promise<unknown>
  // The problem that the form opens with, such as one that sent the user back to it.
  first?: Problem | null
  // Takes a refusal that opens another form in place of this one. This form then shows nothing.
  takes?: (problem: Problem, value: (name: Name) => string) => boolean
  // The words of the page for a refusal, or null where the words of the server show.
  refusal?: (problem: Problem) => FieldRefusal<Name> | null
  // Runs after another tab changed the session and this form lost its secrets. A form that sends keeps them.
  onEmptied?: () => void
  // What stands under the button, such as "Back". It is off while the server works, like the fields.
  children?: ReactNode
}

// The one-column form of the login and setup pages. The inputs and the
// button are 44 px high, and the button takes the width of the form. While
// the server works, the button is busy and the fields do not change. A
// refusal shows the problem of the server under the refused field, or above
// the form. The form keeps what the user typed, except the passwords. An
// answer that comes after the page closed, or after a newer login or setup,
// changes nothing and opens no page. When the page closes, it stops the
// running request. Each send hides a password that shows. While a request
// runs, the form sends no second one, because a code works once. After a
// success, the passwords go at once, and the form stays closed until the next
// page is there: a second login would end the session that just started.
export function SessionForm<Name extends string>({
  fields,
  submit,
  focus,
  send,
  onDone,
  first = null,
  takes,
  refusal,
  onEmptied,
  children,
}: SessionFormProps<Name>) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState<Problem | null>(first)
  const [shown, setShown] = useState<Name | null>(null)
  const [submits] = useState(latest)
  const formRef = useRef<HTMLFormElement>(null)
  const focused = useRef(false)
  const sending = useRef(false)
  // The field that takes the focus after a refusal, in a form with words of
  // the page: the one that they are about, or else the first one. Its input
  // is enabled again only after the answer, so an effect moves the focus.
  const [refocus, setRefocus] = useState<{ name: Name } | null>(null)
  useEffect(() => {
    const input = refocus && formRef.current?.elements.namedItem(refocus.name)
    if (input instanceof HTMLInputElement) input.focus()
  }, [refocus])
  // The inputs hold their own text, and not the state. A request on its way goes on.
  usePageHide(() => {
    if (formRef.current) clearSecrets(fields, formRef.current.elements)
  })
  // The end of an older session says nothing about what the user types here for the next one.
  const onOtherTab = useEffectEvent((kind: string) => {
    if (kind === "ended" || sending.current) return
    if (formRef.current) clearSecrets(fields, formRef.current.elements)
    onEmptied?.()
  })
  useEffect(() => onTabMessage(({ kind }) => onOtherTab(kind)), [])
  // When the page closes, the running request stops, so the browser drops
  // its answer and its cookie.
  useEffect(
    () => () => {
      submits.stop()
      stopSessionCalls()
    },
    [submits],
  )
  useEffect(() => {
    if (focus === undefined || focused.current) return
    focused.current = true
    const input = formRef.current?.elements.namedItem(focus)
    const free = document.activeElement === null || document.activeElement === document.body
    if (free && input instanceof HTMLInputElement) input.focus()
  }, [focus])
  // The field that the server refused, when the problem names one of the
  // form in setting. Otherwise the problem shows above the fields.
  const own = problem ? (refusal?.(problem) ?? null) : null
  const refused = own?.name ?? fields.find((field) => field.name === problem?.setting)?.name

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (sending.current) return
    sending.current = true
    const form = event.currentTarget
    const data = new FormData(form)
    const value = (name: Name) => String(data.get(name) ?? "")
    const isNewest = submits.start()
    setBusy(true)
    setProblem(null)
    setShown((current) => shownAfter(current, { kind: "send" }))
    let answer: Result<unknown>
    try {
      answer = await send(value)
      if (isNewest() && answer.ok) {
        clearPasswords(fields, form.elements)
        await onDone()
        return
      }
    } finally {
      sending.current = false
      if (isNewest()) setBusy(false)
    }
    if (!isNewest() || answer.ok || answer.problem.type === SUPERSEDED_PROBLEM_TYPE) return
    if (takes?.(answer.problem, value)) return
    setProblem(answer.problem)
    const taken = refusal?.(answer.problem) ?? null
    clearPasswords(fields, form.elements, taken?.keeps ? taken.name : undefined)
    const next = taken?.name ?? (refusal ? fields[0]?.name : undefined)
    if (next !== undefined) setRefocus({ name: next })
  }

  return (
    <form ref={formRef} onSubmit={onSubmit} className="flex flex-col gap-6">
      {problem && !refused ? <Failure problem={problem} /> : null}
      <fieldset disabled={busy} className="flex flex-col gap-5">
        {fields.map((field) => (
          <TextField
            key={field.name}
            field={field}
            shown={shown === field.name}
            onToggle={() => setShown((current) => shownAfter(current, { kind: "toggle", name: field.name }))}
            error={problem && refused === field.name ? (own?.error ?? problemMessage(problem, t)) : undefined}
          />
        ))}
        <Button type="submit" aria-busy={busy} className="h-11 w-full">
          {busy ? <RiLoader4Line aria-hidden="true" className="animate-spin" /> : null}
          {t(submit)}
        </Button>
        {children}
      </fieldset>
    </form>
  )
}

type TextFieldProps<Name extends string> = {
  field: FieldSpec<Name>
  // Whether a password field shows its password as text.
  shown: boolean
  onToggle: () => void
  error?: Message
}

// A field with its name, its input, its help text and its error. A
// password field has a toggle that shows the password, and a warning under
// the input while Caps Lock is on.
function TextField<Name extends string>({ field, shown, onToggle, error }: TextFieldProps<Name>) {
  const { t } = useTranslation()
  const [capsLock, setCapsLock] = useState(false)
  const id = useId()
  const helpId = `${id}-help`
  const errorId = `${id}-error`
  const capsId = `${id}-caps`
  const password = field.type === "password"
  const describedBy = [capsLock ? capsId : "", field.help ? helpId : "", error ? errorId : ""].filter(Boolean).join(" ")
  const inputProps = {
    id,
    name: field.name,
    autoComplete: field.autoComplete,
    defaultValue: field.value,
    required: true,
    "aria-invalid": error ? true : undefined,
    "aria-describedby": describedBy || undefined,
  }
  const view = passwordView(shown)
  const readCapsLock = (event: KeyboardEvent<HTMLInputElement>) => setCapsLock(capsLockOn(event.nativeEvent))
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{t(field.label)}</FieldLabel>
      {password ? (
        <div className="flex flex-col">
          <InputGroup className="h-11">
            <InputGroupInput
              {...inputProps}
              type={view.type}
              onKeyDown={readCapsLock}
              onKeyUp={readCapsLock}
              onBlur={() => setCapsLock(false)}
              className="h-full text-base md:text-base"
            />
            <InputGroupAddon align="inline-end">
              <InputGroupButton size="icon-sm" aria-label={t(view.label)} aria-controls={id} onClick={onToggle}>
                {shown ? <RiEyeOffLine aria-hidden="true" /> : <RiEyeLine aria-hidden="true" />}
              </InputGroupButton>
            </InputGroupAddon>
          </InputGroup>
          {/* The live region stays in the page, so a screen reader reads the
              warning when it comes. While empty, it takes no room. */}
          <p id={capsId} aria-live="polite" className="text-muted-foreground mt-2 text-sm empty:sr-only">
            {capsLock ? t("login.capsLock") : null}
          </p>
        </div>
      ) : (
        // The keyboard of letters, because a recovery code has them. No text of the form is prose, so no
        // spelling service gets it.
        <Input
          {...inputProps}
          type="text"
          inputMode="text"
          autoCapitalize="none"
          spellCheck={false}
          className="h-11 text-base md:text-base"
        />
      )}
      {field.help ? <FieldDescription id={helpId}>{t(field.help)}</FieldDescription> : null}
      {error ? (
        <FieldError id={errorId}>
          {error.title}
          {error.detail ? `: ${error.detail}` : null}
        </FieldError>
      ) : null}
    </Field>
  )
}
