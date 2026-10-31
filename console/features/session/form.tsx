"use client"

import { RiLoader4Line } from "@remixicon/react"
import { type FormEvent, useEffect, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { Failure } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import type { Result } from "@/lib/api/client"
import { type Problem, SUPERSEDED_PROBLEM_TYPE } from "@/lib/api/problem"
import { stopSessionCalls } from "@/lib/api/session"
import { type Message, problemMessage } from "@/lib/feedback/problem-message"
import { latest } from "@/lib/latest"

export type FieldSpec<Name extends string> = {
  name: Name
  // The i18next keys of the name and the help text of the field.
  label: string
  help?: string
  type?: "text" | "password"
  autoComplete: string
}

type SessionFormProps<Name extends string> = {
  fields: readonly FieldSpec<Name>[]
  // The i18next key of the button.
  submit: string
  // Gets the value of each field by its name, so the page builds its body
  // with the right types.
  send: (value: (name: Name) => string) => Promise<Result<unknown>>
  // Runs after the server accepts the form.
  onDone: () => void
}

// The one-column form of the login and setup pages. While the server
// works, the button is busy and the fields do not change. A refusal shows
// the problem of the server under the refused field, or above the form. The
// form keeps what the user typed, except the passwords. An answer that comes
// after the page closed, or after a newer login or setup, changes nothing
// and opens no page. When the page closes, it stops the running request.
export function SessionForm<Name extends string>({ fields, submit, send, onDone }: SessionFormProps<Name>) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState<Problem | null>(null)
  const [submits] = useState(latest)
  // When the page closes, the running request stops, so the browser drops
  // its answer and its cookie.
  useEffect(
    () => () => {
      submits.stop()
      stopSessionCalls()
    },
    [submits],
  )
  // The field that the server refused, when the problem names one of the
  // form in setting. Otherwise the problem shows above the fields.
  const refused = fields.find((field) => field.name === problem?.setting)?.name

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    const value = (name: Name) => String(data.get(name) ?? "")
    const isNewest = submits.start()
    setBusy(true)
    setProblem(null)
    let answer: Result<unknown>
    try {
      answer = await send(value)
    } finally {
      if (isNewest()) setBusy(false)
    }
    if (!isNewest() || (!answer.ok && answer.problem.type === SUPERSEDED_PROBLEM_TYPE)) return
    if (answer.ok) {
      onDone()
      return
    }
    setProblem(answer.problem)
    for (const input of form.querySelectorAll<HTMLInputElement>("input[type=password]")) input.value = ""
  }

  return (
    <form onSubmit={onSubmit} className="flex flex-col gap-6">
      {problem && !refused ? <Failure problem={problem} /> : null}
      <fieldset disabled={busy} className="flex flex-col gap-5">
        {fields.map((field) => (
          <TextField
            key={field.name}
            field={field}
            error={problem && refused === field.name ? problemMessage(problem, t) : undefined}
          />
        ))}
        <Button type="submit" aria-busy={busy} className="self-start">
          {busy ? <RiLoader4Line aria-hidden="true" className="animate-spin" /> : null}
          {t(submit)}
        </Button>
      </fieldset>
    </form>
  )
}

function TextField<Name extends string>({ field, error }: { field: FieldSpec<Name>; error?: Message }) {
  const { t } = useTranslation()
  const id = useId()
  const helpId = `${id}-help`
  const errorId = `${id}-error`
  const describedBy = [field.help ? helpId : "", error ? errorId : ""].filter(Boolean).join(" ")
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{t(field.label)}</FieldLabel>
      <Input
        id={id}
        name={field.name}
        type={field.type ?? "text"}
        autoComplete={field.autoComplete}
        required
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy || undefined}
      />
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
