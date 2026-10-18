"use client"

import { useId } from "react"
import { useTranslation } from "react-i18next"

import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import type { Problem } from "@/lib/api/problem"
import { rolePhrase } from "@/lib/accounts/view"
import { problemMessage } from "@/lib/feedback/problem-message"
import type { Phrase } from "@/lib/phrase"

type TextFieldProps = {
  // The i18next keys of the label and the help.
  label: string
  help?: string
  value: string
  onChange: (value: string) => void
  type?: "text" | "password"
  autoComplete: string
  required?: boolean
  // The problem of the field, under it: a check of the console, or the
  // words of the server as they come.
  error?: Phrase | string | null
}

// One field of an account dialog: the label, the input, the help and the
// problem of the field. The value lives in the state of the dialog only.
export function TextField({
  label,
  help,
  value,
  onChange,
  type = "text",
  autoComplete,
  required = false,
  error,
}: TextFieldProps) {
  const { t } = useTranslation()
  const id = useId()
  const helpId = `${id}-help`
  const errorId = `${id}-error`
  const describedBy = [help ? helpId : "", error ? errorId : ""].filter(Boolean).join(" ")
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{t(label)}</FieldLabel>
      <Input
        id={id}
        type={type}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        autoComplete={autoComplete}
        required={required}
        spellCheck={false}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy || undefined}
      />
      {help ? <FieldDescription id={helpId}>{t(help)}</FieldDescription> : null}
      {error ? (
        <FieldError id={errorId}>{typeof error === "string" ? error : t(error.key, error.values)}</FieldError>
      ) : null}
    </Field>
  )
}

// The role of an account, as a select of the roles of roleChoices.
export function RoleField({
  value,
  choices,
  onChange,
}: {
  value: string
  choices: string[]
  onChange: (value: string) => void
}) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <Field>
      <FieldLabel htmlFor={id}>{t("accounts.role")}</FieldLabel>
      <NativeSelect id={id} className="w-full" value={value} onChange={(event) => onChange(event.target.value)}>
        {choices.map((role) => {
          const word = rolePhrase(role)
          return (
            <NativeSelectOption key={role} value={role}>
              {t(word.key, word.values)}
            </NativeSelectOption>
          )
        })}
      </NativeSelect>
    </Field>
  )
}

// The refusal of the server, at the top of a dialog, in the words of the
// server. The dialog keeps its values, so the user can fix them.
export function DialogProblem({ problem }: { problem: Problem | null }) {
  const { t } = useTranslation()
  if (problem === null) return null
  const { title, detail } = problemMessage(problem, t)
  return (
    <div role="alert" className="flex flex-col gap-1 text-sm">
      <p className="text-crimson font-medium">{title}</p>
      {detail ? <p className="text-muted-foreground break-words">{detail}</p> : null}
    </div>
  )
}
