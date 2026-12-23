import { useId } from "react"
import { useTranslation } from "react-i18next"

import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { type Phrase, textOf } from "@/lib/phrase"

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
  // For a dialog that moves the focus to the field after a refusal.
  inputRef?: React.Ref<HTMLInputElement>
  // For a form that finds the field by its element id.
  inputId?: string
}

// One field of a dialog form: the label, the input, the help and the problem
// of the field. The value lives in the state of the dialog only. The
// accounts and the zones use it.
export function TextField({
  label,
  help,
  value,
  onChange,
  type = "text",
  autoComplete,
  required = false,
  error,
  inputRef,
  inputId,
}: TextFieldProps) {
  const { t } = useTranslation()
  const ownId = useId()
  const id = inputId ?? ownId
  const helpId = `${id}-help`
  const errorId = `${id}-error`
  const describedBy = [help ? helpId : "", error ? errorId : ""].filter(Boolean).join(" ")
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{t(label)}</FieldLabel>
      <Input
        ref={inputRef}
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
      {error ? <FieldError id={errorId}>{textOf(error, t)}</FieldError> : null}
    </Field>
  )
}
