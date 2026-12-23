import type { ReactNode } from "react"

import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"

type RowProps = {
  id: string
  label: string
  help?: string
  // One more line under the help, such as the default of a number.
  note?: string
  error?: string
  // Another field rules this one out, so its input is disabled and its label dims.
  disabled?: boolean
  children: ReactNode
}

// One input of the form of a source: its label, the input, its help, its
// note and its error. The form of a source and the fields of an upload use it.
export function Row({ id, label, help, note, error, disabled = false, children }: RowProps) {
  return (
    <Field data-disabled={disabled || undefined} data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      {children}
      {help ? <FieldDescription id={`${id}-help`}>{help}</FieldDescription> : null}
      {note ? <FieldDescription id={`${id}-note`}>{note}</FieldDescription> : null}
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </Field>
  )
}
