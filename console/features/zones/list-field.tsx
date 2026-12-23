import { useTranslation } from "react-i18next"

import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Textarea } from "@/components/ui/textarea"

// A text area with one entry on each line: its label, its help, a note, and
// the check of the console or the words of the server under it.
export function ListField({
  id,
  label,
  help,
  value,
  onChange,
  error,
  note = null,
  rows = 2,
}: {
  id: string
  label: string
  help: string
  value: string
  onChange: (value: string) => void
  error: string | null
  note?: string | null
  rows?: number
}) {
  const { t } = useTranslation()
  const describedBy = [`${id}-help`, note ? `${id}-note` : "", error ? `${id}-error` : ""].filter(Boolean).join(" ")
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{t(label)}</FieldLabel>
      <Textarea
        id={id}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        rows={rows}
        spellCheck={false}
        autoComplete="off"
        className="font-mono"
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy}
      />
      <FieldDescription id={`${id}-help`}>{t(help)}</FieldDescription>
      {note ? (
        <p id={`${id}-note`} className="text-muted-foreground text-sm">
          {note}
        </p>
      ) : null}
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </Field>
  )
}
