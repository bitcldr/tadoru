import { type ChangeEvent, type RefObject, useEffect, useId, useRef } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import { fileValues } from "@/lib/file-text"
import { errorKey, type Phrase, textOf } from "@/lib/phrase"

type FileFieldProps = {
  // The i18next keys of the label and the help.
  label: string
  help: string
  file: File | null
  // The bound of the server, so the size of a file over it rounds up.
  maxBytes: number
  // The refusal to show under the field, or null.
  error: Phrase | string | null
  // Counts the refusals, so the same error twice moves the focus twice.
  attempt: number
  onChange: (file: File) => void
  buttonRef?: RefObject<HTMLButtonElement | null>
}

// The field of a text file: a button that opens a hidden file input, the
// name and size of the chosen file, the help and the error. The caller gives
// the label, the help, the bound and the error. The zones use it, and the
// blocking lists will too (ADR-048.3). The input has no `accept` filter,
// because text files have many names. Each error is a line with
// role="alert", and the focus moves to the button.
export function FileField({ label, help, file, maxBytes, error, attempt, onChange, buttonRef }: FileFieldProps) {
  const { t, i18n } = useTranslation()
  const id = useId()
  const input = useRef<HTMLInputElement>(null)
  const own = useRef<HTMLButtonElement>(null)
  const button = buttonRef ?? own

  // The key of the error, not the error: a caller can give a new Phrase at
  // each render, and the focus must not come back on each one.
  const shown = errorKey(error)
  useEffect(() => {
    if (attempt > 0 && shown !== null) button.current?.focus()
  }, [shown, attempt, button])

  function onPick(event: ChangeEvent<HTMLInputElement>) {
    const picked = event.target.files?.[0]
    // Clear the input, so the same file can be chosen again after a fix.
    event.target.value = ""
    if (picked) onChange(picked)
  }

  const values = file ? fileValues(file, i18n.language, maxBytes) : null
  const describedBy = [values ? `${id}-chosen` : null, `${id}-help`, error ? `${id}-error` : null]
    .filter(Boolean)
    .join(" ")
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel id={`${id}-label`}>{t(label)}</FieldLabel>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Button
          id={`${id}-button`}
          ref={button}
          type="button"
          variant="outline"
          aria-labelledby={`${id}-label ${id}-button`}
          aria-describedby={describedBy}
          onClick={() => input.current?.click()}
        >
          {t("forms.file.choose")}
        </Button>
        <input ref={input} type="file" tabIndex={-1} aria-hidden="true" className="sr-only" onChange={onPick} />
        {values ? (
          <span id={`${id}-chosen`} className="font-mono text-sm break-all">
            {t("forms.file.chosen", values)}
          </span>
        ) : null}
      </div>
      <FieldDescription id={`${id}-help`}>{t(help)}</FieldDescription>
      {error ? (
        <p id={`${id}-error`} role="alert" className="text-crimson text-sm">
          {textOf(error, t)}
        </p>
      ) : null}
    </Field>
  )
}
