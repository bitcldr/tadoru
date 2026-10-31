"use client"

import { type ChangeEvent, type RefObject, useEffect, useId, useRef } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import { type FileError, fileSize } from "@/features/zones/import"

type ZoneFileFieldProps = {
  file: File | null
  // The refusal to show under the field, or null.
  error: FileError | null
  // Counts the refusals, so the same error twice moves the focus twice.
  attempt: number
  onChange: (file: File) => void
  buttonRef?: RefObject<HTMLButtonElement | null>
}

// The field of a zone file: a button that opens a hidden file input, the
// name and size of the chosen file, and the error. The input has no `accept`
// filter, because zone files have many names. Each error is a line with
// role="alert", and the focus moves to the button.
export function ZoneFileField({ file, error, attempt, onChange, buttonRef }: ZoneFileFieldProps) {
  const { t, i18n } = useTranslation()
  const id = useId()
  const input = useRef<HTMLInputElement>(null)
  const own = useRef<HTMLButtonElement>(null)
  const button = buttonRef ?? own

  useEffect(() => {
    if (attempt > 0 && error !== null) button.current?.focus()
  }, [error, attempt, button])

  function onPick(event: ChangeEvent<HTMLInputElement>) {
    const picked = event.target.files?.[0]
    // Clear the input, so the same file can be chosen again after a fix.
    event.target.value = ""
    if (picked) onChange(picked)
  }

  const values = file
    ? { file: file.name, size: fileSize(file.size, i18n.language, error === "tooLarge" ? "up" : "nearest") }
    : null
  const describedBy = [values ? `${id}-chosen` : null, `${id}-help`, error ? `${id}-error` : null]
    .filter(Boolean)
    .join(" ")
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel id={`${id}-label`}>{t("zones.file.label")}</FieldLabel>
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
          {t("zones.file.choose")}
        </Button>
        <input ref={input} type="file" tabIndex={-1} aria-hidden="true" className="sr-only" onChange={onPick} />
        {values ? (
          <span id={`${id}-chosen`} className="font-mono text-sm break-all">
            {t("zones.file.chosen", values)}
          </span>
        ) : null}
      </div>
      <FieldDescription id={`${id}-help`}>{t("zones.file.help")}</FieldDescription>
      {error ? (
        <p id={`${id}-error`} role="alert" className="text-crimson text-sm font-medium">
          {t(`zones.file.${error}`, values ?? {})}
        </p>
      ) : null}
    </Field>
  )
}
