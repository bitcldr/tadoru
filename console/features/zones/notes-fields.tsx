import { useId, useRef } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { textOf } from "@/lib/phrase"
import { expiryFromText, expiryValue, type NoteErrors, type NoteFields, type Notes } from "@/features/zones/notes"

type NotesFieldsProps = {
  // The notes of the record in the read. A new record has none.
  read: Notes
  fields: NoteFields
  onChange: (fields: NoteFields) => void
  errors: NoteErrors
  // The change sends each value of the new line: an add, or an edit of data.
  full: boolean
  // The clock of the browser, in seconds since 1970.
  now: number
  // The zone takes expiry times (`record_expiry`), so the dialog offers the
  // field. Elsewhere the read gives no time, and there is nothing to show.
  expiry: boolean
}

// The comment of a record and, in a zone with `record_expiry`, its expiry
// time, in the record dialog (docs/06-serve/05-replace-and-notes.md, "The
// comment and the expiry time in the dialogs"). The comment is the words of a
// person, so it uses the interface face. The expiry time is a native input of
// the type datetime-local, in the local time of the browser, to the minute.
// "Clear the expiry time" empties it. An edit of data carries the time to the
// new record, and a time in the past stops "Add to changes" until the user
// picks a later one or clears it.
export function NotesFields({ read, fields, onChange, errors, full, now, expiry }: NotesFieldsProps) {
  const { t } = useTranslation()
  const id = useId()
  const value = expiryValue(read, fields.expiry)
  const input = useRef<HTMLInputElement>(null)
  // A half-typed field holds a value of "" for the browser. Its clear empties
  // the input, and the focus stays on the field, because the button goes
  // (review RN7-A-006).
  const clear = () => {
    if (input.current) input.current.value = ""
    onChange({ ...fields, expiry: expiryFromText(read, "") })
    input.current?.focus()
  }
  const past = full && fields.expiry.kind === "keep" && read.expiresAt !== null && read.expiresAt <= now
  const expiryError = errors.expiry ? textOf(errors.expiry, t) : past ? t("zones.notes.carryPast") : null
  return (
    <>
      <Field data-invalid={errors.comment ? true : undefined}>
        <FieldLabel htmlFor={`${id}-comment`}>{t("zones.notes.comment")}</FieldLabel>
        <Input
          id={`${id}-comment`}
          data-record-field="comment"
          value={fields.comment}
          onChange={(event) => onChange({ ...fields, comment: event.target.value })}
          autoComplete="off"
          aria-invalid={errors.comment ? true : undefined}
          aria-describedby={[`${id}-comment-help`, errors.comment ? `${id}-comment-error` : null]
            .filter(Boolean)
            .join(" ")}
        />
        <FieldDescription id={`${id}-comment-help`}>{t("zones.notes.commentHelp")}</FieldDescription>
        {errors.comment ? <FieldError id={`${id}-comment-error`}>{textOf(errors.comment, t)}</FieldError> : null}
      </Field>
      {expiry ? (
        <Field data-invalid={expiryError ? true : undefined}>
          <FieldLabel htmlFor={`${id}-expiry`}>{t("zones.notes.expiry")}</FieldLabel>
          <div className="flex flex-wrap items-center gap-2">
            <Input
              ref={input}
              id={`${id}-expiry`}
              type="datetime-local"
              data-record-field="expiry"
              value={value}
              onChange={(event) =>
                onChange({
                  ...fields,
                  expiry: expiryFromText(read, event.target.value, event.target.validity.badInput),
                })
              }
              className="w-auto font-mono tabular-nums"
              aria-invalid={expiryError ? true : undefined}
              aria-describedby={`${id}-expiry-help ${id}-expiry-error`}
            />
            {value === "" && fields.expiry.kind !== "set" ? null : (
              <Button type="button" variant="outline" size="sm" onClick={clear}>
                {t("zones.notes.clearExpiry")}
              </Button>
            )}
          </div>
          <FieldDescription id={`${id}-expiry-help`}>{t("zones.notes.expiryHelp")}</FieldDescription>
          {/* The status stays mounted, so a screen reader reads the line when it comes. */}
          <p id={`${id}-expiry-error`} role="status" className="text-crimson text-sm empty:sr-only">
            {expiryError}
          </p>
        </Field>
      ) : null}
    </>
  )
}
