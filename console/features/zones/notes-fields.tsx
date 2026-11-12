import { useId } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { formatHourOfDate } from "@/lib/format"
import { textOf } from "@/lib/phrase"
import type { NoteErrors, NoteFields, Notes } from "@/features/zones/notes"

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
  // "Edit comment" of a row that is off: the comment alone, until the field of
  // an expiry time comes with task 7 (ADR-074 point 6).
  commentOnly?: boolean
}

// The comment of a record, and its expiry time where it has one, in the
// record dialog (docs/06-serve/05-replace-and-notes.md, "The comment and the
// expiry time in the dialogs"). The comment is the words of a person, so it
// uses the interface face. Until the field of an expiry time comes with the
// sweep, the time of the record shows as text, with "Clear the expiry time".
// An edit of data carries the time to the new record, and a time in the past
// stops "Add to changes" until the user clears it.
export function NotesFields({ read, fields, onChange, errors, full, now, commentOnly = false }: NotesFieldsProps) {
  const { t } = useTranslation()
  const id = useId()
  const cleared = fields.expiry.kind === "clear"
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
      {read.expiresAt === null || commentOnly ? null : (
        <div className="flex flex-col items-start gap-1 text-sm" data-record-field="expiry" tabIndex={-1}>
          <p className="text-muted-foreground">{t("zones.notes.expiry")}</p>
          <p className={cleared ? "text-muted-foreground" : "font-mono tabular-nums"}>
            {cleared ? t("zones.notes.noExpiry") : formatHourOfDate(read.expiresAt * 1000)}
          </p>
          {cleared ? null : (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => onChange({ ...fields, expiry: { kind: "clear" } })}
            >
              {t("zones.notes.clearExpiry")}
            </Button>
          )}
          {/* The status stays mounted, so a screen reader reads the line when it comes. */}
          <p role="status" className="text-crimson empty:sr-only">
            {expiryError}
          </p>
        </div>
      )}
    </>
  )
}
