import { RiAddLine, RiCloseLine } from "@remixicon/react"
import { useId } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Textarea } from "@/components/ui/textarea"
import { type FieldsProps, useRowFocus } from "@/features/zones/records/fields/parts"
import { textOf } from "@/lib/phrase"
import { type TxtForm, withSplit } from "@/features/zones/records/record-forms"

// The strings of a TXT record, one text box for each row. A row with more
// than 255 bytes offers "Split into strings of 255 bytes". After an add, a
// remove or a split, the focus goes to the text box of a row, so a keyboard
// user does not lose the place.
export function TxtFields({ form, errors, onChange }: FieldsProps<TxtForm>) {
  const { t } = useTranslation()
  const id = useId()
  const { strings } = form
  const focusRow = useRowFocus(id, strings)
  const setRow = (index: number, text: string) =>
    onChange({ ...form, strings: strings.map((old, at) => (at === index ? text : old)) })

  return (
    <div className="flex flex-col gap-4">
      {strings.map((text, index) => {
        const number = index + 1
        const rowId = `${id}-${index}`
        const found = errors[`strings.${index}`]
        const described = [`${id}-help`, found ? `${rowId}-error` : null].filter(Boolean).join(" ")
        return (
          <div key={index} role="group" aria-labelledby={`${rowId}-label`} className="flex flex-col gap-2">
            {/* The remove button and the split button sit outside the field,
                so they keep their own color when the field has an error. */}
            <div className="flex items-start gap-2">
              <Field data-invalid={found ? true : undefined} className="min-w-0 flex-1">
                <FieldLabel id={`${rowId}-label`} htmlFor={rowId}>
                  {t("zones.fields.string", { number })}
                </FieldLabel>
                <Textarea
                  id={rowId}
                  data-record-field={`form.strings.${index}`}
                  value={text}
                  // The fields hold no line end. Enter adds the record, as in
                  // the other fields, and a key pasted over several lines
                  // becomes one string.
                  onChange={(event) => setRow(index, event.target.value.replace(/[\r\n]/g, ""))}
                  onKeyDown={(event) => {
                    if (event.key !== "Enter" || event.nativeEvent.isComposing) return
                    event.preventDefault()
                    event.currentTarget.form?.requestSubmit()
                  }}
                  rows={1}
                  autoComplete="off"
                  spellCheck={false}
                  className="min-h-9 font-mono wrap-anywhere"
                  aria-invalid={found ? true : undefined}
                  aria-describedby={described}
                />
                {/* The help is the same for each row, so it shows once. */}
                {index === 0 ? (
                  <FieldDescription id={`${id}-help`}>{t("zones.fields.stringHelp")}</FieldDescription>
                ) : null}
                {found ? <FieldError id={`${rowId}-error`}>{textOf(found, t)}</FieldError> : null}
              </Field>
              {strings.length > 1 ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="mt-5.5"
                  aria-label={t("zones.fields.removeString", { number })}
                  onClick={() => {
                    focusRow(Math.min(index, strings.length - 2))
                    onChange({ ...form, strings: strings.filter((_, at) => at !== index) })
                  }}
                >
                  <RiCloseLine aria-hidden />
                </Button>
              ) : null}
            </div>
            {found?.key === "zones.fields.stringLong" ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="self-start"
                onClick={() => {
                  focusRow(index)
                  onChange(withSplit(form, index))
                }}
              >
                {t("zones.fields.split")}
              </Button>
            ) : null}
          </div>
        )
      })}
      <Button
        type="button"
        variant="outline"
        className="self-start"
        onClick={() => {
          focusRow(strings.length)
          onChange({ ...form, strings: [...strings, ""] })
        }}
      >
        <RiAddLine aria-hidden data-icon="inline-start" />
        {t("zones.fields.addString")}
      </Button>
    </div>
  )
}
