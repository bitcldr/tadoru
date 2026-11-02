// The pieces that the fields of more than one record type share: the text
// boxes, the select of a registry, and the hooks of errors, names and rows.
import { type ReactNode, useEffect, useId, useRef } from "react"
import { useTranslation } from "react-i18next"

import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Textarea } from "@/components/ui/textarea"
import { textOf } from "@/lib/phrase"
import type { Choice, FormErrors, RecordForm } from "@/features/zones/record-forms"
import { nameHint } from "@/features/zones/records-draft"
import { withoutFinalDot } from "@/features/zones/view"

// The form of one record type, such as `FormOf<"A" | "AAAA">`.
export type FormOf<T extends RecordForm["type"]> = Extract<RecordForm, { type: T }>

// The props of the fields of one record type. The types with a name in the
// data also take the apex of the zone.
export type FieldsProps<F> = {
  form: F
  errors: FormErrors
  onChange: (form: F) => void
}

// The text of the error of a field, or null.
export function useFieldError(errors: FormErrors): (field: string) => string | null {
  const { t } = useTranslation()
  return (field) => {
    const found = errors[field]
    return found ? textOf(found, t) : null
  }
}

// The help and the note of a name in the data. The help ends with the rule
// of a name with no final dot. The note says the name that the server would
// get.
export function useNameWords(apex: string) {
  const { t } = useTranslation()
  return {
    nameHelp: (help: string) => `${help} ${t("zones.fields.dataNameHelp", { zone: withoutFinalDot(apex) })}`,
    hintOf: (name: string) => {
      const hint = nameHint(name, apex)
      return hint ? t(hint.key, hint.values) : null
    },
  }
}

// Moves the focus to the text box of a row after the rows change. Call the
// function that it gives before an add, a remove or a split, so a keyboard
// user does not lose the place. The text box of a row has the id
// `${id}-${row}`.
export function useRowFocus(id: string, rows: unknown): (row: number) => void {
  const focusRow = useRef<number | null>(null)
  useEffect(() => {
    if (focusRow.current === null) return
    document.getElementById(`${id}-${focusRow.current}`)?.focus()
    focusRow.current = null
  }, [rows, id])
  return (row) => {
    focusRow.current = row
  }
}

// The priority and the weight, the first two fields of SRV and URI.
export function PriorityWeight<F extends FormOf<"SRV" | "URI">>({ form, errors, onChange }: FieldsProps<F>) {
  const { t } = useTranslation()
  const error = useFieldError(errors)
  return (
    <>
      <RecordInput
        field="form.priority"
        label={t("zones.fields.priority")}
        help={t("zones.fields.preferenceHelp")}
        value={form.priority}
        onChange={(priority) => onChange({ ...form, priority })}
        error={error("priority")}
        numeric
      />
      <RecordInput
        field="form.weight"
        label={t("zones.fields.weight")}
        help={t("zones.fields.weightHelp")}
        value={form.weight}
        onChange={(weight) => onChange({ ...form, weight })}
        error={error("weight")}
        numeric
      />
    </>
  )
}

type RecordSelectProps = {
  field: string
  label: string
  choices: Choice[]
  value: string
  onChange: (value: string) => void
  error: string | null
}

// A native select of the numbers of a registry, each shown with its name,
// such as ECDSAP256SHA256 (13). While no value is picked, it shows
// "Pick one".
export function RecordSelect({ field, label, choices, value, onChange, error }: RecordSelectProps) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <NativeSelect
        id={id}
        data-record-field={field}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        className="w-full"
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : undefined}
      >
        {value === "" ? <NativeSelectOption value="">{t("zones.fields.pick")}</NativeSelectOption> : null}
        {choices.map((choice) => (
          <NativeSelectOption key={choice.value} value={choice.value}>
            {`${choice.name} (${choice.value})`}
          </NativeSelectOption>
        ))}
      </NativeSelect>
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </Field>
  )
}

type HexInputProps = Omit<RecordInputProps, "hint" | "numeric"> & {
  help: string
  // A short phrase of what the console makes from the text, such as the data
  // of PEM text. The element stays mounted, so a screen reader reads each
  // new phrase.
  status?: ReactNode
  // What the phrase is about, such as the hex, shown under it. It is not
  // live, so a screen reader does not read a long value on each change.
  result?: ReactNode
}

// A text box of hex or base64. It wraps a long value rather than scroll the
// dialog sideways. Pasted text can hold line ends, which the line leaves out.
export function HexInput({ field, label, help, value, onChange, error, status, result }: HexInputProps) {
  const id = useId()
  const described = [`${id}-help`, status === undefined ? null : `${id}-status`, error ? `${id}-error` : null]
    .filter(Boolean)
    .join(" ")
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Textarea
        id={id}
        data-record-field={field}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        // Enter adds the record, as in the other fields. A line end in
        // pasted text stays, and the line leaves it out.
        onKeyDown={(event) => {
          if (event.key !== "Enter" || event.nativeEvent.isComposing) return
          event.preventDefault()
          event.currentTarget.form?.requestSubmit()
        }}
        rows={2}
        autoComplete="off"
        autoCapitalize="off"
        autoCorrect="off"
        spellCheck={false}
        className="min-h-9 font-mono wrap-anywhere"
        aria-invalid={error ? true : undefined}
        aria-describedby={described}
      />
      <FieldDescription id={`${id}-help`}>{help}</FieldDescription>
      {status === undefined ? null : (
        <div id={`${id}-status`} aria-live="polite" className="flex flex-col gap-1 text-sm empty:sr-only">
          {status}
        </div>
      )}
      {result}
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </Field>
  )
}

type RecordInputProps = {
  // The mark that the focus of an error finds, such as `ttl` or `form.target`.
  field: string
  label: string
  help?: ReactNode
  value: string
  onChange: (value: string) => void
  error: string | null
  // A note under the help, such as the name that the server would get.
  hint?: string | null
  // A narrow field of digits.
  numeric?: boolean
}

// A field in the mono face, because names and record data use it: its name,
// its help, a note, and its error, in that order.
export function RecordInput({
  field,
  label,
  help = null,
  value,
  onChange,
  error,
  hint = null,
  numeric = false,
}: RecordInputProps) {
  const id = useId()
  const described = [help === null ? null : `${id}-help`, hint ? `${id}-hint` : null, error ? `${id}-error` : null]
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Input
        id={id}
        data-record-field={field}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        inputMode={numeric ? "numeric" : undefined}
        autoComplete="off"
        spellCheck={false}
        className={numeric ? "max-w-32 font-mono" : "font-mono"}
        aria-invalid={error ? true : undefined}
        aria-describedby={described.filter(Boolean).join(" ") || undefined}
      />
      {help === null ? null : <FieldDescription id={`${id}-help`}>{help}</FieldDescription>}
      {/* The status stays mounted, so a screen reader reads each new note. */}
      <p id={`${id}-hint`} role="status" className="text-ochre text-sm font-medium empty:sr-only">
        {hint}
      </p>
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </Field>
  )
}
