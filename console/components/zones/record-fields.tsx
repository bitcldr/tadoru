"use client"

import { type ReactNode, useId } from "react"
import { useTranslation } from "react-i18next"

import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { textOf } from "@/lib/phrase"
import type { FormErrors, RecordForm } from "@/lib/zones/record-forms"
import { nameHint } from "@/lib/zones/records-draft"
import { withoutFinalDot } from "@/lib/zones/view"

type RecordFormFieldsProps = {
  form: RecordForm
  apex: string
  errors: FormErrors
  onChange: (form: RecordForm) => void
}

// The fields of the data of one record type, in one column. Each field
// carries `data-record-field="form.<field>"`, so the dialog can move the
// focus to the first field with an error.
export function RecordFormFields({ form, apex, errors, onChange }: RecordFormFieldsProps) {
  const { t } = useTranslation()
  const error = (field: string) => {
    const found = errors[field]
    return found ? textOf(found, t) : null
  }
  // The help of a name in the data ends with the rule of a name with no
  // final dot.
  const nameHelp = (help: string) => `${help} ${t("zones.fields.dataNameHelp", { zone: withoutFinalDot(apex) })}`
  const hintOf = (name: string) => {
    const hint = nameHint(name, apex)
    return hint ? t(hint.key, hint.values) : null
  }
  switch (form.type) {
    case "A":
    case "AAAA":
      return (
        <RecordInput
          field="form.address"
          label={form.type === "A" ? t("zones.fields.ipv4") : t("zones.fields.ipv6")}
          help={form.type === "A" ? t("zones.fields.ipv4Help") : t("zones.fields.ipv6Help")}
          value={form.address}
          onChange={(address) => onChange({ ...form, address })}
          error={error("address")}
        />
      )
    case "MX":
      return (
        <>
          <RecordInput
            field="form.preference"
            label={t("zones.fields.preference")}
            help={t("zones.fields.preferenceHelp")}
            value={form.preference}
            onChange={(preference) => onChange({ ...form, preference })}
            error={error("preference")}
            numeric
          />
          <RecordInput
            field="form.exchange"
            label={t("zones.fields.mailServer")}
            help={nameHelp(t("zones.fields.mailServerHelp"))}
            hint={hintOf(form.exchange)}
            value={form.exchange}
            onChange={(exchange) => onChange({ ...form, exchange })}
            error={error("exchange")}
          />
        </>
      )
    default: {
      const label = form.type === "NS" ? t("zones.fields.nameServer") : t("zones.fields.target")
      const help = {
        CNAME: t("zones.fields.cnameHelp"),
        DNAME: t("zones.fields.dnameHelp"),
        PTR: t("zones.fields.ptrHelp"),
        NS: t("zones.fields.nameServerHelp"),
      }[form.type]
      return (
        <RecordInput
          field="form.target"
          label={label}
          help={nameHelp(help)}
          hint={hintOf(form.target)}
          value={form.target}
          onChange={(target) => onChange({ ...form, target })}
          error={error("target")}
        />
      )
    }
  }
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
