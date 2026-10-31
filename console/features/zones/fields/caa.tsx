"use client"

import { useId } from "react"
import { useTranslation } from "react-i18next"

import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldContent, FieldDescription, FieldLabel } from "@/components/ui/field"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { type FieldsProps, type FormOf, RecordInput, useFieldError } from "@/features/zones/fields/parts"
import { CAA_TAGS } from "@/features/zones/record-forms"

// The name and the help of the value of each tag of CAA.
const CAA_VALUE = {
  issue: ["zones.fields.authority", "zones.fields.authorityHelp"],
  issuewild: ["zones.fields.authority", "zones.fields.authorityHelp"],
  issuemail: ["zones.fields.authority", "zones.fields.authorityHelp"],
  iodef: ["zones.fields.report", "zones.fields.reportHelp"],
  other: ["zones.fields.value", null],
} as const

// The words of each tag in the select of CAA.
const CAA_TAG_WORDS = {
  issue: "zones.fields.tagIssue",
  issuewild: "zones.fields.tagIssuewild",
  iodef: "zones.fields.tagIodef",
  issuemail: "zones.fields.tagIssuemail",
  other: "zones.fields.tagOther",
} as const

// The fields of CAA: "Critical", the tag, the name of another tag, and the
// value, whose name and help follow the tag.
export function CaaFields({ form, errors, onChange }: FieldsProps<FormOf<"CAA">>) {
  const { t } = useTranslation()
  const id = useId()
  const error = useFieldError(errors)
  const [valueLabel, valueHelp] = CAA_VALUE[form.tag]
  return (
    <>
      <Field orientation="horizontal">
        <Checkbox
          id={`${id}-critical`}
          data-record-field="form.critical"
          checked={form.critical}
          onCheckedChange={(critical) => onChange({ ...form, critical: critical === true })}
          aria-describedby={`${id}-critical-help`}
        />
        <FieldContent>
          <FieldLabel htmlFor={`${id}-critical`}>{t("zones.fields.critical")}</FieldLabel>
          <FieldDescription id={`${id}-critical-help`}>{t("zones.fields.criticalHelp")}</FieldDescription>
        </FieldContent>
      </Field>
      <Field>
        <FieldLabel htmlFor={`${id}-tag`}>{t("zones.fields.tag")}</FieldLabel>
        <NativeSelect
          id={`${id}-tag`}
          data-record-field="form.tag"
          value={form.tag}
          onChange={(event) => {
            const tag = CAA_TAGS.find((name) => name === event.target.value)
            if (tag !== undefined) onChange({ ...form, tag })
          }}
          className="w-full"
        >
          {CAA_TAGS.map((tag) => (
            <NativeSelectOption key={tag} value={tag}>
              {t(CAA_TAG_WORDS[tag])}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      </Field>
      {form.tag === "other" ? (
        <RecordInput
          field="form.tagName"
          label={t("zones.fields.tagName")}
          value={form.tagName}
          onChange={(tagName) => onChange({ ...form, tagName })}
          error={error("tagName")}
        />
      ) : null}
      <RecordInput
        field="form.value"
        label={t(valueLabel)}
        help={valueHelp === null ? null : t(valueHelp)}
        value={form.value}
        onChange={(value) => onChange({ ...form, value })}
        error={error("value")}
      />
    </>
  )
}
