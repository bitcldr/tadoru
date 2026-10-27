"use client"

import { useTranslation } from "react-i18next"

import { type FieldsProps, type FormOf, RecordInput, useFieldError } from "@/components/zones/fields/parts"

// The fields of HINFO: the hardware and the system.
export function HinfoFields({ form, errors, onChange }: FieldsProps<FormOf<"HINFO">>) {
  const { t } = useTranslation()
  const error = useFieldError(errors)
  return (
    <>
      <RecordInput
        field="form.hardware"
        label={t("zones.fields.hardware")}
        value={form.hardware}
        onChange={(hardware) => onChange({ ...form, hardware })}
        error={error("hardware")}
      />
      <RecordInput
        field="form.system"
        label={t("zones.fields.system")}
        value={form.system}
        onChange={(system) => onChange({ ...form, system })}
        error={error("system")}
      />
    </>
  )
}
