"use client"

import { useTranslation } from "react-i18next"

import { type FieldsProps, type FormOf, RecordInput, useFieldError } from "@/components/zones/fields/parts"

// The field of A and AAAA: the address.
export function AddressFields({ form, errors, onChange }: FieldsProps<FormOf<"A" | "AAAA">>) {
  const { t } = useTranslation()
  const error = useFieldError(errors)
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
}
