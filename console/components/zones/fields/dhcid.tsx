"use client"

import { useTranslation } from "react-i18next"

import { type FieldsProps, type FormOf, HexInput, useFieldError } from "@/components/zones/fields/parts"

// The field of DHCID: the identity in base64.
export function DhcidFields({ form, errors, onChange }: FieldsProps<FormOf<"DHCID">>) {
  const { t } = useTranslation()
  const error = useFieldError(errors)
  return (
    <HexInput
      field="form.identity"
      label={t("zones.fields.dhcid")}
      help={t("zones.fields.dhcidHelp")}
      value={form.identity}
      onChange={(identity) => onChange({ ...form, identity })}
      error={error("identity")}
    />
  )
}
