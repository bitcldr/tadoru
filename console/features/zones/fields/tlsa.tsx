"use client"

import { useTranslation } from "react-i18next"

import { type FieldsProps, type FormOf, HexInput, RecordSelect, useFieldError } from "@/features/zones/fields/parts"
import { TLSA_MATCHING, TLSA_SELECTORS, TLSA_USAGES } from "@/features/zones/record-forms"

// The fields of TLSA: the certificate usage, the selector and the matching
// type, each a select of its registry, and the certificate data in hex.
export function TlsaFields({ form, errors, onChange }: FieldsProps<FormOf<"TLSA">>) {
  const { t } = useTranslation()
  const error = useFieldError(errors)
  return (
    <>
      <RecordSelect
        field="form.usage"
        label={t("zones.fields.usage")}
        choices={TLSA_USAGES}
        value={form.usage}
        onChange={(usage) => onChange({ ...form, usage })}
        error={null}
      />
      <RecordSelect
        field="form.selector"
        label={t("zones.fields.selector")}
        choices={TLSA_SELECTORS}
        value={form.selector}
        onChange={(selector) => onChange({ ...form, selector })}
        error={null}
      />
      <RecordSelect
        field="form.matching"
        label={t("zones.fields.matching")}
        choices={TLSA_MATCHING}
        value={form.matching}
        onChange={(matching) => onChange({ ...form, matching })}
        error={null}
      />
      <HexInput
        field="form.association"
        label={t("zones.fields.association")}
        help={t("zones.fields.associationHelp")}
        value={form.association}
        onChange={(association) => onChange({ ...form, association })}
        error={error("association")}
      />
    </>
  )
}
