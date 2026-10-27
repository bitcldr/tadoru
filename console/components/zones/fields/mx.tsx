"use client"

import { useTranslation } from "react-i18next"

import {
  type FieldsProps,
  type FormOf,
  RecordInput,
  useFieldError,
  useNameWords,
} from "@/components/zones/fields/parts"

type MxFieldsProps = FieldsProps<FormOf<"MX">> & { apex: string }

// The fields of MX: the preference and the mail server.
export function MxFields({ form, apex, errors, onChange }: MxFieldsProps) {
  const { t } = useTranslation()
  const error = useFieldError(errors)
  const { nameHelp, hintOf } = useNameWords(apex)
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
}
