"use client"

import { useTranslation } from "react-i18next"

import {
  type FieldsProps,
  type FormOf,
  RecordInput,
  useFieldError,
  useNameWords,
} from "@/components/zones/fields/parts"

type NaptrFieldsProps = FieldsProps<FormOf<"NAPTR">> & { apex: string }

// The fields of NAPTR: the order, the preference, the flags, the service,
// the regular expression and the replacement.
export function NaptrFields({ form, apex, errors, onChange }: NaptrFieldsProps) {
  const { t } = useTranslation()
  const error = useFieldError(errors)
  const { nameHelp, hintOf } = useNameWords(apex)
  return (
    <>
      <RecordInput
        field="form.order"
        label={t("zones.fields.order")}
        help={t("zones.fields.orderHelp")}
        value={form.order}
        onChange={(order) => onChange({ ...form, order })}
        error={error("order")}
        numeric
      />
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
        field="form.flags"
        label={t("zones.fields.flags")}
        help={t("zones.fields.flagsHelp")}
        value={form.flags}
        onChange={(flags) => onChange({ ...form, flags })}
        error={error("flags")}
      />
      <RecordInput
        field="form.service"
        label={t("zones.fields.service")}
        value={form.service}
        onChange={(service) => onChange({ ...form, service })}
        error={error("service")}
      />
      <RecordInput
        field="form.regexp"
        label={t("zones.fields.regexp")}
        value={form.regexp}
        onChange={(regexp) => onChange({ ...form, regexp })}
        error={error("regexp")}
      />
      <RecordInput
        field="form.replacement"
        label={t("zones.fields.replacement")}
        help={nameHelp(t("zones.fields.replacementHelp"))}
        hint={hintOf(form.replacement)}
        value={form.replacement}
        onChange={(replacement) => onChange({ ...form, replacement })}
        error={error("replacement")}
      />
    </>
  )
}
