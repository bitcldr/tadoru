"use client"

import { useTranslation } from "react-i18next"

import {
  type FieldsProps,
  type FormOf,
  RecordInput,
  useFieldError,
  useNameWords,
} from "@/components/zones/fields/parts"

type NameFieldsProps = FieldsProps<FormOf<"CNAME" | "DNAME" | "PTR" | "NS">> & { apex: string }

// The field of CNAME, DNAME, PTR and NS: one name. Only its label and its
// help change with the type.
export function NameFields({ form, apex, errors, onChange }: NameFieldsProps) {
  const { t } = useTranslation()
  const error = useFieldError(errors)
  const { nameHelp, hintOf } = useNameWords(apex)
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
