"use client"

import { useTranslation } from "react-i18next"

import {
  type FieldsProps,
  type FormOf,
  PriorityWeight,
  RecordInput,
  useFieldError,
  useNameWords,
} from "@/components/zones/fields/parts"

type SrvFieldsProps = FieldsProps<FormOf<"SRV">> & { apex: string }

// The fields of SRV: the priority, the weight, the port and the target.
export function SrvFields({ form, apex, errors, onChange }: SrvFieldsProps) {
  const { t } = useTranslation()
  const error = useFieldError(errors)
  const { nameHelp, hintOf } = useNameWords(apex)
  return (
    <>
      <PriorityWeight form={form} errors={errors} onChange={onChange} />
      <RecordInput
        field="form.port"
        label={t("zones.fields.port")}
        value={form.port}
        onChange={(port) => onChange({ ...form, port })}
        error={error("port")}
        numeric
      />
      <RecordInput
        field="form.target"
        label={t("zones.fields.target")}
        help={nameHelp(t("zones.fields.srvTargetHelp"))}
        hint={hintOf(form.target)}
        value={form.target}
        onChange={(target) => onChange({ ...form, target })}
        error={error("target")}
      />
    </>
  )
}
