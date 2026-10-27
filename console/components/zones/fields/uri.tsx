"use client"

import { useTranslation } from "react-i18next"

import {
  type FieldsProps,
  type FormOf,
  PriorityWeight,
  RecordInput,
  useFieldError,
} from "@/components/zones/fields/parts"

// The fields of URI: the priority, the weight and the URI.
export function UriFields({ form, errors, onChange }: FieldsProps<FormOf<"URI">>) {
  const { t } = useTranslation()
  const error = useFieldError(errors)
  return (
    <>
      <PriorityWeight form={form} errors={errors} onChange={onChange} />
      <RecordInput
        field="form.uri"
        label={t("zones.fields.uri")}
        value={form.uri}
        onChange={(uri) => onChange({ ...form, uri })}
        error={error("uri")}
      />
    </>
  )
}
