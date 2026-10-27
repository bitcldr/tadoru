"use client"

import { useTranslation } from "react-i18next"

import {
  type FieldsProps,
  type FormOf,
  RecordInput,
  useFieldError,
  useNameWords,
} from "@/components/zones/fields/parts"

type RpFieldsProps = FieldsProps<FormOf<"RP">> & { apex: string }

// The fields of RP: the mailbox and the name of its TXT record. A mailbox
// with an @ gets no note of the name.
export function RpFields({ form, apex, errors, onChange }: RpFieldsProps) {
  const { t } = useTranslation()
  const error = useFieldError(errors)
  const { nameHelp, hintOf } = useNameWords(apex)
  return (
    <>
      <RecordInput
        field="form.mailbox"
        label={t("zones.fields.mailbox")}
        help={nameHelp(t("zones.fields.mailboxHelp"))}
        hint={form.mailbox.includes("@") ? null : hintOf(form.mailbox)}
        value={form.mailbox}
        onChange={(mailbox) => onChange({ ...form, mailbox })}
        error={error("mailbox")}
      />
      <RecordInput
        field="form.textName"
        label={t("zones.fields.textName")}
        help={nameHelp(t("zones.fields.textNameHelp"))}
        hint={hintOf(form.textName)}
        value={form.textName}
        onChange={(textName) => onChange({ ...form, textName })}
        error={error("textName")}
      />
    </>
  )
}
