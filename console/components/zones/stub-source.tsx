"use client"

import { useId } from "react"
import { useTranslation } from "react-i18next"

import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import { Textarea } from "@/components/ui/textarea"

type StubSourceProps = {
  primaries: string
  onPrimaries: (primaries: string) => void
}

// The fields of a new stub. Source is plain text until the stub can list its
// servers, because it has one value yet. The primaries are one address on each
// line.
export function StubSource({ primaries, onPrimaries }: StubSourceProps) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <>
      <Field>
        <p className="text-sm leading-snug font-medium">{t("zones.stub.source")}</p>
        <p>{t("zones.stub.learned")}</p>
        <FieldDescription>{t("zones.stub.learnedHelp")}</FieldDescription>
      </Field>
      <Field>
        <FieldLabel htmlFor={id}>{t("zones.stub.primaries")}</FieldLabel>
        <Textarea
          id={id}
          value={primaries}
          onChange={(event) => onPrimaries(event.target.value)}
          rows={3}
          spellCheck={false}
          autoComplete="off"
          className="font-mono"
          aria-describedby={`${id}-help`}
        />
        <FieldDescription id={`${id}-help`}>{t("zones.stub.primariesHelp")}</FieldDescription>
      </Field>
      <p className="text-muted-foreground text-sm">{t("zones.stub.defaults")}</p>
    </>
  )
}
