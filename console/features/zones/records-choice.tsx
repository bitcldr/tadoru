"use client"

import { useId } from "react"
import { useTranslation } from "react-i18next"

import { FieldLegend, FieldSet } from "@/components/ui/field"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import type { RecordsSource } from "@/features/zones/add"

const CHOICES: { value: RecordsSource; label: string }[] = [
  { value: "defaults", label: "zones.fromDefaults" },
  { value: "file", label: "zones.fromFile" },
]

type RecordsChoiceProps = {
  value: RecordsSource
  onChange: (value: RecordsSource) => void
}

// Where the records of a new primary come from. The choice not taken keeps
// its fields, but the body leaves them out.
export function RecordsChoice({ value, onChange }: RecordsChoiceProps) {
  const { t } = useTranslation()
  const legend = useId()
  return (
    <FieldSet>
      <FieldLegend id={legend} variant="label">
        {t("zones.records")}
      </FieldLegend>
      <RadioGroup
        aria-labelledby={legend}
        value={value}
        onValueChange={(next) => onChange(next === "file" ? "file" : "defaults")}
        className="gap-2"
      >
        {CHOICES.map((choice) => (
          <Label key={choice.value} className="font-medium">
            <RadioGroupItem value={choice.value} />
            {t(choice.label)}
          </Label>
        ))}
      </RadioGroup>
    </FieldSet>
  )
}
