import { useId } from "react"
import { useTranslation } from "react-i18next"

import { Field, FieldContent, FieldDescription, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { SERIAL_CHOICES, type SerialChoice } from "@/features/zones/add"

type SchemeChoiceProps = {
  value: SerialChoice
  onChange: (value: SerialChoice) => void
}

// The serial scheme of a new primary, with one line under each choice that
// says what it does. The first choice sends no `serial`, so the zone takes the
// scheme of the DNS settings. A scheme word is the word of zone.toml, so it is
// in the mono type.
export function SchemeChoice({ value, onChange }: SchemeChoiceProps) {
  const { t } = useTranslation()
  const base = useId()
  return (
    <FieldSet>
      <FieldLegend id={`${base}-legend`} variant="label">
        {t("zones.serialScheme")}
      </FieldLegend>
      <FieldDescription id={`${base}-help`}>{t("zones.serialSchemeHelp")}</FieldDescription>
      <RadioGroup
        aria-labelledby={`${base}-legend`}
        aria-describedby={`${base}-help`}
        value={value}
        onValueChange={(next) => onChange(SERIAL_CHOICES.find((choice) => choice === next) ?? "default")}
        className="gap-3"
      >
        {SERIAL_CHOICES.map((choice) => (
          <Field key={choice} orientation="horizontal">
            <RadioGroupItem value={choice} id={`${base}-${choice}`} aria-describedby={`${base}-${choice}-info`} />
            <FieldContent>
              <FieldLabel htmlFor={`${base}-${choice}`} className={choice === "default" ? undefined : "font-mono"}>
                {t(`zones.schemeWord.${choice}`)}
              </FieldLabel>
              <FieldDescription id={`${base}-${choice}-info`}>{t(`zones.schemeInfo.${choice}`)}</FieldDescription>
            </FieldContent>
          </Field>
        ))}
      </RadioGroup>
    </FieldSet>
  )
}
