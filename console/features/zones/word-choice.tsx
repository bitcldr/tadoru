import { useId } from "react"
import { useTranslation } from "react-i18next"

import {
  Field,
  FieldContent,
  FieldDescription,
  FieldError,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from "@/components/ui/field"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"

type WordChoiceProps<Choice extends string> = {
  // The i18next keys of the legend and of the help under it.
  legend: string
  help: string
  // The start of the key of the word of a choice, and of the line under it.
  words: string
  info: string
  choices: readonly Choice[]
  value: Choice
  onChange: (value: Choice) => void
  // The words of the server under the choices, with an id that a refusal can move the focus to.
  error?: string | null
  errorId?: string
}

// One setting of the zone.toml of a new zone that takes a word, with one line
// under each choice that says what it does. The first choice, "default",
// writes no word, so the zone follows the DNS settings. Each other word is the
// word of zone.toml, so it is in the mono type.
export function WordChoice<Choice extends string>({
  legend,
  help,
  words,
  info,
  choices,
  value,
  onChange,
  error = null,
  errorId,
}: WordChoiceProps<Choice>) {
  const { t } = useTranslation()
  const base = useId()
  const wordsId = errorId ?? `${base}-error`
  return (
    <FieldSet>
      <FieldLegend id={`${base}-legend`} variant="label">
        {t(legend)}
      </FieldLegend>
      <FieldDescription id={`${base}-help`}>{t(help)}</FieldDescription>
      <RadioGroup
        aria-labelledby={`${base}-legend`}
        aria-describedby={error === null ? `${base}-help` : `${base}-help ${wordsId}`}
        aria-invalid={error === null ? undefined : true}
        value={value}
        onValueChange={(next) => {
          const found = choices.find((choice) => choice === next)
          if (found !== undefined) onChange(found)
        }}
        className="gap-3"
      >
        {choices.map((choice: string) => (
          <Field key={choice} orientation="horizontal">
            <RadioGroupItem value={choice} id={`${base}-${choice}`} aria-describedby={`${base}-${choice}-info`} />
            <FieldContent>
              <FieldLabel htmlFor={`${base}-${choice}`} className={choice === "default" ? undefined : "font-mono"}>
                {t(`${words}.${choice}`)}
              </FieldLabel>
              <FieldDescription id={`${base}-${choice}-info`}>{t(`${info}.${choice}`)}</FieldDescription>
            </FieldContent>
          </Field>
        ))}
      </RadioGroup>
      {error === null ? null : (
        <FieldError id={wordsId} tabIndex={-1} className="outline-none">
          {error}
        </FieldError>
      )}
    </FieldSet>
  )
}
