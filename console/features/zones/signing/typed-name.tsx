import { useTranslation } from "react-i18next"

import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"

type TypedNameProps = {
  id: string
  // The name as the page shows it.
  name: string
  value: string
  locked: boolean
  onChange: (value: string) => void
  // Why the server did not take it, or null.
  error?: string | null
}

// The field where a person types the name of the zone before a decision that can make the zone fail.
export function TypedName({ id, name, value, locked, onChange, error = null }: TypedNameProps) {
  const { t } = useTranslation()
  return (
    <Field data-disabled={locked || undefined} data-invalid={error !== null || undefined}>
      <FieldLabel htmlFor={id} className="wrap-anywhere">
        {t("zones.signing.decide.type", { name })}
      </FieldLabel>
      <Input
        id={id}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        disabled={locked}
        autoComplete="off"
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
        className="scroll-mb-24 font-mono"
        aria-invalid={error !== null || undefined}
        aria-describedby={error === null ? `${id}-help` : `${id}-help ${id}-error`}
      />
      <FieldDescription id={`${id}-help`}>{t("zones.signing.decide.typeHelp")}</FieldDescription>
      {error === null ? null : <FieldError id={`${id}-error`}>{error}</FieldError>}
    </Field>
  )
}
