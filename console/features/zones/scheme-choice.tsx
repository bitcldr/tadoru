import { SERIAL_CHOICES, type SerialChoice } from "@/features/zones/add"
import { WordChoice } from "@/features/zones/word-choice"

type SchemeChoiceProps = {
  value: SerialChoice
  onChange: (value: SerialChoice) => void
  // The words of the server under the choices, with an id that a refusal can move the focus to.
  error?: string | null
  errorId?: string
}

// The serial scheme of a primary. With the first choice, zone.toml names no
// `serial`, so the zone takes the scheme of the DNS settings.
export function SchemeChoice({ value, onChange, error, errorId }: SchemeChoiceProps) {
  return (
    <WordChoice
      legend="zones.serialScheme"
      help="zones.serialSchemeHelp"
      words="zones.schemeWord"
      info="zones.schemeInfo"
      choices={SERIAL_CHOICES}
      value={value}
      onChange={onChange}
      error={error}
      errorId={errorId}
    />
  )
}
