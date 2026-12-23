import { SERIAL_CHOICES, type SerialChoice } from "@/features/zones/add"
import { WordChoice } from "@/features/zones/word-choice"

type SchemeChoiceProps = {
  value: SerialChoice
  onChange: (value: SerialChoice) => void
}

// The serial scheme of a new primary. The first choice sends no `serial`, so
// the zone takes the scheme of the DNS settings.
export function SchemeChoice({ value, onChange }: SchemeChoiceProps) {
  return (
    <WordChoice
      legend="zones.serialScheme"
      help="zones.serialSchemeHelp"
      words="zones.schemeWord"
      info="zones.schemeInfo"
      choices={SERIAL_CHOICES}
      value={value}
      onChange={onChange}
    />
  )
}
