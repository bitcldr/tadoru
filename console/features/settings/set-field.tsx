import { useTranslation } from "react-i18next"

import { Checkbox } from "@/components/ui/checkbox"
import { Label } from "@/components/ui/label"
import type { Field as SettingField } from "@/lib/drafts/fields"
import { setBoxes, toggleWord } from "@/lib/drafts/values"

type SetFieldProps = {
  // The id of the setting, which a refusal scrolls to, and of its label and
  // help.
  id: string
  field: SettingField
  // The value of the server, so a word that the schema does not list keeps
  // its box.
  value: unknown
  // The picked words, one on each line, in the order of the schema.
  input: string
  invalid: boolean
  onInput: (key: string, input: string) => void
}

// A set of closed words, such as outbound_proxy_for, for a writer: a check
// box for each word of the schema, in the order of the schema. The label of
// the row names the group, as the legend of a fieldset does, because the
// label sits in the other column of a wide row. Each box has the words of
// settingsFields.<file>.<key>.choices.<word>. A word with no words shows as
// it is, in the mono face, and a word of the value that the schema does not
// list keeps its box (docs/07-parity/01-new-settings.md, "The set"). A viewer
// sees the words of ValueView instead. Each box is a plain row, not a Field,
// so the group holds no group with no name.
export function SetField({ id, field, value, input, invalid, onInput }: SetFieldProps) {
  const { t, i18n } = useTranslation()
  const picked = new Set(input.split("\n"))
  return (
    <div
      id={id}
      tabIndex={-1}
      role="group"
      aria-labelledby={`${id}-label`}
      aria-describedby={`${id}-help`}
      className="flex flex-col gap-3 pt-1 outline-none"
    >
      {setBoxes(field, value, input).map((word) => {
        const box = `${id}-word-${word}`
        const names = `settingsFields.${field.file}.${field.key}.choices.${word}`
        return (
          <div key={word} className="flex items-center gap-2">
            <Checkbox
              id={box}
              checked={picked.has(word)}
              aria-invalid={invalid || undefined}
              onCheckedChange={(on) => onInput(field.key, toggleWord(field, input, word, on === true))}
            />
            <Label htmlFor={box}>{i18n.exists(names) ? t(names) : <span className="font-mono">{word}</span>}</Label>
          </div>
        )
      })}
    </div>
  )
}
