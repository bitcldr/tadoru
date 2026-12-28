import { Trans, useTranslation } from "react-i18next"

import { RuleWords } from "@/components/forms/rule-words"
import { type Field, sizeInWords } from "@/lib/drafts/fields"
import { type Input, valueOf, valueShape, type ValueShape } from "@/lib/drafts/values"

// One value of a setting as text, by the shape of valueShape: "On" or
// "Off", "Not set" for no value, an empty list and an empty text, each entry
// of a list on its own line, or the text in the mono face. The view of a
// viewer, the review list and a field in conflict all use it, so the same
// value reads the same everywhere. With a field, a whole number shows its
// unit, a rule of who can transfer a zone says "The rule from" and its
// networks, its keys, its pins or more than one, and an entry of an access list says "Allow" or "Deny" before
// it. A set gives the words of each pick, one on each line, and an empty set
// says "None picked.". Each part is a span, so it fits inside a label too. `sent` marks a
// value that a save sends: there a null puts the setting back to its
// default, so it says "The default". A shared key with no name says "No key"
// everywhere, as its choice does.
// A shape that the caller made, such as the rows of "Your value" in a
// conflict, takes the place of the shape of the value. `entry` is a class for
// each entry of a list, which the review gives a hanging indent.
export function ValueView(props: {
  value: unknown
  field?: Field
  sent?: boolean
  shape?: ValueShape
  entry?: string
}) {
  const { value, field, sent = false, entry } = props
  const { t, i18n } = useTranslation()
  if (value === null && field?.kind === "sharedKey") {
    return <span className="text-muted-foreground">{t("settings.sharedKey.none")}</span>
  }
  if (sent && value === null) return <span className="text-muted-foreground">{t("settings.defaultValue")}</span>
  const shape = props.shape ?? valueShape(value, field)
  switch (shape.kind) {
    case "switch":
      return <span>{t(shape.on ? "settings.on" : "settings.off")}</span>
    case "notSet":
      return <span className="text-muted-foreground">{t("settings.notSet")}</span>
    case "list":
      return (
        <span className="flex flex-col font-mono break-all">
          {shape.entries.map((text, index) => (
            <span key={index} className={entry}>
              {text}
            </span>
          ))}
        </span>
      )
    case "access":
      return (
        <span className="flex flex-col break-words">
          {shape.lines.map(({ key, values }, index) => (
            <span key={index} className={entry}>
              <Trans i18nKey={key} values={values} components={{ entry: <span className="font-mono break-all" /> }} />
            </span>
          ))}
        </span>
      )
    case "set":
      if (shape.words.length === 0) return <span className="text-muted-foreground">{t("settings.set.none")}</span>
      return (
        <span className="flex flex-col break-words">
          {shape.words.map((word) => {
            const names = `${shape.names}.${word}`
            return (
              <span key={word} className={entry}>
                {i18n.exists(names) ? t(names) : <span className="font-mono break-all">{word}</span>}
              </span>
            )
          })}
        </span>
      )
    case "noEntry":
      return <span className="text-muted-foreground">{t(shape.phrase.key, shape.phrase.values)}</span>
    case "nobody":
      return <span className="text-muted-foreground">{t("settings.table.emptyOf.zones.transfer.allow")}</span>
    case "rules":
      return (
        <span className="flex flex-col break-words">
          {shape.rules.map((rule, index) => (
            <span key={index} className={entry}>
              <RuleWords words={rule} />
            </span>
          ))}
        </span>
      )
    case "text":
      if (field?.kind === "whole") {
        return (
          <span className="flex flex-wrap gap-x-3 tabular-nums">
            <span>{shape.text}</span>
            <Unit field={field} input={shape.text} />
          </span>
        )
      }
      return field !== undefined && i18n.exists(choiceWords(field, shape.text)) ? (
        <span>{t(choiceWords(field, shape.text))}</span>
      ) : (
        <span className="font-mono break-all">{shape.text}</span>
      )
  }
}

// The key of the words of one closed word of a setting. Only a setting whose words do not explain themselves,
// such as who gets an account, has them.
export function choiceWords(field: Field, word: string): string {
  return `settingsFields.${field.file}.${field.key}.choices.${word}`
}

// The unit after a whole number, and the size in words for a large size in
// bytes, such as "67.1 MB" (sizeInWords of lib/drafts/fields.ts).
export function Unit({ field, input }: { field: Field; input: Input }) {
  const { t, i18n } = useTranslation()
  if (field.unit === undefined) return null
  const parsed = valueOf(field, input)
  const bytes = parsed.ok ? sizeInWords(field, parsed.value, i18n.language) : null
  return (
    <span className="text-muted-foreground flex gap-x-3 text-sm">
      <span>{t(`settings.unit.${field.unit}`)}</span>
      {bytes ? <span>{bytes}</span> : null}
    </span>
  )
}
