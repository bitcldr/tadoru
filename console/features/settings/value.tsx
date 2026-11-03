import { Trans, useTranslation } from "react-i18next"

import { formatBytes } from "@/lib/format"
import type { Field } from "@/lib/drafts/fields"
import { type Input, valueOf, valueShape } from "@/lib/drafts/values"

// One value of a setting as text, by the shape of valueShape: "On" or
// "Off", "Not set" for no value, an empty list and an empty text, each entry
// of a list on its own line, or the text in the mono face. The view of a
// viewer, the review list and a field in conflict all use it, so the same
// value reads the same everywhere. With a field, a whole number shows its
// unit, and a rule of who can transfer a zone says "The rule from" and its
// networks. Each part is a span, so it fits inside a label too. `sent` marks a
// value that a save sends: there a null puts the setting back to its
// default (C6), so it says "The default".
export function ValueView({ value, field, sent = false }: { value: unknown; field?: Field; sent?: boolean }) {
  const { t } = useTranslation()
  if (sent && value === null) return <span className="text-muted-foreground">{t("settings.defaultValue")}</span>
  const shape = valueShape(value, field)
  switch (shape.kind) {
    case "switch":
      return <span>{t(shape.on ? "settings.on" : "settings.off")}</span>
    case "notSet":
      return <span className="text-muted-foreground">{t("settings.notSet")}</span>
    case "list":
      return (
        <span className="flex flex-col font-mono break-all">
          {shape.entries.map((entry, index) => (
            <span key={index}>{entry}</span>
          ))}
        </span>
      )
    case "nobody":
      return <span className="text-muted-foreground">{t("settings.table.emptyOf.zones.transfer.allow")}</span>
    case "rules":
      return (
        <span className="flex flex-col break-words">
          {shape.networks.map((networks, index) => (
            <span key={index}>
              <Trans
                i18nKey="settings.table.theRule"
                values={{ networks }}
                components={{ networks: <span className="font-mono break-all" /> }}
              />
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
      return <span className="font-mono break-all">{shape.text}</span>
  }
}

// The unit after a whole number, and the size in words for a size in bytes,
// such as "64 MiB".
export function Unit({ field, input }: { field: Field; input: Input }) {
  const { t, i18n } = useTranslation()
  if (field.unit === undefined) return null
  const parsed = valueOf(field, input)
  const bytes =
    field.unit === "bytes" && parsed.ok && typeof parsed.value === "number"
      ? formatBytes(parsed.value, i18n.language)
      : null
  return (
    <span className="text-muted-foreground flex gap-x-3 text-sm">
      <span>{t(`settings.unit.${field.unit}`)}</span>
      {bytes ? <span>{bytes}</span> : null}
    </span>
  )
}
