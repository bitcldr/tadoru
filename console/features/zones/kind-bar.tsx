import { useId } from "react"
import { useTranslation } from "react-i18next"

import { FieldDescription, FieldLegend, FieldSet } from "@/components/ui/field"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { kindWord } from "@/features/zones/view"
import type { NewZoneKind } from "@/lib/api/zones"
import { textOf } from "@/lib/phrase"

const KINDS: readonly NewZoneKind[] = ["primary", "stub", "secondary", "catalog", "secondary_catalog", "local_root"]

// The gray line under the bar of a kind whose form has no choice that says what the zone holds.
const LINES: Partial<Record<NewZoneKind, string>> = {
  secondary: "zones.newSecondary.addLine",
  catalog: "zones.catalog.addLine",
  secondary_catalog: "zones.newSecondaryCatalog.addLine",
  local_root: "zones.localRoot.addLine",
}

type KindBarProps = {
  value: NewZoneKind
  onChange: (kind: NewZoneKind) => void
}

// The kind of the new zone, as one bar of six equal parts in two rows, because
// six do not fit side by side in the drawer. It is a radio group, so the
// arrow keys move the choice. The radio itself is hidden, and its label draws
// the part, with the focus ring and the checked fill. A secondary, a catalog
// zone, a secondary catalog and a local root get a gray line under the bar, because their forms
// have no choice that says what they hold.
export function KindBar({ value, onChange }: KindBarProps) {
  const { t } = useTranslation()
  const legend = useId()
  const line = useId()
  const lineKey = LINES[value]
  return (
    <FieldSet>
      <FieldLegend id={legend} variant="label">
        {t("zones.kind")}
      </FieldLegend>
      <RadioGroup
        aria-labelledby={legend}
        aria-describedby={lineKey === undefined ? undefined : line}
        value={value}
        onValueChange={(next) => onChange(KINDS.find((kind) => kind === next) ?? "primary")}
        className="grid-cols-3 gap-1 rounded-lg border p-1"
      >
        {KINDS.map((kind) => (
          <Label
            key={kind}
            className="has-[[data-checked]]:bg-primary has-[[data-checked]]:text-primary-foreground has-focus-visible:ring-ring/50 relative justify-center rounded-md py-1.5 text-center has-focus-visible:ring-3 has-focus-visible:ring-inset"
          >
            <RadioGroupItem value={kind} className="absolute size-px opacity-0" />
            {textOf(kindWord(kind), t)}
          </Label>
        ))}
      </RadioGroup>
      {lineKey === undefined ? null : <FieldDescription id={line}>{t(lineKey)}</FieldDescription>}
    </FieldSet>
  )
}
