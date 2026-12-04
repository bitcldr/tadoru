import { useId } from "react"
import { useTranslation } from "react-i18next"

import { FieldDescription, FieldLegend, FieldSet } from "@/components/ui/field"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import type { NewZoneKind } from "@/lib/api/zones"

const KINDS: readonly NewZoneKind[] = ["primary", "stub", "catalog"]

type KindBarProps = {
  value: NewZoneKind
  onChange: (kind: NewZoneKind) => void
}

// The kind of the new zone, as one bar of three equal parts. It is a radio
// group, so the arrow keys move the choice. The radio itself is hidden, and
// its label draws the part, with the focus ring and the checked fill. A
// catalog zone gets a gray line under the bar, because its form has no field
// that says what it holds.
export function KindBar({ value, onChange }: KindBarProps) {
  const { t } = useTranslation()
  const legend = useId()
  const line = useId()
  return (
    <FieldSet>
      <FieldLegend id={legend} variant="label">
        {t("zones.kind")}
      </FieldLegend>
      <RadioGroup
        aria-labelledby={legend}
        aria-describedby={value === "catalog" ? line : undefined}
        value={value}
        onValueChange={(next) => onChange(KINDS.find((kind) => kind === next) ?? "primary")}
        className="grid-cols-3 gap-1 rounded-lg border p-1"
      >
        {KINDS.map((kind) => (
          <Label
            key={kind}
            className="has-[[data-checked]]:bg-primary has-[[data-checked]]:text-primary-foreground has-focus-visible:ring-ring/50 relative justify-center rounded-md py-1.5 has-focus-visible:ring-3 has-focus-visible:ring-inset"
          >
            <RadioGroupItem value={kind} className="absolute size-px opacity-0" />
            {t(`zones.kindWord.${kind}`)}
          </Label>
        ))}
      </RadioGroup>
      {value === "catalog" ? <FieldDescription id={line}>{t("zones.catalog.addLine")}</FieldDescription> : null}
    </FieldSet>
  )
}
