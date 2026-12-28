import { useTranslation } from "react-i18next"

import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldLabel } from "@/components/ui/field"
import { endPhrase, type Gate } from "@/features/zones/signing/sign"
import { textOf } from "@/lib/phrase"

type OldDsProps = {
  id: string
  gate: Gate
  checked: boolean
  disabled: boolean
  onCheckedChange: (checked: boolean) => void
}

// The earlier ends of the signing of the name, and the box with which an administrator says that each old
// DS record is gone. The server cannot see that, so nothing selects the box but the person. An account that
// cannot answer gets the list and no box.
export function OldDs({ id, gate, checked, disabled, onCheckedChange }: OldDsProps) {
  const { t } = useTranslation()
  return (
    <section
      id={id}
      tabIndex={-1}
      role="alert"
      aria-labelledby={`${id}-title`}
      className="flex flex-col gap-3 rounded-lg border p-4 text-sm outline-none"
    >
      <h3 id={`${id}-title`} className="text-ochre font-semibold">
        {t("zones.signing.oldDs.title")}
      </h3>
      <p>{t("zones.signing.oldDs.about")}</p>
      <ul className="flex list-disc flex-col gap-1 pl-5 wrap-anywhere tabular-nums">
        {gate.ends.map((end) => (
          <li key={end.command}>{textOf(endPhrase(end), t)}</li>
        ))}
      </ul>
      {gate.more === 0 ? null : <p>{t("zones.signing.oldDs.more", { count: gate.more })}</p>}
      {gate.mark === null ? (
        <p>{t("zones.signing.oldDs.admin")}</p>
      ) : (
        <>
          <p>{t("zones.signing.oldDs.wait")}</p>
          <Field orientation="horizontal" data-disabled={disabled || undefined}>
            <Checkbox
              id={`${id}-box`}
              checked={checked}
              disabled={disabled}
              onCheckedChange={(next) => onCheckedChange(next === true)}
            />
            <FieldLabel htmlFor={`${id}-box`}>{t("zones.signing.oldDs.box")}</FieldLabel>
          </Field>
        </>
      )}
    </section>
  )
}
