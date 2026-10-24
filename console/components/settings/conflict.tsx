"use client"

import { useTranslation } from "react-i18next"

import { ValueView } from "@/components/settings/value"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import type { Choice, Conflict } from "@/lib/settings/conflicts"
import type { Field } from "@/lib/settings/fields"
import { valueOf } from "@/lib/settings/values"

type ConflictChoiceProps = {
  // The id of the group, for the focus after a merge.
  id: string
  field: Field
  conflict: Conflict
  // The value of the newer revision, from the base of the draft.
  theirs: unknown
  onPick: (key: string, pick: Choice) => void
}

// The id of the group of choices of a field in conflict.
export function conflictId(settingId: string): string {
  return `${settingId}-conflict`
}

// A field that both the user and a newer revision changed. It shows "Your
// value" and "Value of revision 43", each with its value in the words of
// ValueView, as two choices. The save waits until the user picks one
// (01-forms.md).
export function ConflictChoice({ id, field, conflict, theirs, onPick }: ConflictChoiceProps) {
  const { t } = useTranslation()
  // The value of the user, as the save would send it. An input that does
  // not parse shows as it was typed.
  const parsed = valueOf(field, conflict.mine)
  const choices: { pick: Choice; label: string; value: unknown; sent: boolean }[] = [
    { pick: "mine", label: t("settings.yourValue"), value: parsed.ok ? parsed.value : conflict.mine, sent: true },
    {
      pick: "theirs",
      label: t("settings.theirValue", { revision: conflict.revision ?? "" }),
      value: theirs,
      sent: false,
    },
  ]
  return (
    <RadioGroup
      id={id}
      aria-label={t(`settingsFields.${field.file}.${field.key}.label`)}
      value={conflict.pick ?? ""}
      onValueChange={(value) => onPick(field.key, value === "theirs" ? "theirs" : "mine")}
      className="border-ochre max-w-xl gap-3 rounded-lg border p-3 @4xl:max-w-none"
    >
      {/* Each choice sits inside its label, as Base UI labels a radio. */}
      {choices.map((choice) => (
        <Label key={choice.pick} className="flex items-start gap-3 font-normal">
          <RadioGroupItem value={choice.pick} className="mt-0.5" />
          <span className="flex min-w-0 flex-col items-start gap-1">
            <span className="font-medium">{choice.label}</span>
            <ValueView value={choice.value} field={field} sent={choice.sent} />
          </span>
        </Label>
      ))}
    </RadioGroup>
  )
}
