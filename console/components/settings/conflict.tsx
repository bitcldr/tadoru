"use client"

import { useTranslation } from "react-i18next"

import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import type { Conflict, Choice } from "@/lib/settings/conflicts"
import type { Field } from "@/lib/settings/fields"
import { inputOf, type Input } from "@/lib/settings/values"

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
// value" and "Value of revision 43", each with its value, as two choices.
// The save waits until the user picks one (01-forms.md).
export function ConflictChoice({ id, field, conflict, theirs, onPick }: ConflictChoiceProps) {
  const { t } = useTranslation()
  const choices: { pick: Choice; label: string; input: Input }[] = [
    { pick: "mine", label: t("settings.yourValue"), input: conflict.mine },
    {
      pick: "theirs",
      label: t("settings.theirValue", { revision: conflict.revision ?? "" }),
      input: inputOf(field, theirs),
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
            <ConflictValue input={choice.input} />
          </span>
        </Label>
      ))}
    </RadioGroup>
  )
}

// The value of one choice: "On" or "Off" for a switch, "Not set" for no
// value, and each entry of a list on its own line in the mono face.
function ConflictValue({ input }: { input: Input }) {
  const { t } = useTranslation()
  if (typeof input === "boolean") return <span>{t(input ? "settings.on" : "settings.off")}</span>
  const lines = input
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "")
  if (lines.length === 0) return <span className="text-muted-foreground">{t("settings.notSet")}</span>
  return (
    <span className="flex flex-col font-mono break-all">
      {lines.map((line, index) => (
        <span key={index}>{line}</span>
      ))}
    </span>
  )
}
