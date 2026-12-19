import type { ReactNode } from "react"

import { Field, FieldContent, FieldDescription, FieldLabel } from "@/components/ui/field"
import { Switch } from "@/components/ui/switch"

type SwitchFieldProps = {
  // The id of the switch, for its label. Its help takes the id with `-help`.
  id: string
  label: ReactNode
  // The help under the label, or none.
  help?: ReactNode
  checked: boolean
  onCheckedChange: (on: boolean) => void
  // Another choice rules the switch out, so it is disabled in place and its label dims. `ruledBy`
  // is the id of the help of that choice, which says why, and the switch names it too.
  disabled?: boolean
  ruledBy?: string
  // The id of an error under the field, such as a refusal of the server. The switch names it, and
  // the field and the switch are invalid, so the label takes the color of the error.
  errorId?: string
}

// A switch with its label and its help beside it. The
// switch sits in the middle of a box as high as the first line of its label, 1.25rem, so the switch
// and the label share that line, also where the label wraps. The help starts under the label, not
// under the switch.
export function SwitchField({
  id,
  label,
  help,
  checked,
  onCheckedChange,
  disabled,
  ruledBy,
  errorId,
}: SwitchFieldProps) {
  const described = [help === undefined ? null : `${id}-help`, disabled ? ruledBy : null, errorId ?? null]
    .filter(Boolean)
    .join(" ")
  return (
    <Field
      orientation="horizontal"
      data-disabled={disabled || undefined}
      data-invalid={errorId === undefined ? undefined : true}
    >
      <span className="flex h-5 shrink-0 items-center">
        <Switch
          id={id}
          checked={checked}
          onCheckedChange={onCheckedChange}
          disabled={disabled}
          aria-invalid={errorId === undefined ? undefined : true}
          aria-describedby={described === "" ? undefined : described}
        />
      </span>
      <FieldContent>
        <FieldLabel htmlFor={id} className="leading-5">
          {label}
        </FieldLabel>
        {help === undefined ? null : <FieldDescription id={`${id}-help`}>{help}</FieldDescription>}
      </FieldContent>
    </Field>
  )
}
