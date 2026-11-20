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
}

// A switch with its label and its help beside it (03-design-system.md, "Layout", ADR-086). The
// switch sits in the middle of a box as high as the first line of its label, 1.25rem, so the switch
// and the label share that line, also where the label wraps. The help starts under the label, not
// under the switch.
export function SwitchField({ id, label, help, checked, onCheckedChange }: SwitchFieldProps) {
  return (
    <Field orientation="horizontal">
      <span className="flex h-5 shrink-0 items-center">
        <Switch
          id={id}
          checked={checked}
          onCheckedChange={onCheckedChange}
          aria-describedby={help === undefined ? undefined : `${id}-help`}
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
