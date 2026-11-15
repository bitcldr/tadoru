import { cn } from "cn"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxList,
  ComboboxTrigger,
  ComboboxValue,
} from "@/components/ui/combobox"

// One choice of a box: the value that the form keeps, and the words that the
// user reads. A choice that is a name, a key or a record type takes the
// monospace font, on the button and in the list (03-design-system.md, "Type").
export type Choice = { value: string; label: string; mono?: boolean }

type ChoiceBoxProps = {
  value: string
  choices: readonly Choice[]
  onValueChange: (value: string) => void
  // The words of the button while the value is not one of the choices, such
  // as "Not set" or "Pick one". The list does not hold them.
  placeholder?: string
  size?: "sm" | "default"
  disabled?: boolean
  // The classes of the button, such as its width.
  className?: string
  id?: string
  autoFocus?: boolean
  onFocus?: () => void
  "aria-label"?: string
  "aria-invalid"?: boolean
  "aria-describedby"?: string
  "data-record-field"?: string
}

// The box of a closed list of choices, in place of a native select (ADR-076).
// It is the shadcn Combobox with its search box inside the popup: a button
// shows the choice, and a click, Enter, Space or an arrow key opens the list,
// whose search box takes the focus. A text in the search box narrows the
// list and marks its first choice, so Enter picks it. A letter on the closed
// button picks the next choice that starts with it, as a select does. The
// label of the field names the button through its id, and the button carries
// the error and the help through aria-invalid and aria-describedby.
export function ChoiceBox({
  value,
  choices,
  onValueChange,
  placeholder,
  size = "default",
  disabled,
  className,
  ...button
}: ChoiceBoxProps) {
  const { t } = useTranslation()
  const trigger = useRef<HTMLButtonElement>(null)
  // The name of the field, which names the list and its search box, so a
  // screen reader says which field they belong to. It is read from the
  // button as the list opens: its aria-label, or the text of its labels.
  const [field, setField] = useState("")
  const chosen = choices.find((choice) => choice.value === value) ?? null
  const sizers: Choice[] = placeholder === undefined ? [...choices] : [...choices, { value, label: placeholder }]
  return (
    <Combobox
      items={choices}
      value={chosen}
      onValueChange={(next: Choice | null) => {
        if (next !== null && next.value !== value) onValueChange(next.value)
      }}
      itemToStringLabel={(choice: Choice) => choice.label}
      itemToStringValue={(choice: Choice) => choice.value}
      isItemEqualToValue={(one: Choice, other: Choice) => one.value === other.value}
      disabled={disabled}
      autoHighlight
      onOpenChange={(open) => {
        if (open) setField(fieldName(trigger.current))
      }}
    >
      <ComboboxTrigger
        {...button}
        ref={trigger}
        render={
          <Button
            variant="outline"
            size={size}
            className={cn("data-placeholder:text-muted-foreground max-w-full min-w-0 justify-between", className)}
          />
        }
      >
        {/* The choice is the text of a field, at 400 as in an input, not
            the label of a button. The words of every choice stack in one
            cell of a grid, unseen and with no height, so the button is as
            wide as its longest choice, as a select is, and a pick does not
            move what follows it. */}
        <span className="grid min-w-0 text-left font-normal">
          <span className={cn("col-start-1 row-start-1 truncate", chosen?.mono && "font-mono")}>
            <ComboboxValue placeholder={placeholder} />
          </span>
          {sizers.map((choice, index) => (
            <span
              key={index}
              aria-hidden="true"
              className={cn("invisible col-start-1 row-start-1 h-0 overflow-hidden", choice.mono && "font-mono")}
            >
              {choice.label}
            </span>
          ))}
        </span>
      </ComboboxTrigger>
      {/* The list is as wide as the button, and at least 12rem for its
          search box, but never wider than the screen: the shadcn popup is
          1.75rem wider than its anchor, and a popup wider than a phone makes
          the page wider, and the drawer around the button with it. */}
      <ComboboxContent
        className="min-w-[min(max(var(--anchor-width),12rem),var(--available-width))]"
        aria-label={field === "" ? undefined : field}
      >
        <ComboboxInput
          showTrigger={false}
          placeholder={t("forms.choice.search")}
          aria-label={field === "" ? t("forms.choice.search") : t("forms.choice.searchOf", { name: field })}
        />
        <ComboboxEmpty>{t("forms.choice.none")}</ComboboxEmpty>
        <ComboboxList>
          {(choice: Choice) => (
            <ComboboxItem key={choice.value} value={choice} className={choice.mono ? "font-mono" : undefined}>
              {choice.label}
            </ComboboxItem>
          )}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  )
}

// The name of the field of a button: its aria-label, or the words of the
// labels that name it, as a screen reader names the button.
function fieldName(button: HTMLButtonElement | null): string {
  if (button === null) return ""
  const label = button.getAttribute("aria-label") ?? [...button.labels].map((each) => each.textContent).join(" ")
  return label.trim()
}
