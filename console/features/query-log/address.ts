// The device field of the query log: its text, and the changes that it
// takes. The check of an address is isAddress of lib/address-form.ts.
import type { ComboboxRootChangeEventReason } from "@base-ui/react/combobox"

// The device that the field applies: its text without the spaces around it,
// or null for any device when the field is empty.
export function deviceOf(text: string): string | null {
  const address = text.trim()
  return address === "" ? null : address
}

// Whether the device field takes a change of its text, by the reason that the
// combobox gives: a key that the user typed, or a pick of a device. The
// combobox holds no value, and puts the empty text of that value back when
// its list closes, which would drop a typed address.
export function takesText(reason: string): boolean {
  return TAKEN.some((each) => each === reason)
}

// The reasons that the field takes, held to the type of Base UI, so a rename
// of a reason fails the type check.
const TAKEN = ["input-change", "item-press"] as const satisfies readonly ComboboxRootChangeEventReason[]
