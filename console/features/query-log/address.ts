// The check of the device of the query log: one IPv4 or IPv6 address, which
// the server takes as `client`.
import type { ComboboxRootChangeEventReason } from "@base-ui/react/combobox"

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/

// Each part of an IPv6 address is one to four hex digits. One `::` stands for
// one or more parts of zero. The last two parts can be an IPv4 address, only
// at the end of the text, so never before the `::`.
function isIpv6(text: string): boolean {
  const halves = text.split("::")
  if (halves.length > 2) {
    return false
  }
  const parts = halves.flatMap((half) => (half === "" ? [] : half.split(":")))
  const last = halves.at(-1) === "" ? -1 : parts.length - 1
  let count = 0
  for (const [index, part] of parts.entries()) {
    if (index === last && IPV4.test(part)) {
      count += 2
    } else if (/^[\da-f]{1,4}$/i.test(part)) {
      count += 1
    } else {
      return false
    }
  }
  return halves.length === 2 ? count < 8 : count === 8
}

// Whether `text` is one IPv4 or IPv6 address, which the server takes as
// `client`. A zone, a port, a prefix and a space are not part of an address.
export function isAddress(text: string): boolean {
  return IPV4.test(text) || (text.includes(":") && isIpv6(text))
}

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
