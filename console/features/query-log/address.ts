// The device field of the query log: its text, the changes that it takes, and
// the devices that it offers, with their names. The check of an address is
// isAddress of lib/address-form.ts.
import type { ComboboxRootChangeEventReason } from "@base-ui/react/combobox"

import { addressForm, inSubnet } from "../../lib/address-form.ts"
import type { DevicePolicy } from "../../lib/api/devices.ts"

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

// One device that the field offers: its address, and the name that
// clients.toml gives it, or null where the file names none.
export type OfferedDevice = { address: string; name: string | null }

// The busiest addresses of the range, each with its name from GET
// /api/clients. A failed read of the devices gives `policy` null, and each
// device then offers its address alone.
export function offeredDevices(addresses: readonly string[], policy: DevicePolicy | null): OfferedDevice[] {
  return addresses.map((address) => ({ address, name: policy === null ? null : nameAt(address, policy) }))
}

// The name of the device at an address, by the first two ranks of the server
// (manual/server/configuration.md of the server, "clients.toml"): an `addresses`
// entry that is the address, then the narrowest `subnets` entry that holds
// it. The third rank, `arrived_on`, picks by the address of this server that
// a query came to, so an address alone cannot tell it, and such a device has
// no name here. The names are those of the running file, not those of the
// time of the queries.
export function nameAt(address: string, policy: DevicePolicy): string | null {
  const form = addressForm(address)
  let narrowest: { name: string; length: number } | null = null
  for (const device of policy.clients) {
    if (device.addresses.some((each) => addressForm(each) === form)) return device.name
    for (const subnet of device.subnets) {
      const length = prefixHolding(subnet, address)
      if (length !== null && (narrowest === null || length > narrowest.length)) {
        narrowest = { name: device.name, length }
      }
    }
  }
  return narrowest?.name ?? null
}

// The length of the prefix of a subnet that holds the address, or null where
// it does not hold it. The server gives a prefix of one address as the
// address alone, such as 192.0.2.9, and that holds only its own address.
function prefixHolding(subnet: string, address: string): number | null {
  if (!subnet.includes("/")) {
    if (addressForm(subnet) !== addressForm(address)) return null
    return subnet.includes(":") ? 128 : 32
  }
  return inSubnet(address, subnet) ? Number(subnet.split("/")[1]) : null
}

// The lines of an offered device: the name on top, and the address under it
// as its description. A device with no name shows its address alone.
export function offerLines(device: OfferedDevice): { label: string; description: string | null } {
  return device.name === null
    ? { label: device.address, description: null }
    : { label: device.name, description: device.address }
}

// Whether an offered device matches the text of the field: its name, in any
// case, or its address holds the text. An empty text matches every device.
export function offerMatches(device: OfferedDevice, text: string): boolean {
  const wanted = text.trim().toLowerCase()
  if (wanted === "") return true
  return device.address.toLowerCase().includes(wanted) || (device.name?.toLowerCase().includes(wanted) ?? false)
}

// The text that a pick puts in the field, and the device that it applies:
// the address, because the server filters the log by the address
// (`client` of GET /api/queries), and the query string keeps it.
export function offerText(device: OfferedDevice): string {
  return device.address
}

// The text that "Apply" and Enter apply. A text that is the name of exactly one
// offered device, in any case and without the spaces around it, gives the
// address of that device. Every other text goes through as typed, also a name
// that two offered devices share, such as a device with an IPv4 and an IPv6
// address, and the page then checks it as an address.
export function appliedText(text: string, offered: readonly OfferedDevice[]): string {
  const wanted = text.trim().toLowerCase()
  if (wanted === "") return text
  const named = offered.filter((device) => device.name?.toLowerCase() === wanted)
  return named.length === 1 && named[0] !== undefined ? offerText(named[0]) : text
}
