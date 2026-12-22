// The name of a device at an address, for the query log and the devices page.
import { addressForm, inSubnet } from "./address-form.ts"

// What of a [[client]] of clients.toml picks an address.
export type NamedDevice = { name: string; addresses: readonly string[]; subnets: readonly string[] }

// The name of the device at an address, by the first two ranks of the server
// (manual/server/configuration.md of the server, "clients.toml"): an `addresses`
// entry that is the address, then the narrowest `subnets` entry that holds
// it. The third rank, `arrived_on`, picks by the address of this server that
// a query came to, so an address alone cannot tell it, and such a device has
// no name here. The names are those of `devices`, not those of the
// time of the queries.
export function nameAt(address: string, devices: readonly NamedDevice[]): string | null {
  const form = addressForm(address)
  let narrowest: { name: string; length: number } | null = null
  for (const device of devices) {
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
