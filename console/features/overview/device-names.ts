// The names of the top devices. The server counts the addresses that asked, and the overview names
// each one by the device of clients.toml whose `addresses` or `subnets` pick it. The rule is in
// docs/02-monitor/02-overview.md, "The names of the top devices".
import { addressForm, isAddress } from "../../lib/address-form.ts"
import type { DevicePolicy } from "../../lib/api/devices.ts"

// The name of the device that picks an address, or null where no entry of `addresses` or `subnets`
// picks it.
export type DeviceNames = (address: string) => string | null

// An address as a number, and its family.
type Bits = { six: boolean; value: bigint }

// One entry of `subnets`: its first address, its prefix in bits, and the device that it picks.
type Subnet = Bits & { prefix: number; name: string }

// The order of the server, from `Clients::of_address` of its `core` crate: an exact address of
// `addresses` first, then the narrowest entry of `subnets` that holds the address. The place of an
// entry in the file changes nothing. An `arrived_on` entry names the address of this server that a
// query came to, which a top list does not keep, so it names no address here. The server refuses
// one selector in two devices, so two entries never pick one address with one prefix.
export function deviceNames(policy: DevicePolicy): DeviceNames {
  const exact = new Map<string, string>()
  const subnets: Subnet[] = []
  for (const device of policy.clients) {
    for (const text of device.addresses) {
      const bits = bitsOf(text)
      if (bits !== null) exact.set(keyOf(bits), device.name)
    }
    for (const text of device.subnets) {
      const subnet = subnetOf(text, device.name)
      if (subnet !== null) subnets.push(subnet)
    }
  }
  subnets.sort((left, right) => right.prefix - left.prefix)
  return (address) => {
    const bits = bitsOf(address)
    if (bits === null) return null
    return exact.get(keyOf(bits)) ?? subnets.find((subnet) => holds(subnet, bits))?.name ?? null
  }
}

const width = (bits: Bits) => (bits.six ? 128 : 32)

const keyOf = (bits: Bits) => `${bits.six ? 6 : 4} ${bits.value}`

// The number of one IPv4 or IPv6 address, or null where the text is none. Two forms of one IPv6
// address, such as `2001:db8::1` and `2001:DB8:0:0:0:0:0:1`, give one number.
function bitsOf(text: string): Bits | null {
  if (!isAddress(text)) return null
  if (!text.includes(":")) {
    return { six: false, value: text.split(".").reduce((sum, part) => (sum << 8n) | BigInt(part), 0n) }
  }
  const groups = addressForm(text).split(":")
  return { six: true, value: groups.reduce((sum, group) => (sum << 16n) | BigInt(`0x${group}`), 0n) }
}

// One entry of `subnets`, such as `192.168.20.0/24`. The server gives a subnet of one address as
// the address alone, so an entry with no prefix holds that address only.
function subnetOf(text: string, name: string): Subnet | null {
  const [address = "", prefix, ...rest] = text.split("/")
  const bits = bitsOf(address)
  if (bits === null || rest.length > 0) return null
  if (prefix === undefined) return { ...bits, prefix: width(bits), name }
  if (!/^\d{1,3}$/.test(prefix) || Number(prefix) > width(bits)) return null
  return { ...bits, prefix: Number(prefix), name }
}

// Whether a subnet holds an address: one family, and the same first `prefix` bits.
function holds(subnet: Subnet, bits: Bits): boolean {
  if (subnet.six !== bits.six) return false
  const shift = BigInt(width(bits) - subnet.prefix)
  return subnet.value >> shift === bits.value >> shift
}
