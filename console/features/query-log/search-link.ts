// The target of "Search lists for this name" in the path of one answer (decision 181). The design
// is in docs/02-monitor/03-query-log.md.
import { addressForm, inSubnet } from "../../lib/address-form.ts"
import type { DevicePolicy } from "../../lib/api/devices.ts"
import type { Query } from "../../lib/api/queries.ts"
import type { SearchTarget } from "../../lib/navigation.ts"
import { present, typeName } from "../../lib/query-rows.ts"

// The name of clients.toml for every other device.
const DEFAULT = "default"

// The name, the device and the type of the row, or null where privacy hides the name or the
// address. A search picks a device by an address as a query from it does, but it has no
// listener. So a row of a device that its own address does not pick, such as one that its
// listening address picks, searches the device by its name (decision 192). Every other row,
// and every row while the devices are unread, searches by the address.
export function searchTargetOf(row: Query, devices: DevicePolicy | null): SearchTarget | null {
  if (!present(row.name) || !present(row.client)) return null
  const target = { name: row.name, type: typeName(row.qtype) }
  const name = row.client_name
  const device = present(name) && name !== DEFAULT ? devices?.clients.find((each) => each.name === name) : undefined
  if (device === undefined || picksByAddress(device, row.client)) return { ...target, device: row.client }
  return { ...target, client: device.name }
}

function picksByAddress(device: DevicePolicy["clients"][number], address: string): boolean {
  const form = addressForm(address)
  return (
    device.addresses.some((each) => addressForm(each) === form) ||
    device.subnets.some((subnet) => inSubnet(address, subnet))
  )
}
