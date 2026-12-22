// The targets of "Search lists for this name" and of "Name this device" in the path of one answer.
import { addressForm, inSubnet } from "../../lib/address-form.ts"
import type { DevicePolicy } from "../../lib/api/devices.ts"
import type { Query } from "../../lib/api/queries.ts"
import type { SearchTarget } from "../../lib/navigation.ts"
import { nameAt } from "../../lib/device-names.ts"
import { present, typeName } from "../../lib/query-rows.ts"
import { canWrite, type Role } from "../../lib/session/store.ts"

// The name of clients.toml for every other device.
const DEFAULT = "default"

// The name, the device and the type of the row, or null where privacy hides the name or the
// address. A search picks a device by an address as a query from it does, but it has no
// listener. So a row of a device that its own address does not pick, such as one that its
// listening address picks, searches the device by its name. Every other row,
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

// The address that "Name this device" gives to a new device, or null where the role cannot write, where
// privacy hides the address, while the devices are unread, and where a device has the address now. A row
// that a relay or a listening address named still gives its address, because the own address of a device
// wins over both.
export function nameTargetOf(row: Query, devices: DevicePolicy | null, role: Role | null): string | null {
  if (role === null || !canWrite(role) || devices === null || !present(row.client)) return null
  return nameAt(row.client, devices.clients) === null ? row.client : null
}
