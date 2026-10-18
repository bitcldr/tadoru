// Every file under the folder, at any depth, as a full path. The order is
// the order of the file system, so a caller sorts when it needs an order.
import { readdirSync } from "node:fs"
import { join } from "node:path"

export function filesUnder(dir: string): string[] {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath, entry.name))
}
