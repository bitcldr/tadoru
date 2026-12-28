import { useSession } from "@/contexts/session"
import { type ZoneRights, zoneRights } from "@/lib/zone-rights"

// What the account of the session can do with the zone of this name.
export function useZoneRights(name: string): ZoneRights {
  return zoneRights(useSession(), name)
}
