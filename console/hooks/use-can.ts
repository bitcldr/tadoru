import { useSession } from "@/contexts/session"
import { can, type Level, type Section } from "@/lib/session/rights"

// Whether the account of the session has the level on the section. A page asks before it shows a
// button, and before it sends a second read, such as the devices on the page of the query log.
export function useCan(section: Section, level: Level): boolean {
  return can(useSession(), section, level)
}
