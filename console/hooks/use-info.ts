import { useQuery } from "@tanstack/react-query"

import { useSession } from "@/contexts/session"
import { infoQuery } from "@/lib/api/info"
import { can } from "@/lib/session/rights"

// GET /api/info, which the version line, the name of the node, the toast of a newer release and the
// overview share. The route needs the right to view the node, so an account without it reads nothing.
export function useInfo() {
  return useQuery({ ...infoQuery(), enabled: can(useSession(), "node", "view") })
}
