import { useQuery } from "@tanstack/react-query"

import { setupQuery } from "@/lib/api/setup"
import { type SetupView, setupView } from "@/features/session/setup-view"

// Reads GET /api/setup when the page opens, through the query of the setup state. An unmount stops
// the read.
export function useSetupView(): SetupView {
  return setupView(useQuery(setupQuery()))
}
