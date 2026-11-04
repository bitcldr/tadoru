import { useTranslation } from "react-i18next"

import { Loading, PanelSection } from "@/components/feedback/states"
import { useApi } from "@/contexts/api"
import { probeView } from "@/lib/api/capabilities"
import { PANEL_PROBES, type PanelName } from "@/features/overview/waiting"

type WaitingPanelProps = {
  title: string
  // The panel whose probe tells whether the server can fill it.
  panel: PanelName
  // The panel with its content, for a panel that the console draws. A panel without it keeps its
  // waiting line, also where the probe is ready.
  children?: React.ReactNode
}

// A panel that waits for the server keeps its title and its place, and says
// so (ADR-013). The probe finds the release of the server that adds its route
// or its field to the OpenAPI document. Where the probe is ready, a panel that
// the console draws shows its children in place of the waiting line.
export function WaitingPanel({ title, panel, children }: WaitingPanelProps) {
  const { t } = useTranslation()
  const view = probeView(useApi(), PANEL_PROBES[panel])
  if (view === "ready" && children !== undefined) return children
  return (
    <PanelSection title={title} className="gap-2">
      {view === "loading" ? (
        <Loading rows={1} className="h-5" />
      ) : (
        <p className="text-muted-foreground text-sm">{t("overview.waiting")}</p>
      )}
    </PanelSection>
  )
}
