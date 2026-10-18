"use client"

import { useTranslation } from "react-i18next"

import { Loading } from "@/components/feedback/states"
import { useApi } from "@/contexts/api"
import { probeView } from "@/lib/api/capabilities"
import { PANEL_PROBES, type WaitingPanel as Probe } from "@/lib/overview/waiting"

type WaitingPanelProps = {
  title: string
  // The probe that tells whether the server can fill the panel.
  probe: Probe
  // The content, once the server can fill the panel. A panel that the
  // console cannot draw yet gives none, and keeps its waiting line.
  children?: React.ReactNode
}

// A panel that waits for the server keeps its title and its place, and says
// so (ADR-013). It fills itself in the release of the server that adds its
// route or its field to the OpenAPI document.
export function WaitingPanel({ title, probe, children }: WaitingPanelProps) {
  const { t } = useTranslation()
  const view = probeView(useApi(), PANEL_PROBES[probe])
  let body: React.ReactNode = <p className="text-muted-foreground text-sm">{t("overview.waiting")}</p>
  if (view === "loading") body = <Loading rows={1} className="h-5" />
  else if (view === "ready" && children) body = children
  return (
    <section className="flex min-w-0 flex-col gap-2 rounded-lg border p-4">
      <h2 className="font-medium">{title}</h2>
      {body}
    </section>
  )
}
