"use client"

import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { ZoneTable } from "@/components/zones/table"
import { useRead } from "@/hooks/use-read"
import { readZones } from "@/lib/api/zones"
import { stampRead } from "@/lib/polling/panel"
import { zoneRows } from "@/lib/zones/view"

// The zones with the time of the read. The time of a freeze is counted from it.
async function readZonesNow(signal: AbortSignal) {
  return stampRead(await readZones(signal))
}

// The Zones page: the local zones of the server, with their kind, state,
// records and serial. The design is a draft in docs/06-serve/01-zones.md.
// The page does not poll (ADR-009). It reads on open and on "Read again".
export function Zones() {
  const { t, i18n } = useTranslation()
  // A failed read keeps the rows that the page had, with its problem.
  const { panel, reading, readAgain } = useRead(readZonesNow)
  const read = panel.data
  const lang = i18n.language
  const rows = useMemo(() => (read ? zoneRows(read.data, read.at, lang) : null), [read, lang])

  let body: React.ReactNode
  if (rows === null) {
    body =
      panel.problem && !reading ? (
        <Failure problem={panel.problem} onRetry={readAgain} busy={reading} />
      ) : (
        <Loading rows={5} className="h-12" />
      )
  } else if (rows.length === 0) {
    body = <Empty title={t("zones.empty")} />
  } else {
    body = (
      <>
        <StaleProblem problem={panel.problem} />
        <ZoneTable rows={rows} />
      </>
    )
  }

  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold">{t("zones.title")}</h1>
          <p className="text-muted-foreground text-sm">{t("zones.intro")}</p>
        </div>
        <Button variant="outline" size="sm" disabled={reading} onClick={readAgain}>
          {t("zones.readAgain")}
        </Button>
      </header>
      {body}
    </div>
  )
}
