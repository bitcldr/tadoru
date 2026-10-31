"use client"

import { useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { AddZoneDialog } from "@/features/zones/add-dialog"
import { ZoneTable } from "@/features/zones/table"
import { useSession } from "@/contexts/session"
import { useRead } from "@/hooks/use-read"
import { useRemoveZone, useSavedToast } from "@/features/zones/use-remove-zone"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { readZones } from "@/lib/api/zones"
import { stampRead } from "@/lib/polling/panel"
import { canWrite } from "@/lib/session/store"
import type { ZonePending } from "@/features/zones/add"
import { zoneRows } from "@/features/zones/view"

// The zones with the time of the read. The time of a freeze is counted from it.
async function readZonesNow(signal: AbortSignal) {
  return stampRead(await readZones(signal))
}

// The Zones page: the local zones of the server, with their kind, state,
// records and serial. The design is a draft in docs/06-serve/01-zones.md.
// The page does not poll (ADR-009). It reads on open and on "Read again".
export function Zones() {
  const { t, i18n } = useTranslation()
  const role = useSession()?.identity.role ?? null
  const writer = role !== null && canWrite(role)
  // A failed read keeps the rows that the page had, with its problem.
  const { panel, reading, readAgain } = useRead(readZonesNow)
  const read = panel.data
  const lang = i18n.language
  const rows = useMemo(() => (read ? zoneRows(read.data, read.at, lang) : null), [read, lang])

  // The pending change of each zone and action: after an unknown outcome, the
  // same action sends the same key (ADR-023).
  const pending = useRef<ZonePending>(new Map())
  const [adding, setAdding] = useState(false)
  const alive = useUnmountSignal()
  const savedToast = useSavedToast(readAgain)
  const remove = useRemoveZone(pending, readAgain)
  const addButton = writer ? (
    <Button size="sm" onClick={() => setAdding(true)}>
      {t("zones.add")}
    </Button>
  ) : null

  let body: React.ReactNode
  if (rows === null) {
    body =
      panel.problem && !reading ? (
        <Failure problem={panel.problem} onRetry={readAgain} busy={reading} />
      ) : (
        <Loading rows={5} className="h-12" />
      )
  } else if (rows.length === 0) {
    body = <Empty title={t("zones.empty")} action={addButton} />
  } else {
    body = (
      <>
        <StaleProblem problem={panel.problem} />
        <ZoneTable rows={rows} role={role} onRemove={(row) => remove.start(row.id, row.name)} />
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
        <div className="flex gap-2">
          {addButton}
          <Button variant="outline" size="sm" disabled={reading} onClick={readAgain}>
            {t("zones.readAgain")}
          </Button>
        </div>
      </header>
      {body}
      {writer ? (
        <>
          <AddZoneDialog
            open={adding}
            onOpenChange={setAdding}
            pendingRef={pending}
            signal={alive}
            onAdded={(name, revision) => savedToast("zones.added", name, revision)}
          />
          <Ask
            open={remove.open}
            onOpenChange={remove.setOpen}
            question={t("zones.removeTitle", { name: remove.asked?.name ?? "" })}
            description={t("zones.removeDescription", { name: remove.asked?.name ?? "" })}
            action={t("zones.remove")}
            onConfirm={remove.confirm}
          />
        </>
      ) : null}
    </div>
  )
}
