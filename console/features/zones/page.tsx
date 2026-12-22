import { useQuery } from "@tanstack/react-query"
import { useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { AddZoneDialog } from "@/features/zones/add-dialog"
import { questionKeys } from "@/features/zones/change"
import { ZoneList } from "@/features/zones/zone-list"
import { useSession } from "@/contexts/session"
import { useRemoveZone, useSavedToast } from "@/features/zones/use-remove-zone"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { zonesQuery } from "@/lib/api/zones"
import { canWrite } from "@/lib/session/store"
import { ROOT_NAME, type ZonePending } from "@/features/zones/add"
import { zoneRows } from "@/features/zones/view"

// The Zones page: the local zones of the server, with their kind,
// state, records and serial.
// The page does not poll. It reads on open and on "Read again".
export function Zones() {
  const { t, i18n } = useTranslation()
  const role = useSession()?.identity.role ?? null
  const writer = role !== null && canWrite(role)
  // A failed read keeps the rows that the page had, with its problem.
  const { data: read, error, isFetching: reading, refetch } = useQuery(zonesQuery())
  const readAgain = () => void refetch()
  const lang = i18n.language
  const rows = useMemo(() => (read ? zoneRows(read.data, read.at, lang) : null), [read, lang])

  // The pending change of each zone and action: after an unknown outcome, the
  // same action sends the same key.
  const pending = useRef<ZonePending>(new Map())
  const [adding, setAdding] = useState(false)
  const alive = useUnmountSignal()
  const savedToast = useSavedToast()
  const remove = useRemoveZone(pending, readAgain)
  const addButton = writer ? (
    <Button size="sm" onClick={() => setAdding(true)}>
      {t("zones.add")}
    </Button>
  ) : null

  let body: React.ReactNode
  if (rows === null) {
    body =
      error && !reading ? (
        <Failure problem={error} onRetry={readAgain} busy={reading} />
      ) : (
        <Loading rows={5} className="h-12" />
      )
  } else if (rows.length === 0) {
    body = <Empty title={t("zones.empty")} action={addButton} />
  } else {
    body = (
      <>
        <StaleProblem problem={error} />
        <ZoneList rows={rows} role={role} onRemove={(row) => remove.start(row.id, row.name, row.rawKind)} />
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
          <Button variant="outline" size="sm" disabled={reading} onClick={readAgain}>
            {t("zones.readAgain")}
          </Button>
          {addButton}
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
            onAdded={(name, revision) =>
              savedToast(name === ROOT_NAME ? "zones.localRoot.added" : "zones.added", name, revision)
            }
          />
          <Ask
            open={remove.open}
            onOpenChange={remove.setOpen}
            question={t("zones.removeTitle", { name: remove.asked?.name ?? "" })}
            description={t(questionKeys("remove", remove.asked?.kind).description, { name: remove.asked?.name ?? "" })}
            action={t("zones.remove")}
            onConfirm={remove.confirm}
          />
        </>
      ) : null}
    </div>
  )
}
