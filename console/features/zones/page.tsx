import { useQuery } from "@tanstack/react-query"
import { useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Page, PageHeader } from "@/components/shell/page-header"
import { Ask } from "@/components/feedback/ask"
import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { AddZoneDialog } from "@/features/zones/add-dialog"
import { questionKeys } from "@/features/zones/change"
import { HeldNames } from "@/features/zones/held-names"
import { ZoneList } from "@/features/zones/zone-list"
import { useSession } from "@/contexts/session"
import { useRemoveZone, useSavedToast } from "@/features/zones/use-remove-zone"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { healthQuery } from "@/lib/api/health"
import { NO_HEALTH_PROBLEM_TYPE } from "@/lib/api/problem"
import { zonesQuery } from "@/lib/api/zones"
import { heldNames } from "@/lib/held-names"
import { can, canSomeZone, rightsOf } from "@/lib/session/rights"
import { ROOT_NAME, type ZonePending } from "@/features/zones/add"
import { zoneRows } from "@/features/zones/view"

// The Zones page: the local zones of the server, with their kind,
// state, records and serial.
// The page does not poll. It reads on open and on "Read again".
// The health of the server names each name that gives no answer because of its signing, which no zone of
// the list says. The server gives the names to an account that can see the node and every zone.
export function Zones() {
  const { t, i18n } = useTranslation()
  const session = useSession()
  // A right on one zone adds none.
  const adds = can(session, "zones", "modify")
  // A failed read keeps the rows that the page had, with its problem.
  const { data: read, error, isFetching: reading, refetch } = useQuery(zonesQuery())
  const seesHeld = can(session, "node", "view") && can(session, "zones", "view")
  const health = useQuery({ ...healthQuery(), enabled: seesHeld })
  const readAgain = () => {
    void refetch()
    if (seesHeld) void health.refetch()
  }
  const lang = i18n.language
  // An answer from before a failed read can be old. Such a list says nothing about a name, and such a
  // health gives no name, because the name can be free by now.
  const settled = read !== undefined || error !== null
  const zones = error === null ? (read?.data ?? null) : null
  const withheld = seesHeld && health.error === null ? health.data?.withheld_names : undefined
  const held = useMemo(() => (settled ? heldNames(withheld ?? [], zones) : []), [settled, withheld, zones])
  const heldUnread = seesHeld && health.error !== null && health.error.type !== NO_HEALTH_PROBLEM_TYPE
  const rows = useMemo(() => (read ? zoneRows(read.data, read.at, lang) : null), [read, lang])

  // The pending change of each zone and action: after an unknown outcome, the
  // same action sends the same key.
  const pending = useRef<ZonePending>(new Map())
  const [adding, setAdding] = useState(false)
  const alive = useUnmountSignal()
  const savedToast = useSavedToast()
  const remove = useRemoveZone(pending, readAgain)
  const addButton = adds ? (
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
        <ZoneList rows={rows} session={session} onRemove={(row) => remove.start(row.id, row.name, row.rawKind)} />
      </>
    )
  }

  return (
    <Page>
      <PageHeader
        title={t("zones.title")}
        about={t("zones.intro")}
        actions={
          <>
            <Button variant="outline" size="sm" disabled={reading} onClick={readAgain}>
              {t("zones.readAgain")}
            </Button>
            {addButton}
          </>
        }
      />
      {heldUnread ? (
        <p role="alert" className="text-crimson text-sm">
          {t("zones.held.unread")}
        </p>
      ) : null}
      <HeldNames names={held} decides={rightsOf(session).admin} />
      {body}
      {/* The drawer needs no right of its own, so it still shows a refusal that says that the right is gone. */}
      <AddZoneDialog
        open={adding}
        onOpenChange={setAdding}
        pendingRef={pending}
        signal={alive}
        onAdded={(name, revision, warnings) =>
          savedToast(name === ROOT_NAME ? "zones.localRoot.added" : "zones.added", name, revision, {}, warnings)
        }
      />
      {canSomeZone(session, "delete") ? (
        <Ask
          open={remove.open}
          onOpenChange={remove.setOpen}
          question={t("zones.removeTitle", { name: remove.asked?.name ?? "" })}
          description={t(
            questionKeys("remove", remove.asked?.kind, remove.asked?.members, remove.asked?.listed).description,
            { name: remove.asked?.name ?? "", count: remove.asked?.members ?? 0 },
          )}
          action={t("zones.remove")}
          onConfirm={remove.confirm}
        />
      ) : null}
    </Page>
  )
}
