import { useQuery } from "@tanstack/react-query"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { DeviceTable, GroupTable } from "@/features/devices/tables"
import { Empty, Failure, Loading } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { devicesQuery } from "@/lib/api/devices"
import { DEVICE_LISTS, deviceRows, groupRows, isUnnamed } from "@/features/devices/view"
import { keyMaker } from "@/lib/drafts/list-changes"
import { initialLists, withListsRead } from "@/lib/drafts/lists-draft"
import { listsOfRead } from "@/lib/drafts/lists-read"
import { problemMessage } from "@/lib/feedback/problem-message"

// The devices page: the devices that clients.toml names, with their groups,
// and the policy of each group. The design is a draft in
// docs/03-filter/03-devices.md. The page is read-only, because the server
// cannot write clients.toml yet (ADR-007). It does not poll (ADR-009). It
// reads on open and on "Read again". The read is the query of devicesQuery.
export function Devices() {
  const { t } = useTranslation()
  // A failed read keeps the policy that the page had, with its problem.
  const query = useQuery(devicesQuery())
  const reading = query.isFetching
  const readAgain = () => void query.refetch()

  const { data: policy, error: problem } = query
  // The draft of the read, with no edit yet.
  const draft = useMemo(
    () =>
      policy === undefined
        ? null
        : withListsRead(
            initialLists(DEVICE_LISTS, "clients"),
            listsOfRead(DEVICE_LISTS, policy.file as Readonly<Record<string, unknown>>),
            undefined,
            keyMaker("device"),
          ).state,
    [policy],
  )
  let body: React.ReactNode
  if (policy === undefined || draft === null) {
    body =
      problem && !reading ? (
        <Failure problem={problem} onRetry={readAgain} />
      ) : (
        <div className="flex flex-col gap-6">
          <Loading rows={3} className="h-10" />
          <Loading rows={2} className="h-12" />
        </div>
      )
  } else {
    body = (
      <>
        {problem ? (
          <p role="alert" className="text-crimson text-sm">
            {problemMessage(problem, t).title}
          </p>
        ) : null}
        {isUnnamed(draft) ? <Empty title={t("devices.unnamed")} /> : <DeviceTable rows={deviceRows(draft, policy)} />}
        <GroupTable rows={groupRows(draft, policy)} />
      </>
    )
  }

  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold">{t("devices.title")}</h1>
          <p className="text-muted-foreground max-w-prose text-sm">{t("devices.intro")}</p>
        </div>
        <Button variant="outline" size="sm" disabled={reading} onClick={readAgain}>
          {t("devices.readAgain")}
        </Button>
      </div>
      {body}
    </div>
  )
}
