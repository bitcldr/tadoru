import { useTranslation } from "react-i18next"

import { DeviceTable, GroupTable } from "@/features/devices/tables"
import { Empty, Failure, Loading } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { useListsEdit } from "@/hooks/use-lists-edit"
import type { DevicePolicy } from "@/lib/api/devices"
import { DEVICE_LISTS, deviceRows, groupRows, isUnnamed } from "@/features/devices/view"
import { CLIENTS_LISTS } from "@/lib/drafts/lists-save"
import { problemMessage } from "@/lib/feedback/problem-message"

// The devices page: the devices that clients.toml names, with the addresses
// that pick each one and its group, and the policy of each group. The design
// is in docs/03-filter/03-devices.md (ADR-062). The page keeps the draft of
// the two lists of the file, and has no edit control yet. It does not poll
// (ADR-009). It reads on open and on "Read again".
export function Devices() {
  const { t } = useTranslation()
  const edit = useListsEdit(DEVICE_LISTS, "device", CLIENTS_LISTS)
  const { state, panel, reading, readAgain } = edit
  // A failed read keeps the policy that the page had, with its problem.
  const policy = panel.data?.settings as DevicePolicy | undefined
  const problem = panel.problem

  let body: React.ReactNode
  if (!state.loaded || policy === undefined) {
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
        {isUnnamed(state) ? <Empty title={t("devices.unnamed")} /> : <DeviceTable rows={deviceRows(state, policy)} />}
        <GroupTable rows={groupRows(state, policy)} />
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
