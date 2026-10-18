"use client"

import { useEffect, useState } from "react"
import { useTranslation } from "react-i18next"

import { DeviceTable, GroupTable } from "@/components/devices/tables"
import { Empty, Failure, Loading } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { type DevicePolicy, readDevices } from "@/lib/api/devices"
import { deviceRows, groupRows, isUnnamed } from "@/lib/devices/view"
import { problemMessage } from "@/lib/feedback/problem-message"
import { EMPTY_PANEL, nextPanel, type Panel } from "@/lib/polling/panel"

// The devices page: the devices that clients.toml names, with their groups,
// and the policy of each group. The design is a draft in
// docs/03-filter/03-devices.md. The page is read-only, because the server
// cannot write clients.toml yet (ADR-007). It does not poll (ADR-009). It
// reads on open and on "Read again".
export function Devices() {
  const { t } = useTranslation()
  // A failed read keeps the policy that the page had, with its problem.
  const [panel, setPanel] = useState<Panel<DevicePolicy>>(EMPTY_PANEL)
  const [reading, setReading] = useState(true)

  // "Read again" counts up, and each count reads the policy once. A new
  // read and an unmount stop the read before.
  const [round, setRound] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    void readDevices(controller.signal).then((result) => {
      if (controller.signal.aborted) return
      setPanel((old) => nextPanel(old, result))
      setReading(false)
    })
    return () => controller.abort()
  }, [round])

  const readAgain = () => {
    setReading(true)
    setRound((count) => count + 1)
  }

  const { data: policy, problem } = panel
  let body: React.ReactNode
  if (policy === null) {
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
          <p role="alert" className="text-crimson text-sm font-medium">
            {problemMessage(problem, t).title}
          </p>
        ) : null}
        {isUnnamed(policy) ? <Empty title={t("devices.unnamed")} /> : <DeviceTable rows={deviceRows(policy)} />}
        <GroupTable rows={groupRows(policy)} />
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
