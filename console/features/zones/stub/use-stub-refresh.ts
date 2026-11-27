import { useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { keys } from "@/lib/api/keys"
import { refreshStub } from "@/lib/api/zones"
import { info } from "@/lib/feedback/toast"
import { type RefreshLine, refreshStep } from "@/features/zones/stub/refresh"

// "Refresh now" of a learned stub. It sends one ask, with no key and no
// If-Match, then reads the zone once, so the panel shows whether a try runs
// and its times. The page does not poll. The line of the answer stays after
// that read, and goes with "Read again" of the page or a change of the zone
// (`clear`). `asking` is true from the click to the answer, so a second click
// sends nothing.
export function useStubRefresh({ id, name }: { id: string; name: string }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const client = useQueryClient()
  const alive = useUnmountSignal()
  const [asking, setAsking] = useState(false)
  const [line, setLine] = useState<RefreshLine | null>(null)
  const inFlight = useRef(false)

  async function ask() {
    if (inFlight.current) return
    inFlight.current = true
    setAsking(true)
    // An ask makes no revision, so it reads the zone alone, and the list
    // where the zone is gone.
    const read = (key: readonly unknown[]) => void client.invalidateQueries({ queryKey: key, exact: true })
    try {
      const result = await refreshStub(id, alive())
      if (alive().aborted) return
      const step = refreshStep(result)
      if (step.kind === "gone") {
        info(t("zones.gone", { name }))
        read(keys.zones)
        void navigate({ to: "/zones/", ignoreBlocker: true })
        return
      }
      setLine(step.kind === "line" ? step.line : null)
      read(keys.zone(id))
    } finally {
      inFlight.current = false
      setAsking(false)
    }
  }

  return { asking, line, ask, clear: () => setLine(null) }
}

export type StubRefresh = ReturnType<typeof useStubRefresh>
