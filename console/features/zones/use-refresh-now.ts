import { useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { keys } from "@/lib/api/keys"
import { refreshZone } from "@/lib/api/zones"
import { info } from "@/lib/feedback/toast"
import type { ReadZone } from "@/features/zones/change"
import { copyMoved, type RefreshLine, type RefreshWords, refreshStep } from "@/features/zones/refresh"

// "Refresh now" of a learned stub and of a secondary zone. It sends one ask,
// with no key and no If-Match, then reads the zone once, so the panel shows
// whether a try runs and its times. The page does not poll. The line of the
// answer stays after that read, and goes with "Read again" of the page or a
// change of the zone (`clear`). `asking` is true from the click to the
// answer, so a second click sends nothing. `words` names the kind whose words
// the line takes. `ask(true)` asks a secondary zone for its whole zone, and
// its line takes the words of a whole transfer. A secondary zone shows its
// records too: where the read after the ask holds another copy, the records
// read again from their first page, as "Read again" reads them.
export function useRefreshNow({ id, name, words }: { id: string; name: string; words: RefreshWords }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const client = useQueryClient()
  const alive = useUnmountSignal()
  const [asking, setAsking] = useState(false)
  const [line, setLine] = useState<RefreshLine | null>(null)
  const inFlight = useRef(false)

  async function ask(full = false) {
    if (inFlight.current) return
    inFlight.current = true
    setAsking(true)
    // An ask makes no revision, so it reads the zone alone, and the list
    // where the zone is gone.
    const read = (key: readonly unknown[]) => void client.invalidateQueries({ queryKey: key, exact: true })
    try {
      const result = await refreshZone(id, alive(), undefined, full)
      if (alive().aborted) return
      const step = refreshStep(result, full ? "whole" : words)
      if (step.kind === "gone") {
        info(t("zones.gone", { name }))
        read(keys.zones)
        void navigate({ to: "/zones/", ignoreBlocker: true })
        return
      }
      setLine(step.kind === "line" ? step.line : null)
      const before = client.getQueryData<ReadZone>(keys.zone(id))?.data
      void client.invalidateQueries({ queryKey: keys.zone(id), exact: true }).then(() => {
        const after = client.getQueryData<ReadZone>(keys.zone(id))?.data
        if (alive().aborted || !copyMoved(before, after)) return
        void client.resetQueries({ queryKey: keys.records(id), exact: true })
      })
    } finally {
      inFlight.current = false
      setAsking(false)
    }
  }

  return { asking, line, ask, clear: () => setLine(null) }
}
