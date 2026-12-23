import { useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { releaseStep } from "@/features/zones/catalog/release"
import type { LeaveStep } from "@/features/zones/catalog/catalog"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { startChange } from "@/lib/api/keys"
import { type HeldRow, releasePlan } from "@/lib/api/zones"
import { historyHref } from "@/lib/drafts/form"
import { TRY_DEADLINE_MS } from "@/lib/drafts/save"
import { notify } from "@/lib/feedback/toast"

// "Release change" of a secondary catalog. `asked` is the plan that the question shows, and the
// release sends its digest, so a read behind the question never changes what a click releases. The
// question stays until the zone read again. A refusal because the plan moved carries the plan of now:
// the question then shows its counts, and the button takes its digest. The release goes once, with no resend, because the route keeps no
// key. A second click after an unknown outcome sends the same digest, which is safe.
export function useRelease({ id, name }: { id: string; name: string }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const client = useQueryClient()
  const alive = useUnmountSignal()
  const [asked, setAsked] = useState<HeldRow | null>(null)
  const [open, setOpen] = useState(false)
  const [sending, setSending] = useState(false)
  const inFlight = useRef(false)

  async function send(): Promise<LeaveStep | null> {
    if (asked === null || inFlight.current) return null
    inFlight.current = true
    setSending(true)
    try {
      const apply = startChange(client)
      const page = alive()
      const signal = AbortSignal.any([page, AbortSignal.timeout(TRY_DEADLINE_MS)])
      const result = await releasePlan(id, asked.digest, signal)
      if (page.aborted) return { kind: "aborted" }
      const step = releaseStep(result, name)
      await apply({ kind: "zone", id })
      if (page.aborted) return { kind: "aborted" }
      if (step.kind === "stay" && step.line === "moved" && !result.ok && result.problem.held) {
        setAsked(result.problem.held)
      }
      if (step.kind === "close") {
        notify([step.notice], t, (revision) => ({
          label: t("settings.showInHistory"),
          onClick: () => void navigate(historyHref(revision)),
        }))
      }
      return step
    } finally {
      inFlight.current = false
      setSending(false)
    }
  }

  return {
    asked,
    open,
    sending,
    ask: (plan: HeldRow) => {
      setAsked(plan)
      setOpen(true)
    },
    close: () => setOpen(false),
    send,
  }
}
