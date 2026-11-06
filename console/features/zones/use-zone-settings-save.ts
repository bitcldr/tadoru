import { useMutation } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Applied } from "@/lib/api/settings"
import { changeZone, type ZoneChange } from "@/lib/api/zones"
import type { Pending } from "@/lib/drafts/draft"
import { historyHref } from "@/lib/drafts/form"
import { keyFor } from "@/lib/drafts/key"
import { type SentOutcome, sendKeyed } from "@/lib/drafts/save"
import { notify } from "@/lib/feedback/toast"
import type { NsTtlStep } from "@/features/zones/ns-ttl"
import { runZoneChange, zoneChange } from "@/features/zones/reads"
import { noTagProblem } from "@/features/zones/remove"
import { transfersPendingAfter, type TransfersStep } from "@/features/zones/transfers"

type Step = TransfersStep | NsTtlStep

type Options<S extends Step> = {
  id: string
  // The name of the zone without its final dot, for the toasts.
  name: string
  // The tag of the read of the zone, for If-Match.
  tag: string | undefined
  // What the drawer does with an outcome: transfersStep or nsTtlStep.
  step: (outcome: SentOutcome<Applied>, name: string) => S
}

// The save of a drawer of the settings of zone.toml, "Transfers and NOTIFY"
// or "NS records": one PATCH with the tag of the read of the zone in
// If-Match, and a key that stays while the body is the same (keyFor) and
// the server kept nothing under it (transfersPendingAfter). The panel owns
// the hook, so the key outlives a close of the drawer. The mutation reads
// the zone and the list after each outcome but `aborted`, and not the
// records (readsAfter). A step that closes the drawer shows its toast here,
// and a zone that is gone takes the page back to the list. The design is in
// docs/06-serve/04-zone-replication.md.
export function useZoneSettingsSave<Body extends ZoneChange, S extends Step>({ id, name, tag, step }: Options<S>) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const alive = useUnmountSignal()
  const { mutateAsync, reset } = useMutation(zoneChange())
  const pending = useRef<Pending<Body> | null>(null)
  const inFlight = useRef(false)
  const [saving, setSaving] = useState(false)

  // Gives what the drawer does next, or null for a click while a save is in
  // flight. A read with no tag cannot save, and says so above the fields.
  async function save(body: Body): Promise<S | null> {
    if (inFlight.current) return null
    if (tag === undefined) return step({ kind: "failed", problem: noTagProblem() }, name)
    inFlight.current = true
    setSaving(true)
    try {
      const sent = { key: keyFor(pending.current, body), body }
      pending.current = sent
      const send = () => sendKeyed((guard) => changeZone(id, body, guard), tag, sent.key, { signal: alive() })
      const outcome = await runZoneChange(mutateAsync, { kind: "zone", id }, send, reset)
      pending.current = transfersPendingAfter(outcome, sent)
      const next = step(outcome, name)
      const shown: Step = next
      if (shown.kind === "close") {
        notify([shown.notice], t, (revision) => ({
          label: t("settings.showInHistory"),
          onClick: () => void navigate(historyHref(revision)),
        }))
        if (shown.leave) void navigate({ to: "/zones/", ignoreBlocker: true })
      }
      return next
    } finally {
      inFlight.current = false
      setSaving(false)
    }
  }

  return { saving, save }
}
